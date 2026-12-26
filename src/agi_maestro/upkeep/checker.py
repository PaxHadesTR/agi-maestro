"""The Engine's upkeep pass: it looks for what a rule can repair, and queues one job when it finds something
(ADR 0025 §1).

The Engine runs the check at its start (two minutes after, so the first pass does not compete with the recovery and
the schedules) and then every hour. It only *detects*: :class:`UpkeepChecker` has the shape of the Engine's version
check — a background thread with a guard, one check at a time, the monotonic clock — and calls
:func:`check_upkeep`, which asks :func:`agi_maestro.upkeep.repairs.pending` and, when something is waiting, queues one
``upkeep`` job with the dedupe key ``upkeep``. A quiet installation therefore has no hourly job rows at all: the
check costs one detection, and nothing is queued.

- **One check at a time, and never inside the loop.** ``start`` answers ``False`` at once while a check runs or the
  interval has not passed, and a check that fails is logged and never reaches the Engine: the loop is not waiting for
  a ``git`` or a container runtime.
- **Turned off, it costs nothing.** ``[upkeep] enabled = false`` (the default is true) stops the check before any
  detection runs. Unknown keys are refused like every other table of ``config.toml``, so a typo cannot leave the pass
  on while the owner believes it is off — and, the other way round, cannot turn it off by accident either.
- **The job decides again.** The job re-runs the detection with the queue's own clock, so a condition the check saw an
  hour ago and that has since gone is simply not there; and two checks can never queue two jobs.
"""

from __future__ import annotations

import copy
import json
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import paths, redaction
from agi_maestro.upkeep import repairs

# The kind of the job one check queues.
UPKEEP_KIND = "upkeep"
# The file the last completed check records its own moment in: a healthy installation queues no job at all, so nothing
# else in the data directory says the program looked (see `report._last_check`).
LAST_CHECK_FILE = "upkeep-last-check.json"
# One check an hour, and the first one two minutes after the Engine started (ADR 0025 §1).
UPKEEP_INTERVAL_SECONDS = 3600.0
UPKEEP_FIRST_DELAY_SECONDS = 120.0
# The dedupe key of the job: at most one upkeep job is queued or running.
UPKEEP_DEDUPE_KEY = "upkeep"
# How long a stopping Engine waits for a check that is running: its thread is a daemon, so a slow one is abandoned.
JOIN_TIMEOUT_SECONDS = 30.0

_KEYS = ("enabled",)


class UpkeepConfigError(ValueError):
    """The ``[upkeep]`` table of config.toml is malformed."""


@dataclass(frozen=True)
class UpkeepSettings:
    """The ``[upkeep]`` table of config.toml: one switch, ``enabled``, and it is on by default.

    ``[upkeep] enabled = false`` turns sections 1 to 4 of ADR 0025 off; the alerts stay (ADR 0025 §6). Unknown keys
    are an error, like ``[repair]`` and ``[update]``: a typo must not silently leave the pass on.
    """

    enabled: bool = True

    @classmethod
    def from_config(cls, config: Mapping[str, Any] | None) -> "UpkeepSettings":
        """Read ``[upkeep]``. An unknown key, a wrong type or a table that is not a table raises."""
        table = (config or {}).get("upkeep", {})
        if not isinstance(table, Mapping):
            raise UpkeepConfigError("[upkeep] must be a table.")
        unknown = set(table) - set(_KEYS)
        if unknown:
            raise UpkeepConfigError(f"Unknown [upkeep] keys: {sorted(unknown)}.")
        enabled = table.get("enabled", True)
        if not isinstance(enabled, bool):
            raise UpkeepConfigError(f"upkeep.enabled must be true or false, not {enabled!r}.")
        return cls(enabled=enabled)

    @property
    def checks(self) -> bool:
        """Whether the pass runs at all."""
        return self.enabled


def upkeep_settings(config: Mapping[str, Any] | None = None) -> UpkeepSettings:
    """``[upkeep]``, read from the file only when the caller passes no config."""
    return UpkeepSettings.from_config(paths.load_config() if config is None else config)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def record_last_check(home: Path | str, moment: datetime) -> None:
    """Record the moment of one completed check in the data directory; a write that fails is never the check's.

    ``report.document`` reads it: on a healthy installation no ``upkeep`` job is queued and the journal stays empty,
    so without this record the screen would say the program never looked.
    """
    target = Path(home) / LAST_CHECK_FILE
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps({"at": moment.astimezone(timezone.utc).isoformat()}), encoding="utf-8"
        )
    except OSError:
        return


def last_check(home: Path | str) -> str | None:
    """The moment of the last completed check, or ``None`` when none is recorded or the file cannot be read."""
    try:
        data = json.loads((Path(home) / LAST_CHECK_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, Mapping):
        return None
    return str(data.get("at") or "").strip() or None


def _read_config(config: Mapping[str, Any] | None) -> tuple[Mapping[str, Any], str | None]:
    """The config a check reads, and why it could not be read when it could not be: a broken file is the defaults."""
    if config is not None:
        return config, None
    try:
        return paths.load_config(), None
    except Exception as exc:  # noqa: BLE001 - a config file that cannot be parsed must not stop the check
        return {}, f"the configuration could not be read ({redaction.sanitize_exception(exc)})"


def check_upkeep(
    db_path: Path | str,
    *,
    home: Path | str,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
    log: Callable[..., None] | None = None,
    context: repairs.Context | None = None,
) -> dict[str, Any]:
    """Detect what a rule can repair now, and queue one ``upkeep`` job when anything waits.

    ``context`` is what a test drives the detection with; the Engine passes ``None``, and the context is built from
    the database, the data directory, the config and the clock. A quiet installation answers ``pending: []`` and
    queues nothing, which is what keeps the queue free of an hourly job that would find nothing to do.
    """
    moment: datetime | None = now if isinstance(now, datetime) else None
    at = moment or _utcnow()
    settings_config, config_note = _read_config(config)
    try:
        settings = UpkeepSettings.from_config(settings_config)
    except UpkeepConfigError as exc:
        # The table the owner wrote is wrong: the pass stays on (the default) and the reason is logged, because a
        # broken key must not silently stop the repairs either.
        settings = UpkeepSettings()
        config_note = str(exc)
    document: dict[str, Any] = {
        "enabled": settings.enabled,
        "at": at.isoformat(),
        "pending": [],
        "codes": [],
        "enqueued": None,
        "deduplicated": False,
        "errors": [],
        "reason": None,
    }
    if config_note:
        document["errors"].append(config_note)
    if not settings.enabled:
        document["reason"] = "the upkeep pass is turned off in [upkeep]"
        return document
    ctx = context or repairs.Context(
        db_path=Path(db_path),
        home=Path(home),
        config=settings_config,
        clock=(lambda: moment) if moment is not None else _utcnow,
    )
    items = repairs.pending(ctx, errors=document["errors"])
    document["pending"] = [{"code": item.code, "subject": item.subject} for item in items]
    # The other half of the pass (ADR 0025 §2-§4): a change to measure, a time limit to move, the weekly review.
    from agi_maestro.upkeep import tuning

    try:
        steps = tuning.pending(Path(db_path), Path(home), None, moment)
    except Exception as exc:  # noqa: BLE001 - one half that cannot look never hides the other
        steps = []
        document["errors"].append(redaction.sanitize_exception(exc))
    document["pending"].extend({"code": code, "subject": None} for code in steps)
    document["codes"] = sorted({entry["code"] for entry in document["pending"]})
    # The check is done, whatever it found: that moment is what the upkeep document calls "Last check".
    record_last_check(home, at)
    if not document["pending"]:
        document["reason"] = "nothing to repair and nothing to tune"
        return document
    from agi_maestro.engine import jobs

    job = jobs.enqueue(
        Path(db_path),
        UPKEEP_KIND,
        payload={"trigger": "checker", "codes": document["codes"]},
        dedupe_key=UPKEEP_DEDUPE_KEY,
    )
    document["enqueued"] = str(job.get("job_id") or "")
    document["deduplicated"] = bool(job.get("deduplicated"))
    return document


class UpkeepChecker:
    """The Engine's periodic upkeep check: one check at a time, at most every ``interval`` seconds, first late.

    ``start`` is what the loop calls on every tick: it answers ``False`` at once when a check still runs, when the
    first check is not due yet, or when the interval has not passed, and otherwise starts one daemon thread that runs
    ``detector`` and logs its answer. The loop therefore never waits for a detection, and two checks never overlap.
    ``detector`` and ``context`` are injectable, so a test drives the whole thing with fakes and a fake clock; ``log``
    is the Engine log's ``write`` method.
    """

    def __init__(
        self,
        db_path: Path | str,
        *,
        home: Path | str | None = None,
        config: Mapping[str, Any] | None = None,
        clock: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        log: Callable[..., None] | None = None,
        interval: float = UPKEEP_INTERVAL_SECONDS,
        first_delay: float = UPKEEP_FIRST_DELAY_SECONDS,
        detector: Callable[..., dict[str, Any]] | None = None,
        context: repairs.Context | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.home = Path(home) if home is not None else paths.app_home()
        self.config = config
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.monotonic = monotonic or time.monotonic
        self.log = log
        self.interval = float(interval)
        self.first_delay = float(first_delay)
        self.detector = detector or check_upkeep
        self.context = context
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_started: float | None = None
        self._last_result: dict[str, Any] | None = None
        # The first check is due two minutes after the Engine's own start, not at once: the recovery pass, the
        # schedules and the first quota read are what the start is for (ADR 0025 §1).
        self._first_due = self.monotonic() + max(0.0, self.first_delay)

    def running(self) -> bool:
        """Whether a check is in flight."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def due(self) -> bool:
        """Whether a check may start now: none runs, the first one is due, and the interval has passed since the last."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if self._last_started is None:
                return self.monotonic() >= self._first_due
            return (self.monotonic() - self._last_started) >= self.interval

    def start(self, *, force: bool = False) -> bool:
        """Start one check in the background when one is due and none runs; answers whether it started one."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if not force:
                if self._last_started is None:
                    if self.monotonic() < self._first_due:
                        return False
                elif (self.monotonic() - self._last_started) < self.interval:
                    return False
            self._last_started = self.monotonic()
            thread = threading.Thread(target=self._run, name="engine-upkeep-check", daemon=True)
            self._thread = thread
        thread.start()
        return True

    def _run(self) -> None:
        """One check, in its own thread: the answer is logged and kept, and nothing here raises."""
        try:
            result = self.detector(
                self.db_path,
                home=self.home,
                config=self.config,
                now=self.clock(),
                log=self.log,
                context=self.context,
            )
        except Exception as exc:  # noqa: BLE001 - a check that fails never stops the Engine
            note = redaction.sanitize_exception(exc)
            with self._lock:
                self._last_result = {"enabled": None, "pending": [], "codes": [], "enqueued": None,
                                     "errors": [note], "reason": None}
            self._write("UPKEEP_CHECK_FAILED", error=note)
            return
        with self._lock:
            self._last_result = result
        self._log_result(result)

    def _log_result(self, result: Mapping[str, Any]) -> None:
        """One Engine log line per check: what waits, or why nothing was asked."""
        if not result.get("enabled"):
            self._write("UPKEEP_SKIPPED", reason=str(result.get("reason") or "turned off"))
            return
        if not result.get("pending"):
            self._write("UPKEEP_CHECKED", pending=[], enqueued=None, errors=list(result.get("errors") or []))
            return
        self._write(
            "UPKEEP_CHECKED",
            pending=[dict(item) for item in result.get("pending") or []],
            enqueued=result.get("enqueued"),
            deduplicated=bool(result.get("deduplicated")),
            errors=list(result.get("errors") or []),
        )

    def _write(self, event: str, **fields: Any) -> None:
        if self.log is None:
            return
        try:
            self.log(event, **fields)
        except Exception:  # noqa: BLE001 - a log that cannot be written never fails a check
            return

    def last_result(self) -> dict[str, Any] | None:
        """The last answer, or ``None`` when no check has finished yet."""
        with self._lock:
            return copy.deepcopy(self._last_result)

    def wait(self, timeout: float | None = None) -> bool:
        """Wait for the running check, if any; answers whether none is running any more."""
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def stop(self, timeout: float = JOIN_TIMEOUT_SECONDS) -> None:
        """Wait for a running check, bounded: the thread is a daemon, so a slow detection is abandoned."""
        self.wait(timeout)
