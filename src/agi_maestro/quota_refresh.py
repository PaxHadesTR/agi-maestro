"""Keeping the quota samples fresh (ADR 0016 §2).

The Usage screen shows the newest ``quota_samples`` row per pool and window, and those rows are written only when
something reads the quota: discovery, ``quota_reserve.read_pool_quota`` and this module. Reading is free — ``agy -p
/usage`` spends nothing and the Codex reader reads a local session log — so the Engine re-reads every installed
backend's quota at most every :data:`QUOTA_REFRESH_SECONDS`, and the Usage screen's refresh button asks the server for
the same re-read on demand.

- **One reading path.** :func:`refresh_quotas` calls ``Backend.read_quota()`` and hands the readings to
  ``model_quota.record_samples``, exactly as discovery and ``quota_reserve.read_pool_quota`` do, so a re-read is a
  sample like any other and the dashboard follows it.
- **Installed only.** The backends are the ones the latest discovery snapshot reports as installed: a backend that is
  not installed has no quota to read, and its reader would answer "unknown" for a pool nobody serves. A backend whose
  reader answers ``QuotaReading.no_reader`` (``claude``, ``vibe``) writes nothing: it has no reader for its pool, and
  a "no reader" sample every interval would only repeat what the snapshot already says.
- **Never hiding a known reading.** A reading that carries no percentage is replaced by the newest stored sample of its
  pool while that window has not reset (``model_quota.with_stored_fallback``): an unknown sample never hides a known
  one that is still valid.
- **Bounded.** Each backend is read in a worker thread with a deadline, so a reader that hangs is abandoned instead of
  blocking the caller; a reader that raises is recorded and leaves the last sample as it is.
- **One at a time.** :class:`QuotaRefresher` is the Engine's own: it starts a read only when the interval has passed
  and no read is running, so the 2 s loop never waits for a reader and never starts two.

Nothing here decides anything: a sample is a record of what a reader answered, and the dashboard, the reserve and the
alerts read it back. The rows are pruned by ``[retention] record_days`` like every other record
(``maintenance._prune_quota_samples``), so the extra samples never outlive the dispatches they are shown beside.
"""

from __future__ import annotations

import copy
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import model_quota, redaction
from agi_maestro.backends.base import NO_READER_SOURCE

# How often the Engine re-reads the quota of every installed backend. Reading is free, and a window's forecast needs
# samples spread over time, so half an hour is often enough to keep the dashboard current without a reader running on
# every loop tick.
QUOTA_REFRESH_SECONDS = 1800
# A reading older than two refresh intervals is stale: the Engine should have replaced it, so the screen must not
# present it as current (``usage._window_document``).
STALE_AFTER_SECONDS = 2 * QUOTA_REFRESH_SECONDS
# The deadline of one whole re-read: every reader has its own timeout (``agy -p /usage`` 60 s, the Codex session log
# none, the local Ollama probe a few seconds), and this bounds the sum of them.
REFRESH_TIMEOUT_SECONDS = 90.0
# The shortest gap between two on-demand re-reads: a second click answers the cached result instead of starting
# another read (``engine.api.EngineApi.usage_quota_refresh``).
MIN_REFRESH_SECONDS = 60.0
# How long the Engine waits for a running re-read when it stops. The thread is a daemon, so a reader that outlives
# this never keeps the process alive.
JOIN_TIMEOUT_SECONDS = 5.0

# The reason a re-read wrote nothing: the latest discovery snapshot names no installed backend, so there is no reader
# to ask. It is a fact, not a failure.
NO_INSTALLED_BACKEND = "no installed backend in the latest discovery snapshot"


def installed_backend_names(db_path: Path | str | None) -> list[str]:
    """The backends the latest discovery snapshot reports as installed, in the order it collected them.

    A database with no snapshot, or one whose snapshot cannot be read, names none: the program does not guess which
    CLI is installed, and a reader asked about a pool nobody serves would only record an "unknown" sample.
    """
    if db_path is None or not Path(db_path).is_file():
        return []
    try:
        from agi_maestro.discovery import latest_snapshot

        snapshot = latest_snapshot(Path(db_path))
    except Exception:  # noqa: BLE001 - a snapshot that cannot be read names no backend
        return []
    if snapshot is None:
        return []
    return [str(discovery.backend) for discovery in snapshot.discoveries if discovery.installed]


def refresh_quotas(
    db_path: Path | str | None,
    *,
    config: Mapping[str, Any] | None = None,
    backends: Sequence[Any] | None = None,
    timeout_seconds: float = REFRESH_TIMEOUT_SECONDS,
    now: Any = None,
) -> dict[str, Any]:
    """Read the quota of every installed backend that has a reader, record the samples, and say what was written.

    ``backends`` is the list to read; when it is ``None`` the installed backends of the latest discovery snapshot are
    built from ``config`` (``backends.registry.backend_by_name``). ``now`` is the clock the samples are dated with, so
    a test never depends on the day it runs. The answer is::

        {"at": iso, "samples": {pool: count}, "written": n, "backends": [{"backend", "samples", "error"}],
         "errors": [text], "reason": None | NO_INSTALLED_BACKEND}

    ``samples`` counts the readings per pool, ``written`` is what ``model_quota.record_samples`` stored, and a reader
    that raises or times out is named in ``errors`` and leaves the last sample as it is. Nothing here raises: a
    re-read is a record, and a record that cannot be made never fails the caller.
    """
    moment = _moment(now)
    document: dict[str, Any] = {
        "at": moment.isoformat(),
        "samples": {},
        "written": 0,
        "backends": [],
        "errors": [],
        "reason": None,
    }
    chosen = list(backends) if backends is not None else _installed_backends(db_path, config)
    if not chosen:
        document["reason"] = NO_INSTALLED_BACKEND
        return document
    readings: list[Any] = []
    deadline = time.monotonic() + max(0.0, float(timeout_seconds))
    executor = ThreadPoolExecutor(max_workers=max(1, len(chosen)), thread_name_prefix="agi-maestro-quota")
    try:
        futures = [(executor.submit(_read, backend, db_path, moment), backend) for backend in chosen]
        for future, backend in futures:
            name = str(getattr(backend, "name", "") or "unknown")
            remaining = max(0.0, deadline - time.monotonic())
            try:
                found = future.result(timeout=remaining)
            except FutureTimeout:
                note = f"timed out after {float(timeout_seconds):g} s"
                document["errors"].append(f"{name}: {note}")
                document["backends"].append({"backend": name, "samples": 0, "error": note})
                continue
            except Exception as exc:  # noqa: BLE001 - a reader that fails leaves the last sample as it is
                note = redaction.sanitize_exception(exc)
                document["errors"].append(f"{name}: {note}")
                document["backends"].append({"backend": name, "samples": 0, "error": note})
                continue
            readings.extend(found)
            document["backends"].append({"backend": name, "samples": len(found), "error": None})
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    for reading in readings:
        pool = str(getattr(reading, "pool", "") or "")
        document["samples"][pool] = document["samples"].get(pool, 0) + 1
    if readings:
        document["written"] = model_quota.record_samples(db_path, readings, read_at=moment)
        if not document["written"]:
            document["errors"].append("the samples could not be written to the database")
    return document


def _installed_backends(db_path: Path | str | None, config: Mapping[str, Any] | None) -> list[Any]:
    """The backend objects of the installed backends the latest snapshot names, skipping the ones that cannot be built."""
    from agi_maestro.backends.registry import backend_by_name

    built: list[Any] = []
    for name in installed_backend_names(db_path):
        try:
            backend = backend_by_name(name, config)
        except Exception:  # noqa: BLE001 - a backend that cannot be built is one this pass cannot read
            backend = None
        if backend is not None:
            built.append(backend)
    return built


def _read(backend: Any, db_path: Path | str | None = None, now: Any = None) -> list[Any]:
    """One backend's readings, without the "no reader" answers: a pool the reader has no reader for is not a sample.

    A reading that carries no percentage — a reader that ran and could not read its pool — is replaced by the newest
    stored samples of that pool whose window has not reset (``model_quota.with_stored_fallback``): an unknown sample
    must never hide a known one that is still valid. Runs in a worker thread; an exception is the caller's to record.
    """
    readings = list(backend.read_quota() or [])
    kept = [reading for reading in readings if not _no_reader(reading)]
    if not kept:
        return []
    try:
        return model_quota.with_stored_fallback(db_path, kept, now=now)
    except Exception:  # noqa: BLE001 - stored samples never change what a reader answered
        return kept


def _no_reader(reading: Any) -> bool:
    """Whether a reading is its reader's own "no reader" answer (``QuotaReading.no_reader``)."""
    return str(getattr(reading, "source", "") or "").startswith(NO_READER_SOURCE)


def _moment(now: Any = None) -> datetime:
    """The clock: the given instant (a datetime or a stored timestamp), or now, always aware UTC."""
    from agi_maestro.engine import jobs

    return (jobs.parse_timestamp(now) or jobs.utcnow()).astimezone(timezone.utc)


class QuotaRefresher:
    """The Engine's periodic quota re-read: at most one read at a time, at most every ``interval`` seconds.

    ``start`` is what the loop calls on every tick: it answers ``False`` at once when a read is still running or the
    interval has not passed, and otherwise starts one daemon thread that runs ``reader`` and logs its answer. The loop
    therefore never waits for a reader, and two reads never overlap. ``reader`` is injectable, so a test drives the
    whole thing with a fake backend and a fake clock; ``log`` is the Engine log's ``write`` method.
    """

    def __init__(
        self,
        db_path: Path | str,
        *,
        config: Mapping[str, Any] | None = None,
        clock: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        log: Callable[..., None] | None = None,
        interval: float = QUOTA_REFRESH_SECONDS,
        reader: Callable[..., dict[str, Any]] | None = None,
        timeout_seconds: float = REFRESH_TIMEOUT_SECONDS,
    ) -> None:
        self.db_path = Path(db_path)
        self.config = config
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.monotonic = monotonic or time.monotonic
        self.log = log
        self.interval = float(interval)
        self.reader = reader or refresh_quotas
        self.timeout_seconds = float(timeout_seconds)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_started: float | None = None
        self._last_result: dict[str, Any] | None = None

    def running(self) -> bool:
        """Whether a read is in flight."""
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def due(self) -> bool:
        """Whether a read may start now: none runs, and the interval has passed since the last one started."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if self._last_started is None:
                return True
            return (self.monotonic() - self._last_started) >= self.interval

    def start(self, *, force: bool = False) -> bool:
        """Start one read in the background when one is due and none runs; answers whether it started one."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            if not force and self._last_started is not None:
                if (self.monotonic() - self._last_started) < self.interval:
                    return False
            self._last_started = self.monotonic()
            thread = threading.Thread(target=self._run, name="engine-quota-refresh", daemon=True)
            self._thread = thread
        thread.start()
        return True

    def _run(self) -> None:
        """One read, in its own thread: the answer is logged and kept, and nothing here raises."""
        try:
            result = self.reader(
                self.db_path, config=self.config, timeout_seconds=self.timeout_seconds
            )
        except Exception as exc:  # noqa: BLE001 - a re-read that fails never stops the Engine
            note = redaction.sanitize_exception(exc)
            with self._lock:
                self._last_result = {"at": None, "samples": {}, "written": 0, "backends": [], "errors": [note],
                                     "reason": None}
            self._write("QUOTA_REFRESH_FAILED", error=note)
            return
        with self._lock:
            self._last_result = result
        self._log_result(result)

    def _log_result(self, result: Mapping[str, Any]) -> None:
        """One Engine log line per read: what was written, or why nothing was."""
        if result.get("reason"):
            self._write("QUOTA_REFRESH_SKIPPED", reason=str(result["reason"]))
            return
        self._write(
            "QUOTA_REFRESHED",
            samples=dict(result.get("samples") or {}),
            written=int(result.get("written") or 0),
            errors=list(result.get("errors") or []),
        )

    def _write(self, event: str, **fields: Any) -> None:
        if self.log is None:
            return
        try:
            self.log(event, **fields)
        except Exception:  # noqa: BLE001 - a log that cannot be written never stops the Engine
            pass

    def last_result(self) -> dict[str, Any] | None:
        """The last answer, or ``None`` when no read has finished yet."""
        with self._lock:
            return copy.deepcopy(self._last_result)

    def wait(self, timeout: float | None = None) -> bool:
        """Wait for the running read, if any; answers whether none is running any more."""
        with self._lock:
            thread = self._thread
        if thread is None:
            return True
        thread.join(timeout)
        return not thread.is_alive()

    def stop(self, timeout: float = JOIN_TIMEOUT_SECONDS) -> None:
        """Wait for a running read, bounded: the thread is a daemon, so a reader that outlives this is abandoned."""
        self.wait(timeout)
