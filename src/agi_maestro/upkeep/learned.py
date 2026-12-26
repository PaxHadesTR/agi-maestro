"""The settings the program tunes for itself (ADR 0025 §2, §4).

``learned-settings.json`` in the data directory holds the values the program chose, and nothing else::

    {"version": 1, "values": {"<dotted key>": {"value": 1200, "reason": "...", "decided_by": "rule",
                                               "action_id": "UPK-...", "set_at": "2026-12-23T10:00:00.000000Z"}}}

``paths.load_config`` lays them **under** ``config.toml``: a value the owner wrote always wins, and the program never
edits ``config.toml``. The Settings screen shows such a value with the source ``learned``, its reason and its date,
and :func:`agi_maestro.gui_settings.settings_document` reads them through :func:`entry`.

- **One closed list.** :data:`TUNABLE` is the only thing that can be learned, and every entry names its type, the
  code's own default, the bounds a value must stay inside, the step a rule moves by, the kinds of work it affects and
  one sentence for the screen. A key outside the list is never written and never layered: money limits, quota
  reserves, retention, permissions, delivery and approval modes, the sandbox and the advisor are not on it
  (ADR 0025 §2).
- **A broken file is not an error.** A file that is not JSON, a document of another version, a key outside the list, a
  value of the wrong type or out of bounds: each is dropped with one logged line, because a configuration read must
  never fail on a record the program wrote itself. What survives is what the program would have written.
- **Atomic writes.** One temporary file next to the target, then ``os.replace``, so a crash mid-write leaves the old
  document and never half of a new one. An emptied document removes the file, and a missing file costs one ``stat``:
  :func:`load` caches by the file's modification time and size.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import limits_settings, paths
from agi_maestro.repair_settings import DEFAULT_MAX_ATTEMPTS
from agi_maestro.telemetry import write_console

FILE_NAME = paths.LEARNED_SETTINGS_FILENAME
VERSION = 1
MAX_REASON_CHARS = 300
MAX_TEXT_CHARS = 200

# The kinds of work a tunable setting can affect: what :func:`agi_maestro.upkeep.tuning.metrics` reads its records by.
AUDIT = "audit"
VERIFICATION = "verification"
REPAIR = "repair"
BENCHMARK = "benchmark"
SCHEDULE = "schedule"
KINDS_OF_WORK: tuple[str, ...] = (AUDIT, VERIFICATION, REPAIR, BENCHMARK, SCHEDULE)


@dataclass(frozen=True)
class Tunable:
    """One setting the program may choose for itself (ADR 0025 §2).

    ``default`` is the code's own constant, so a value the program learns always has something to fall back to, and
    ``minimum``/``maximum`` are the fixed bounds a learned value must stay inside whatever rule proposes it. ``step``
    is how far one rule moves the value at a time, ``affects`` names the kinds of work whose records measure the
    change, and ``about`` is the one sentence the Settings screen shows.
    """

    key: str
    type: str
    default: int
    minimum: int
    maximum: int
    step: int
    affects: tuple[str, ...]
    about: str


# The closed list of ADR 0025 §2. The three `limits.*` keys are the code's own constants of the audit pass, the
# verification and one repair attempt (`limits_settings` names them); `engine.max_jobs` and `engine.max_quota_parks`
# stay inside the narrower bounds the ADR gives, whatever `[engine]` accepts; `schedules.audit_hour` is only learnt for
# an audit schedule the owner did not change and that still starts at the default hour.
TUNABLE: tuple[Tunable, ...] = (
    Tunable(
        key="limits.audit_pass_seconds",
        type="integer",
        default=limits_settings.default_seconds(limits_settings.AUDIT_PASS),
        minimum=limits_settings.MIN_SECONDS,
        maximum=3 * limits_settings.default_seconds(limits_settings.AUDIT_PASS),
        step=300,
        affects=(AUDIT,),
        about="How long one primary audit pass may run.",
    ),
    Tunable(
        key="limits.verification_seconds",
        type="integer",
        default=limits_settings.default_seconds(limits_settings.VERIFICATION),
        minimum=limits_settings.MIN_SECONDS,
        maximum=3 * limits_settings.default_seconds(limits_settings.VERIFICATION),
        step=300,
        affects=(VERIFICATION,),
        about="How long one verification may run.",
    ),
    Tunable(
        key="limits.repair_cycle_seconds",
        type="integer",
        default=limits_settings.default_seconds(limits_settings.REPAIR_CYCLE),
        minimum=limits_settings.MIN_SECONDS,
        maximum=3 * limits_settings.default_seconds(limits_settings.REPAIR_CYCLE),
        step=300,
        affects=(REPAIR,),
        about="How long one repair attempt may run.",
    ),
    Tunable(
        key="engine.max_jobs",
        type="integer",
        default=2,  # engine.runner.DEFAULT_MAX_JOBS
        minimum=1,
        maximum=4,
        step=1,
        affects=(AUDIT, VERIFICATION, REPAIR),
        about="How many jobs the Engine runs at once.",
    ),
    Tunable(
        key="engine.max_quota_parks",
        type="integer",
        default=8,  # engine.audit.DEFAULT_MAX_QUOTA_PARKS
        minimum=4,
        maximum=16,
        step=1,
        affects=(AUDIT, VERIFICATION),
        about="How many times one job may wait for quota before it fails.",
    ),
    Tunable(
        key="repair.max_attempts",
        type="integer",
        default=int(DEFAULT_MAX_ATTEMPTS),
        minimum=1,
        maximum=5,
        step=1,
        affects=(REPAIR,),
        about="How many attempts one candidate model gets.",
    ),
    Tunable(
        key="benchmark.lock_wait_seconds",
        type="integer",
        default=600,  # benchmarks.settings.DEFAULT_LOCK_WAIT_SECONDS
        minimum=60,
        maximum=3600,  # benchmarks.settings.MAX_LOCK_WAIT_SECONDS
        step=60,
        affects=(BENCHMARK,),
        about="How long a measurement waits for the measurement lock.",
    ),
    Tunable(
        key="schedules.audit_hour",
        type="integer",
        default=4,  # the hour of engine.schedules.DEFAULT_AUDIT_CRON, "0 4 * * 1"
        minimum=0,
        maximum=23,
        step=1,
        affects=(SCHEDULE,),
        about="The hour of the day an audit starts.",
    ),
)

TUNABLE_BY_KEY: dict[str, Tunable] = {one.key: one for one in TUNABLE}
KEYS: tuple[str, ...] = tuple(one.key for one in TUNABLE)


class LearnedError(ValueError):
    """A value the closed list does not accept: an unknown key, the wrong type, or out of bounds."""


def tunable(key: Any) -> Tunable:
    """One entry of the closed list, or :class:`LearnedError` naming the keys there are."""
    name = str(key or "").strip()
    found = TUNABLE_BY_KEY.get(name)
    if found is None:
        raise LearnedError(f"{name!r} is not a setting the program may tune; it may tune: {', '.join(KEYS)}.")
    return found


def coerce(key: Any, value: Any) -> int:
    """``value`` as the covered setting's own type, inside its bounds, or :class:`LearnedError`.

    The bounds are the entry's, not the configuration's: a learned value stays inside the narrower range the ADR gives
    even where ``config.toml`` would accept more.
    """
    entry = tunable(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise LearnedError(f"{entry.key} must be a whole number, not {value!r}.")
    if value < entry.minimum or value > entry.maximum:
        raise LearnedError(
            f"{entry.key} must be {entry.minimum}..{entry.maximum}, not {value!r}."
        )
    return int(value)


def _clean_text(value: Any, limit: int = MAX_TEXT_CHARS) -> str:
    """One stored sentence, on one line and cut to its bound."""
    from agi_maestro.redaction import redact_text

    text = redact_text(" ".join(str(value or "").split()))
    return text[:limit]


def _log(message: str) -> None:
    """One line about a file the program ignored, on stderr like every other configuration warning."""
    try:
        write_console(f"learned-settings: {message}", error=True)
    except Exception:  # noqa: BLE001 - a warning is never worth an exception on a configuration read
        pass


def settings_path(home: Path | None = None) -> Path:
    """``learned-settings.json`` in the data directory (``home``, else ``paths.app_home()``)."""
    return paths.learned_settings_path(Path(home) if home is not None else paths.app_home())


# The parsed document per file, with the (mtime, size) it was read at: a missing file costs one `stat`, and a file that
# changed is read again. The lock is the only shared state a reader and a writer touch.
_CACHE: dict[str, tuple[tuple[int, int], dict[str, dict[str, Any]]]] = {}
_LOCK = threading.Lock()


def _stamp(path: Path) -> tuple[int, int] | None:
    """The file's modification time and size, or ``None`` when it does not exist (one ``stat``)."""
    try:
        stat = path.stat()
    except OSError:
        return None
    return (stat.st_mtime_ns, stat.st_size)


def _parse(raw: bytes, path: Path) -> dict[str, dict[str, Any]]:
    """The document's values that survive the closed list and its bounds; every other is dropped with a line."""
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        _log(f"ignoring {path.name}: it is not JSON ({exc}).")
        return {}
    if not isinstance(document, Mapping):
        _log(f"ignoring {path.name}: it is not a JSON object.")
        return {}
    if document.get("version") != VERSION:
        _log(f"ignoring {path.name}: it is version {document.get('version')!r}, not {VERSION}.")
        return {}
    values = document.get("values")
    if not isinstance(values, Mapping):
        _log(f"ignoring {path.name}: it names no values.")
        return {}
    kept: dict[str, dict[str, Any]] = {}
    for raw_key, raw_entry in values.items():
        entry = _entry(str(raw_key), raw_entry)
        if entry is not None:
            kept[str(raw_key)] = entry
    return kept


def _entry(key: str, raw: Any) -> dict[str, Any] | None:
    """One stored value as the program wrote it, or ``None`` (with a logged reason) when it is not acceptable."""
    if key not in TUNABLE_BY_KEY:
        _log(f"dropped {key}: it is not a setting the program may tune.")
        return None
    if not isinstance(raw, Mapping) or "value" not in raw:
        _log(f"dropped {key}: it carries no value.")
        return None
    try:
        value = coerce(key, raw.get("value"))
    except LearnedError as exc:
        _log(f"dropped {key}: {exc}")
        return None
    decided_by = str(raw.get("decided_by") or "").strip().lower()
    action_id = str(raw.get("action_id") or "").strip()
    return {
        "value": value,
        "reason": _clean_text(raw.get("reason"), MAX_REASON_CHARS),
        "decided_by": decided_by if decided_by in ("rule", "advisor", "owner") else "rule",
        "action_id": action_id or None,
        "set_at": str(raw.get("set_at") or "").strip() or None,
    }


def load(home: Path | None = None) -> dict[str, dict[str, Any]]:
    """Every learned value, keyed by dotted key; a missing file is ``{}`` and a broken one is ``{}`` plus one line.

    Cached by the file's modification time and size, so the common case — no file at all — is one ``stat`` and no read,
    and a program that writes the file is seen at once.
    """
    path = settings_path(home)
    stamp = _stamp(path)
    if stamp is None:
        with _LOCK:
            _CACHE.pop(str(path), None)
        return {}
    with _LOCK:
        cached = _CACHE.get(str(path))
    if cached is not None and cached[0] == stamp:
        return copy.deepcopy(cached[1])
    try:
        raw = path.read_bytes()
    except OSError as exc:
        _log(f"ignoring {path.name}: {exc}.")
        return {}
    values = _parse(raw, path)
    with _LOCK:
        _CACHE[str(path)] = (stamp, values)
    return copy.deepcopy(values)


def values(home: Path | None = None) -> dict[str, int]:
    """Just the learned numbers, which is what ``paths.load_config`` lays under ``config.toml``."""
    return {key: int(entry["value"]) for key, entry in load(home).items()}


def entry(key: Any, home: Path | None = None) -> dict[str, Any] | None:
    """One learned value with its reason and its date, or ``None`` when the key has none."""
    return load(home).get(str(key or "").strip())


def _document(values: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    """The file's own shape for a set of entries."""
    return {
        "version": VERSION,
        "values": {
            key: {
                "value": int(one["value"]),
                "reason": str(one.get("reason") or ""),
                "decided_by": str(one.get("decided_by") or "rule"),
                "action_id": one.get("action_id"),
                "set_at": one.get("set_at"),
            }
            for key, one in sorted(values.items())
        },
    }


def write(home: Path | None, values_document: Mapping[str, Mapping[str, Any]]) -> Path | None:
    """Write the whole document atomically; an empty one removes the file and answers ``None``.

    The temporary file is made in the target's own directory, so ``os.replace`` is one rename on every platform, and
    the target's permissions are kept where the platform has any.
    """
    path = settings_path(home)
    if not values_document:
        try:
            path.unlink()
        except OSError:
            pass
        with _LOCK:
            _CACHE.pop(str(path), None)
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(_document(values_document), ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    handle, tmp_name = tempfile.mkstemp(prefix=".learned-settings-", suffix=".json", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    with _LOCK:
        _CACHE.pop(str(path), None)
    return path


def set_value(
    home: Path | None,
    key: Any,
    value: Any,
    *,
    reason: str,
    decided_by: str = "rule",
    action_id: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Store one learned value with its reason, its decider, the journal action and the date; answer the entry.

    The write is the whole document, so a second key that changed in the same pass is kept: the caller's edit and the
    file's other entries are merged, never replaced.
    """
    entry_key = tunable(key).key
    number = coerce(entry_key, value)
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    stored = {
        "value": number,
        "reason": _clean_text(reason, MAX_REASON_CHARS),
        "decided_by": str(decided_by or "rule").strip().lower(),
        "action_id": action_id,
        "set_at": moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    }
    document = {key: dict(one) for key, one in load(home).items()}
    document[entry_key] = stored
    write(home, document)
    return stored


def forget(home: Path | None, key: Any) -> bool:
    """Remove one learned value so the owner's file, or the code's default, applies again; ``True`` when it existed."""
    name = str(key or "").strip()
    document = {key: dict(one) for key, one in load(home).items()}
    if document.pop(name, None) is None:
        return False
    write(home, document)
    return True


__all__ = [
    "AUDIT",
    "BENCHMARK",
    "FILE_NAME",
    "KINDS_OF_WORK",
    "KEYS",
    "LearnedError",
    "REPAIR",
    "SCHEDULE",
    "TUNABLE",
    "TUNABLE_BY_KEY",
    "VERIFICATION",
    "VERSION",
    "Tunable",
    "coerce",
    "entry",
    "forget",
    "load",
    "set_value",
    "settings_path",
    "tunable",
    "values",
    "write",
]
