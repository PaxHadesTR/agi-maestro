"""The GUI's password, its lock and its sessions (ADR 0018 §1, §3).

The GUI is served by the Engine on its existing listener, so the only thing that proves a person is at the browser is
a password the owner set on the first visit. This module owns that password and the sessions it gives:

- **The password** is stored as an scrypt hash only (``n = 2^15``, ``r = 8``, ``p = 1``, a random 16-byte salt,
  ``maxmem`` set for those parameters) in ``gui-password.json`` of the data directory, readable by the user only, the
  way ``engine-token`` is written. The first visit creates that file exclusively, so two that race produce one
  password. The password itself is never stored, never logged and never served.
- **The first visit's token** is ``gui-setup-token`` in the data directory, 32 random bytes in URL-safe base64,
  readable by the user only. ``agimaestro gui`` creates it when no password is set and prints it in the URL's
  fragment, which the browser never sends to the server, so only the owner's own OS user can set the first password.
  It is deleted when the password is set and by ``gui --reset-password``, and the API never serves it.
- **The rules** are ADR 0018 §3's: at least eight characters, not one repeated character, not an ascending or
  descending run of letters or digits, and not one of the hundred most common passwords
  (``ui_common_passwords.txt``, package data). A refusal is a rule code (``too_short``, ``repeated``, ``run``,
  ``common``) the GUI translates, plus an English message.
- **The lock** is five wrong passwords, then fifteen minutes from the fifth. The counter lives in ``gui-lock.json``,
  so an Engine restart keeps it, and a correct password resets it. While locked every check fails with ``locked``
  without computing scrypt at all.
- **The sessions** live in the Engine's memory only: ``sha256(cookie value) -> {created, last_used, epoch}``. The
  cookie value is 32 random bytes in URL-safe base64; the cookie is ``HttpOnly; SameSite=Strict; Path=/`` with no
  ``Secure`` (plain HTTP on loopback) and no ``Domain``. A session ends after twelve hours without use, seven days
  after creation, when its epoch is older than ``gui-epoch``, and on sign-out. The Engine's restart clears them all.
- **The elevation window** (ADR 0019 §2.2) belongs to one session: a correct GUI password at sign-in, at a Critical or
  Off-machine commit, or at ``POST /ui/api/elevate`` opens ten minutes in which the advisor's permission cards can be
  answered and an acting turn started without asking again. Sign-out, the lock and the end of the session close it,
  and it never skips the password of a Critical or Off-machine operation.

Every function takes the data directory explicitly and a ``clock`` seam, so a test never sleeps and never touches a
real installation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import notifications, osplatform, paths

# The scrypt parameters of ADR 0018 §3: n = 2^15, r = 8, p = 1, a 16-byte salt and a 64-byte hash.
SCRYPT_N = 32768
SCRYPT_R = 8
SCRYPT_P = 1
# 64 MiB: enough for n = 2^15 and r = 8 (128 * n * r is 32 MiB) with room for the implementation's own buffers.
SCRYPT_MAXMEM = 64 * 1024 * 1024
SALT_BYTES = 16
HASH_BYTES = 64
SCHEME = "scrypt"

# The rules of ADR 0018 §3.
MIN_LENGTH = 8
MAX_ATTEMPTS = 5
LOCK_SECONDS = 15 * 60

# The session's life: twelve hours without use, seven days in any case (ADR 0018 §1).
SESSION_IDLE_SECONDS = 12 * 60 * 60
SESSION_MAX_SECONDS = 7 * 24 * 60 * 60
SESSION_BYTES = 32
COOKIE_NAME = "agm_session"

# The elevation window (ADR 0019 §2.2): ten minutes from a correct password, for one session. It is what lets the
# advisor's permission cards be answered and an acting turn be started without asking again; it never skips the
# password of a Critical or Off-machine operation.
ELEVATION_SECONDS = 10 * 60

# The rule codes the GUI translates; the message is the English fallback.
TOO_SHORT = "too_short"
REPEATED = "repeated"
RUN = "run"
COMMON = "common"

RULE_MESSAGES: dict[str, str] = {
    TOO_SHORT: f"The password must be at least {MIN_LENGTH} characters long.",
    REPEATED: "The password must not be one character repeated.",
    RUN: "The password must not be an ascending or descending run of letters or digits.",
    COMMON: "The password is one of the most common ones; choose another.",
}

# The outbox row's project key: the GUI is the Engine's own surface, not a project's.
PROJECT_KEY = "_gui"

# The one timestamp shape the files use: UTC, seconds, the same shape as the tables' CURRENT_TIMESTAMP.
STAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

# The lock around `verify`'s read-check-write: the Engine is one process, so one lock is enough to make the counter
# of ADR 0018 §3 count every parallel guess instead of letting them all read the same number.
_VERIFY_LOCK = threading.Lock()


class GuiAuthError(ValueError):
    """A GUI password action that cannot be done: the message says why, and ``rule`` names the rule if there is one."""

    def __init__(self, message: str, *, rule: str | None = None) -> None:
        super().__init__(message)
        self.rule = rule


# --- small helpers ---------------------------------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _now(clock: Callable[[], Any] | None = None) -> datetime:
    """The clock's answer as an aware UTC datetime; a naive one is read as UTC."""
    value = (clock or _utcnow)()
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    return _utcnow()


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(STAMP_FORMAT)


def _parse(value: Any) -> datetime | None:
    """A stored timestamp as an aware UTC datetime, or ``None`` when it is missing or unreadable."""
    if not value:
        return None
    try:
        return datetime.strptime(str(value), STAMP_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def rule_message(code: str | None) -> str:
    """The English message of a rule code; an unknown code gets the generic one."""
    return RULE_MESSAGES.get(str(code or ""), "The password does not meet the rules.")


@lru_cache(maxsize=1)
def common_passwords() -> frozenset[str]:
    """The built-in list of the hundred most common passwords, lower-cased (package data, ADR 0018 §3)."""
    from importlib import resources

    text = resources.files("agi_maestro").joinpath("ui_common_passwords.txt").read_text(encoding="utf-8")
    return frozenset(
        line.strip().lower()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )


def _is_run(value: str) -> bool:
    """Whether every character steps by one in the same direction (``12345678``, ``abcdefgh``, ``87654321``)."""
    if len(value) < 2:
        return False
    steps = {ord(second) - ord(first) for first, second in zip(value, value[1:])}
    return steps in ({1}, {-1})


def password_rules(pw: str) -> str | None:
    """The rule a password breaks, as a code, or ``None`` when it passes (ADR 0018 §3).

    The order is the one the GUI shows: too short, one repeated character, a run, then the common list.
    """
    value = str(pw or "")
    if len(value) < MIN_LENGTH:
        return TOO_SHORT
    if len(set(value)) == 1:
        return REPEATED
    if _is_run(value):
        return RUN
    if value.lower() in common_passwords():
        return COMMON
    return None


# --- the password file ------------------------------------------------------------------------------------------------

def _write_private(target: Path, text: str) -> None:
    """Write a file readable by the user only, atomically, the way ``engine-token`` is written.

    The mode restricts nothing on Windows, where access is decided by ACLs: the platform layer sets the user-only
    permission on the empty file, before the content is written, so the plaintext never sits in a file another account
    can read. On POSIX a failure is an error; on Windows it is logged, because ADR 0007 puts same-user processes in
    scope anyway.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if not osplatform.restrict_to_user(tmp) and not osplatform.IS_WINDOWS:
                raise OSError(f"The file could not be restricted to the user: {tmp}")
            handle.write(text)
        # Windows refuses to replace a file another process has open for reading; a reader is brief, so retry.
        for attempt in range(5):
            try:
                os.replace(tmp, target)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.05)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _create_private(target: Path, text: str) -> None:
    """Create a file readable by the user only, and fail when it already exists.

    The create is exclusive (``O_CREAT | O_EXCL``, mode ``0o600``): two first visits that both pass ``is_set`` cannot
    both write, so the loser's password never replaces the winner's (ADR 0018 §3). The mode restricts nothing on
    Windows, where the platform layer sets the user-only permission on the empty file before the content is written,
    exactly as :func:`_write_private` does.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            if not osplatform.restrict_to_user(target) and not osplatform.IS_WINDOWS:
                raise OSError(f"The file could not be restricted to the user: {target}")
            handle.write(text)
    except BaseException:
        try:
            target.unlink()
        except OSError:
            pass
        raise


def _read_password(home: Path | str) -> dict[str, Any] | None:
    """The stored password document, or ``None`` when no password is set or the file cannot be read."""
    try:
        raw = paths.gui_password_path(Path(home)).read_text(encoding="utf-8")
    except (FileNotFoundError, OSError):
        return None
    try:
        document = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(document, dict) or not document.get("hash") or not document.get("salt"):
        return None
    return document


def is_set(home: Path | str) -> bool:
    """Whether a GUI password is set."""
    return _read_password(home) is not None


# --- the one-time setup token -----------------------------------------------------------------------------------------

def setup_token_path(home: Path | str) -> Path:
    """The one-time setup token's file, in the data directory (ADR 0018 §1)."""
    return paths.gui_setup_token_path(Path(home))


def ensure_setup_token(home: Path | str) -> str | None:
    """The one-time token the first visit needs, or ``None`` when a password is already set.

    The token is what proves the caller is the owner's own OS user: only that user can read the file, and only
    ``agimaestro gui`` prints it, in the URL's fragment, which the browser never sends to the server. It is created
    when it is missing, written atomically and readable by the user only, the way ``engine-token`` is written, and it
    is deleted when the password is set, so a second first visit needs a fresh ``agimaestro gui``.
    """
    if is_set(home):
        return None
    target = setup_token_path(home)
    try:
        existing = target.read_text(encoding="utf-8").strip()
    except (FileNotFoundError, OSError):
        existing = ""
    if existing:
        return existing
    token = secrets.token_urlsafe(32)
    _write_private(target, f"{token}\n")
    return token


def check_setup_token(home: Path | str, presented: Any) -> bool:
    """Whether a presented setup token is the one the file holds, compared in constant time.

    A missing or unreadable file and a missing or empty value are all ``False``: a caller without the token learns
    nothing about the password, and the comparison is on bytes, so it never leaks the token's length either.
    """
    try:
        expected = setup_token_path(home).read_text(encoding="utf-8").strip()
    except (FileNotFoundError, OSError):
        return False
    value = str(presented or "").strip()
    if not expected or not value:
        return False
    return hmac.compare_digest(value.encode("utf-8"), expected.encode("utf-8"))


def _clear_setup_token(home: Path | str) -> None:
    """Remove the one-time setup token: the password is set, so nothing may set it again (ADR 0018 §1)."""
    try:
        setup_token_path(home).unlink()
    except OSError:
        pass


def set_at(home: Path | str) -> str | None:
    """When the GUI password was set, as the stored timestamp, or ``None`` when none is set."""
    document = _read_password(home)
    return str(document.get("set_at")) if document and document.get("set_at") else None


def hash_password(pw: str, *, salt: bytes | None = None, now: datetime | None = None) -> dict[str, Any]:
    """The stored document: the scheme, the parameters, the salt, the hash and when it was set."""
    material = salt if salt is not None else secrets.token_bytes(SALT_BYTES)
    derived = hashlib.scrypt(
        str(pw).encode("utf-8"),
        salt=material,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=SCRYPT_MAXMEM,
        dklen=HASH_BYTES,
    )
    return {
        "scheme": SCHEME,
        "n": SCRYPT_N,
        "r": SCRYPT_R,
        "p": SCRYPT_P,
        "salt": material.hex(),
        "hash": derived.hex(),
        "set_at": _stamp(now or _utcnow()),
    }


def _matches(document: Mapping[str, Any], pw: str) -> bool:
    """Whether a password matches the stored hash, compared with ``hmac.compare_digest``."""
    try:
        salt = bytes.fromhex(str(document.get("salt") or ""))
        expected = bytes.fromhex(str(document.get("hash") or ""))
        n = int(document.get("n") or SCRYPT_N)
        r = int(document.get("r") or SCRYPT_R)
        p = int(document.get("p") or SCRYPT_P)
    except (TypeError, ValueError):
        return False
    if not salt or not expected:
        return False
    try:
        derived = hashlib.scrypt(
            str(pw).encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=len(expected)
        )
    except (ValueError, MemoryError):
        # A file whose parameters cannot be honoured is not a password this program can check.
        return False
    return hmac.compare_digest(derived, expected)


def _write_password(
    home: Path | str, pw: str, *, now: datetime | None = None, create: bool = False
) -> dict[str, Any]:
    """The stored document, written atomically; ``create`` makes the write the first visit's exclusive create."""
    document = hash_password(pw, now=now)
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    target = paths.gui_password_path(Path(home))
    if create:
        _create_private(target, text)
    else:
        _write_private(target, text)
    return document


# --- the lock ---------------------------------------------------------------------------------------------------------

def _read_lock(home: Path | str) -> dict[str, Any]:
    try:
        raw = paths.gui_lock_path(Path(home)).read_text(encoding="utf-8")
    except (FileNotFoundError, OSError):
        return {}
    try:
        document = json.loads(raw)
    except ValueError:
        return {}
    return document if isinstance(document, dict) else {}


def _write_lock(home: Path | str, document: Mapping[str, Any]) -> None:
    _write_private(
        paths.gui_lock_path(Path(home)), json.dumps(dict(document), indent=2, sort_keys=True) + "\n"
    )


def _clear_lock(home: Path | str) -> None:
    """Remove the counter file: a reset starts from zero, and a missing file is already zero."""
    try:
        paths.gui_lock_path(Path(home)).unlink()
    except OSError:
        pass


def locked_until(home: Path | str, *, clock: Callable[[], Any] | None = None) -> str | None:
    """The time the lock ends, or ``None`` when the GUI is not locked."""
    until = _parse(_read_lock(home).get("locked_until"))
    if until is None or until <= _now(clock):
        return None
    return _stamp(until)


def attempts_left(home: Path | str) -> int:
    """How many wrong passwords are left before the lock engages."""
    lock = _read_lock(home)
    try:
        used = int(lock.get("attempts") or 0)
    except (TypeError, ValueError):
        used = 0
    return max(0, MAX_ATTEMPTS - used)


def _notify(
    db_path: Path | str | None,
    event: str,
    title: str,
    *,
    ids: Mapping[str, Any] | None = None,
    severity: str = notifications.INFO,
    clock: Callable[[], Any] | None = None,
) -> None:
    """One outbox row for a GUI event; a missing database or a failed write never fails the action."""
    if db_path is None:
        return
    try:
        notifications.notify(
            Path(db_path),
            event=event,
            project_key=PROJECT_KEY,
            severity=severity,
            title=title,
            ids=dict(ids or {}),
            link=None,
            now=_now(clock),
        )
    except Exception:  # noqa: BLE001 - the outbox is a record, never a reason to fail the action
        return


# --- setting, changing and checking the password ----------------------------------------------------------------------

def set_password(
    home: Path | str,
    pw: str,
    *,
    db_path: Path | str | None = None,
    clock: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Set the GUI password when none is set, and raise ``GUI_PASSWORD_SET`` (ADR 0018 §3).

    A password that is already set is refused: only ``agimaestro gui --reset-password`` takes it back, and that is a
    terminal command. A password that breaks a rule raises :class:`GuiAuthError` with the rule's code. The file is
    created exclusively, so two first visits that race produce one password: the loser raises the same refusal and
    writes no notification. The one-time setup token is deleted with the same write, so the token that set this
    password can never set another (ADR 0018 §1).
    """
    if is_set(home):
        raise GuiAuthError("A GUI password is already set.")
    rule = password_rules(pw)
    if rule is not None:
        raise GuiAuthError(rule_message(rule), rule=rule)
    try:
        document = _write_password(home, pw, now=_now(clock), create=True)
    except FileExistsError as exc:
        # Another first visit created the file between the check above and this create: this one lost the race.
        raise GuiAuthError("A GUI password is already set.") from exc
    _clear_lock(home)
    _clear_setup_token(home)
    _notify(
        db_path,
        notifications.GUI_PASSWORD_SET,
        "The GUI password was set",
        ids={"set_at": document["set_at"]},
        clock=clock,
    )
    return document


def verify(
    home: Path | str,
    pw: str,
    *,
    db_path: Path | str | None = None,
    clock: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Check a password against the stored hash, counting a wrong one toward the lock (ADR 0018 §3).

    The answer is ``{"ok", "error", "attempts_left", "locked_until"}``: ``error`` is ``None``, ``wrong_password``,
    ``locked`` or ``not_set``. While the lock is on, the answer is ``locked`` with its end and scrypt is never
    computed, so a locked GUI costs nothing to refuse. The fifth wrong password locks for fifteen minutes from it and
    raises ``GUI_LOCKED``; a correct one resets the counter.

    The whole read-check-write runs under one module-level lock: the Engine is one process, and two guesses that both
    read the same count would each write one more, so five parallel wrong passwords could be counted as one and the
    lock would never engage (ADR 0018 §3). The CLI's ``gui`` paths that touch the same files take no lock of their
    own, so this one is never held twice.
    """
    with _VERIFY_LOCK:
        return _verify(home, pw, db_path=db_path, clock=clock)


def _verify(
    home: Path | str,
    pw: str,
    *,
    db_path: Path | str | None = None,
    clock: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """The body of :func:`verify`, under its lock."""
    now = _now(clock)
    document = _read_password(home)
    if document is None:
        return {"ok": False, "error": "not_set", "attempts_left": None, "locked_until": None}
    lock = _read_lock(home)
    until = _parse(lock.get("locked_until"))
    if until is not None and until > now:
        return {"ok": False, "error": "locked", "attempts_left": 0, "locked_until": _stamp(until)}
    # A lock that has run out starts the count again: the fifth wrong password of the next round locks again.
    used = 0 if until is not None else _attempts(lock)
    if _matches(document, pw):
        _write_lock(home, {"attempts": 0, "locked_until": None, "updated_at": _stamp(now)})
        return {"ok": True, "error": None, "attempts_left": MAX_ATTEMPTS, "locked_until": None}
    used += 1
    if used >= MAX_ATTEMPTS:
        until = now + timedelta(seconds=LOCK_SECONDS)
        _write_lock(home, {"attempts": used, "locked_until": _stamp(until), "updated_at": _stamp(now)})
        _notify(
            db_path,
            notifications.GUI_LOCKED,
            f"The GUI was locked after {MAX_ATTEMPTS} wrong passwords",
            ids={"locked_until": _stamp(until)},
            severity=notifications.WARNING,
            clock=clock,
        )
        return {"ok": False, "error": "locked", "attempts_left": 0, "locked_until": _stamp(until)}
    _write_lock(home, {"attempts": used, "locked_until": None, "updated_at": _stamp(now)})
    return {
        "ok": False,
        "error": "wrong_password",
        "attempts_left": MAX_ATTEMPTS - used,
        "locked_until": None,
    }


def _attempts(lock: Mapping[str, Any]) -> int:
    try:
        return max(0, int(lock.get("attempts") or 0))
    except (TypeError, ValueError):
        return 0


def change_password(
    home: Path | str,
    current: str,
    new: str,
    *,
    db_path: Path | str | None = None,
    clock: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Change the password after checking the current one; every session ends (the epoch is bumped).

    The answer is :func:`verify`'s, plus ``rule`` when the new password breaks one. A wrong current password counts
    toward the lock exactly as a wrong sign-in does.
    """
    result = verify(home, current, db_path=db_path, clock=clock)
    if not result.get("ok"):
        return {**result, "rule": None}
    rule = password_rules(new)
    if rule is not None:
        return {
            "ok": False,
            "error": "password_rule",
            "rule": rule,
            "attempts_left": result.get("attempts_left"),
            "locked_until": None,
        }
    document = _write_password(home, new, now=_now(clock))
    bump_epoch(home)
    return {
        "ok": True,
        "error": None,
        "rule": None,
        "attempts_left": MAX_ATTEMPTS,
        "locked_until": None,
        "set_at": document["set_at"],
    }


def reset_password(
    home: Path | str,
    *,
    db_path: Path | str | None = None,
    clock: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Delete the password, clear the lock and bump the epoch: every session ends (ADR 0018 §3).

    This is what ``agimaestro gui --reset-password`` runs, after its terminal gate. The next visit sets a new
    password, and ``GUI_PASSWORD_RESET`` records that it happened. The one-time setup token is deleted too, so the
    next ``agimaestro gui`` issues a fresh one (ADR 0018 §1).
    """
    target = paths.gui_password_path(Path(home))
    removed = False
    try:
        target.unlink()
        removed = True
    except FileNotFoundError:
        removed = False
    except OSError as exc:
        raise GuiAuthError(f"The GUI password file could not be removed: {exc}") from exc
    _clear_lock(home)
    _clear_setup_token(home)
    epoch = bump_epoch(home)
    _notify(
        db_path,
        notifications.GUI_PASSWORD_RESET,
        "The GUI password was reset",
        ids={"epoch": str(epoch)},
        severity=notifications.WARNING,
        clock=clock,
    )
    return {"status": "RESET", "removed": removed, "epoch": epoch}


# --- the epoch --------------------------------------------------------------------------------------------------------

def read_epoch(home: Path | str) -> int:
    """The current session epoch; a missing or unreadable file is epoch 0."""
    try:
        text = paths.gui_epoch_path(Path(home)).read_text(encoding="utf-8").strip()
    except (FileNotFoundError, OSError):
        return 0
    try:
        return max(0, int(text))
    except ValueError:
        return 0


def bump_epoch(home: Path | str) -> int:
    """End every session at its next request: the epoch is one higher, and a session carries the one it was born in."""
    value = read_epoch(home) + 1
    _write_private(paths.gui_epoch_path(Path(home)), f"{value}\n")
    return value


def logout_all(home: Path | str) -> dict[str, Any]:
    """``agimaestro gui --logout-all``: every session ends at its next request, and the answer names the new epoch.

    The one function the command and the GUI's ``gui.logout_all`` operation share, so the two surfaces cannot
    disagree about what signing out everywhere is (ADR 0019 §2.1).
    """
    epoch = bump_epoch(home)
    return {"status": "LOGGED_OUT_ALL", "epoch": epoch}


# --- the sessions -----------------------------------------------------------------------------------------------------

def _digest(value: str) -> str:
    """The only thing the Engine keeps of a cookie value: its SHA-256."""
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


class SessionStore:
    """The Engine's in-memory GUI sessions (ADR 0018 §1).

    ``sha256(cookie value) -> {created, last_used, epoch}`` and nothing else: the cookie value itself is never kept,
    so a memory dump of the Engine does not hand out a session. The store is per Engine process, so a restart clears
    every session, and ``gui-epoch`` is what ends them without a restart.

    A session also carries its elevation window (ADR 0019 §2.2): the moment a correct GUI password opened it. The
    window belongs to one session, so signing out, the end of the session and the Engine's restart close it, and the
    lock closes it too (:meth:`elevated_until` reads the lock).
    """

    def __init__(self, home: Path | str, *, clock: Callable[[], Any] | None = None) -> None:
        self.home = Path(home)
        self.clock = clock or _utcnow
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def create(self) -> str:
        """A new session, and the cookie value that names it: 32 random bytes in URL-safe base64."""
        value = secrets.token_urlsafe(SESSION_BYTES)
        now = _now(self.clock)
        with self._lock:
            self._sessions[_digest(value)] = {
                "created": now,
                "last_used": now,
                "epoch": read_epoch(self.home),
                "elevated_until": None,
            }
        return value

    def _live(self, value: str | None, now: datetime) -> dict[str, Any] | None:
        """The stored session a cookie value names when it is still valid, without counting the read as use."""
        if not value:
            return None
        session = self._sessions.get(_digest(value))
        if session is None:
            return None
        if int(session.get("epoch") or 0) < read_epoch(self.home):
            return None
        if (now - session["last_used"]).total_seconds() > SESSION_IDLE_SECONDS:
            return None
        if (now - session["created"]).total_seconds() > SESSION_MAX_SECONDS:
            return None
        return session

    def lookup(self, value: str | None) -> dict[str, Any] | None:
        """The session a cookie value names, or ``None`` when it is unknown, idle, too old or from an older epoch.

        A valid lookup counts as use: ``last_used`` moves to now, which is what the twelve-hour idle limit measures.
        """
        if not value:
            return None
        key = _digest(value)
        now = _now(self.clock)
        with self._lock:
            session = self._sessions.get(key)
            if session is None:
                return None
            if int(session.get("epoch") or 0) < read_epoch(self.home):
                del self._sessions[key]
                return None
            if (now - session["last_used"]).total_seconds() > SESSION_IDLE_SECONDS:
                del self._sessions[key]
                return None
            if (now - session["created"]).total_seconds() > SESSION_MAX_SECONDS:
                del self._sessions[key]
                return None
            session["last_used"] = now
            return dict(session)

    def elevate(self, value: str | None, *, seconds: int = ELEVATION_SECONDS) -> str | None:
        """Open one session's elevation window and answer when it ends, or ``None`` for a session that is gone.

        A correct GUI password calls this: at sign-in, at a Critical or Off-machine commit, and at
        ``POST /ui/api/elevate`` (ADR 0019 §2.2). A second call moves the window to ten minutes from now.
        """
        now = _now(self.clock)
        with self._lock:
            session = self._live(value, now)
            if session is None:
                return None
            until = now + timedelta(seconds=max(0, int(seconds)))
            session["elevated_until"] = until
            return until.isoformat()

    def elevated_until(self, value: str | None) -> str | None:
        """When one session's elevation window ends, or ``None`` when it is closed.

        The window is closed when the session is gone (sign-out, the end of the session, an older epoch), when its ten
        minutes have passed, and while the GUI is locked: the lock of ADR 0018 §3 closes it (ADR 0019 §2.2).
        """
        now = _now(self.clock)
        with self._lock:
            session = self._live(value, now)
            if session is None:
                return None
            until = session.get("elevated_until")
            if not isinstance(until, datetime) or until <= now:
                return None
        if locked_until(self.home, clock=self.clock) is not None:
            return None
        return until.isoformat()

    def end(self, value: str | None) -> bool:
        """End one session; ``False`` when the value named none."""
        if not value:
            return False
        with self._lock:
            return self._sessions.pop(_digest(value), None) is not None

    def end_all(self) -> int:
        """End every session and return how many there were."""
        with self._lock:
            count = len(self._sessions)
            self._sessions.clear()
            return count

    def count(self) -> int:
        """How many sessions the Engine holds."""
        with self._lock:
            return len(self._sessions)


# --- the cookie -------------------------------------------------------------------------------------------------------

def cookie_header(value: str) -> str:
    """The session cookie: ``HttpOnly``, ``SameSite=Strict``, ``Path=/``, and no ``Secure`` or ``Domain``.

    ``Secure`` is absent because the GUI is plain HTTP on loopback (ADR 0018 §1), and ``Domain`` because the cookie
    belongs to this listener and nothing else.
    """
    return f"{COOKIE_NAME}={value}; HttpOnly; SameSite=Strict; Path=/"


def clear_cookie_header() -> str:
    """The cookie that ends a session in the browser."""
    return f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"


def cookie_values(header: str | None) -> list[str]:
    """Every value of the session cookie in a ``Cookie`` header, in the order the browser sent them.

    Cookies ignore ports, so another service on ``127.0.0.1`` can set ``agm_session=<junk>; Path=/ui`` and the browser
    sends it before the real one. The session is therefore whichever value the Engine's store knows, never simply the
    first one (ADR 0018 §1).
    """
    if not header:
        return []
    values: list[str] = []
    for part in str(header).split(";"):
        name, _, value = part.partition("=")
        if name.strip() == COOKIE_NAME:
            candidate = value.strip()
            if candidate:
                values.append(candidate)
    return values


def cookie_value(header: str | None) -> str | None:
    """The first session value of a ``Cookie`` header, or ``None`` when it carries none."""
    values = cookie_values(header)
    return values[0] if values else None
