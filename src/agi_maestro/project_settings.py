"""Per-project settings: approval mode, delivery, the control plane's test command and the fix mode.

The terminal's `project-settings set` and the GUI's ``project.settings`` family (ADR 0018 §2, §3) are the two ways to
change them, and they share this module's two functions: :func:`parse_test_command` splits a command line the way the
terminal always has, and :func:`validate_changes` is the one validation — the type, the bounds, the choices and the
catalog lookup — that :func:`set_settings` itself runs, so a value the terminal refuses is refused at the GUI's preview
before anything is written.

``approval_mode``
    ``simple`` (default): the agent lists the APPLY findings in the chat and, after the user's explicit yes,
    starts the fix with ``agimaestro_start_execution(chat_approved=true)``. ``strict``: a terminal approval
    (``agimaestro approve``) is required; the agent then starts with only ``project_key`` (no ID to copy).
    Either way the result is only a local review branch; merging stays the user's decision.
``delivery_mode``
    ``local`` (default): the verified fix stays a local review branch. ``pull_request``: the control plane (not
    the agent) pushes it, opens a described PR and reports its GitHub CI result; the merge stays the user's.
    ``auto_merge``: like ``pull_request``, and it also merges when every gate passes; otherwise the PR stays
    open for the user. See ``auto_delivery.py``.
``test_command`` / ``test_timeout_seconds``
    What the control plane runs in the worktree after a fix (JSON list; NULL = detect from the repository).
``test_isolation``
    ``auto`` (default): the tests run in a container when Docker is reachable, else as the user. ``process``:
    always as the user, for a project whose tests cannot run in a container (ADR 0012 §5).
``test_image``
    The Docker image the tests run in (NULL = a language image with the project's dependencies installed).
``allow_reserve_models``
    ``false`` (default): a verification only uses the routing table's ``ACTIVE`` candidates. ``true``: it may fall
    back to the discovery snapshot's ``RESERVE`` models when no ``ACTIVE`` candidate is left (ADR 0011 §5).
``fix_mode``
    ``headless`` (default): an approved execution is fixed by the repair loop, with no chat agent (ADR 0012 §1).
    ``chat``: the chat agent edits the worktree through ``agimaestro_update_finding_execution``, as before.
``audit_profile``
    The project's default audit profile (ADR 0014 §5): a built-in profile or one of the user's ``[profiles.<name>]``.
    NULL means the configuration's ``[audit] default_profile``, and then ``standard``. The scheduled weekly audit uses
    it; an explicit ``--profile`` or an MCP ``profile`` argument wins over it.
``report_publish`` / ``report_publish_path`` / ``report_publish_branch``
    Whether a finished run's report is published into the audited repository (ADR 0020 §6): ``off`` (default) or
    ``on``, the folder inside the repository (a relative POSIX path, ``reports/agi-maestro`` by default) and the
    branch the reports live on (``agi-maestro-reports`` by default, a valid git ref name). Turning it on is a
    Critical change, and a public repository needs the second confirmation the GUI asks for.
``embeddings_remote``
    Whether a finding's redacted text may leave the machine for the remote embedding provider the owner configured
    (ADR 0021 §3): ``allowed`` (default) or ``never``. A project set to ``never`` sends nothing and uses the local
    model, and the deterministic method when that is not available.
``display_name``
    The name the project is shown by. Registering the project again with the same key and path rewrites it, and
    rewrites the cron with it, so the name is also a setting of its own: renaming a project never touches its
    schedule.
"""

from __future__ import annotations

import json
import re
import shlex
import sqlite3
from typing import Any, Mapping

from agi_maestro.ci_check import TEST_ISOLATION_MODES

APPROVAL_MODES = ("simple", "strict")
DELIVERY_MODES = ("local", "pull_request", "auto_merge")
FIX_MODES = ("headless", "chat")
REVIEWABLE_RUN_STATES = ("READY_FOR_REVIEW", "PARTIAL")
# The statuses of a verification run that is still open (``audit_verification_runs``): its audit run is the one a
# verification command acts on when the caller names none, because that is the run a second-pass verification can
# still answer for. A finalized, failed, blocked or stale verification is a closed one.
OPEN_VERIFICATION_STATES = ("PENDING", "DISPATCHING", "RUNNING", "EVIDENCE_VALIDATION")
# Publishing a run's report into the audited repository (ADR 0020 §6): off by default, because a report can carry
# sensitive information. The folder is a relative POSIX path inside the repository and the branch a valid git ref.
REPORT_PUBLISH_MODES = ("off", "on")
REPORT_PUBLISH_DEFAULT_PATH = "reports/agi-maestro"
REPORT_PUBLISH_DEFAULT_BRANCH = "agi-maestro-reports"
# The per-project switch of ADR 0021 §3: whether a finding's redacted text may leave the machine for the remote
# embedding provider the owner configured. ``allowed`` is the default (the owner already consented by adding the
# provider); ``never`` sends nothing and uses the local model, else the deterministic method.
EMBEDDINGS_REMOTE_MODES = ("allowed", "never")
EMBEDDINGS_REMOTE_DEFAULT = "allowed"

# The keys `set_settings` accepts, in the order the terminal's options list them. The GUI's `project.settings` family
# takes exactly these and nothing else, so the two surfaces cannot drift apart (ADR 0018 §2, §3).
SETTINGS_KEYS: tuple[str, ...] = (
    "display_name",
    "approval_mode",
    "delivery_mode",
    "test_command",
    "clear_test_command",
    "test_timeout_seconds",
    "test_isolation",
    "test_image",
    "allow_reserve_models",
    "fix_mode",
    "audit_profile",
    "report_publish",
    "report_publish_path",
    "report_publish_branch",
    "embeddings_remote",
)
# The bounds `set_settings` enforces on the test timeout, in seconds.
TEST_TIMEOUT_MIN_SECONDS = 30
TEST_TIMEOUT_MAX_SECONDS = 7200
# A project's display name is one line of text the GUI has room for: non-empty, and not a paragraph.
MAX_DISPLAY_NAME_CHARS = 200

# A Docker image reference: an optional registry (host, optional port), a lowercase repository path, an optional
# tag and an optional digest. Enough to reject a typo before it reaches `docker run`.
_IMAGE_REFERENCE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?(?::[0-9]+)?/)?"
    r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"
    r"(?:@sha256:[a-f0-9]{64})?$"
)


def is_image_reference(value: str) -> bool:
    """Whether ``value`` is a Docker image reference (``python:3.12-slim``, ``ghcr.io/acme/app:1.2``)."""
    return bool(_IMAGE_REFERENCE.match(value or ""))


def is_report_path(value: str) -> bool:
    """Whether ``value`` is a folder inside the repository: a relative POSIX path, no ``..`` and no leading ``/``.

    The path is what the published files are written under on the reports branch, so it is held to the shape a
    repository path has: ``/`` separators, no empty or ``.``/``..`` segment, no ``.git`` segment (git's ``fsck``
    refuses a tree that carries one), no drive letter, no backslash and no control character, DEL included.
    ``reports/agi-maestro`` is the default.
    """
    text = str(value or "").strip()
    if not text or text.startswith("/") or text.endswith("/"):
        return False
    if "\\" in text or ":" in text or any(ord(character) < 32 or ord(character) == 127 for character in text):
        return False
    return all(
        part and part not in (".", "..") and part.lower() != ".git" for part in text.split("/")
    )


def is_git_ref_name(value: str) -> bool:
    """Whether ``value`` is a branch name git accepts (``git check-ref-format``'s rules, without the refs/ prefix).

    A name that git refuses would fail the push after the commit was built, so it is refused here, at the preview.
    The ``.lock`` rule is per component, as git's is: ``foo.lock/bar`` is refused, not only a name that ends in
    ``.lock``.
    """
    text = str(value or "").strip()
    if not text or text == "@" or text.startswith("-") or text.startswith("/") or text.endswith("/"):
        return False
    if text.endswith(".") or "//" in text or ".." in text or "@{" in text:
        return False
    if any(ord(character) < 32 or ord(character) == 127 for character in text):
        return False
    if any(character in " ~^:?*[\\" for character in text):
        return False
    return all(
        part and not part.startswith(".") and not part.endswith(".lock") for part in text.split("/")
    )


def parse_test_command(text: str) -> list[str]:
    """A command line as the argument list the control plane runs: the terminal's own split.

    ``shlex.split(..., posix=False)`` keeps a Windows path's backslashes, and a token that is entirely quoted loses its
    quotes, so ``python -m pytest -q`` and ``"C:\\Program Files\\py.exe" -m pytest`` both split as the user meant.
    `project-settings set --test-command` and the GUI's ``project.settings`` family both call this function, so the two
    surfaces cannot split one command differently (ADR 0018 §2).
    """
    tokens = shlex.split(str(text or ""), posix=False)
    return [
        token[1:-1] if len(token) > 1 and token[0] == token[-1] and token[0] in "\"'" else token
        for token in tokens
    ]


def _delivery_mode(row: Any, keys: Any) -> str:
    mode = str(row["delivery_mode"] or "local") if "delivery_mode" in keys else "local"
    return mode if mode in DELIVERY_MODES else "local"  # unknown value: fail closed (no merge)


def _test_isolation(row: Any, keys: Any) -> str:
    mode = str(row["test_isolation"] or "auto") if "test_isolation" in keys else "auto"
    return mode if mode in TEST_ISOLATION_MODES else "auto"  # unknown value: the default


def _fix_mode(row: Any, keys: Any) -> str:
    """``headless`` unless the project says otherwise; an unknown stored value is ``chat`` (fail closed: no model
    writes to the worktree without an explicit setting)."""
    mode = str(row["fix_mode"] or "headless") if "fix_mode" in keys else "headless"
    return mode if mode in FIX_MODES else "chat"


def _report_publish(row: Any, keys: Any) -> str:
    """``off`` unless the project says otherwise; an unknown stored value is ``off`` (fail closed: nothing is
    published without an explicit setting)."""
    mode = str(row["report_publish"] or "off") if "report_publish" in keys else "off"
    return mode if mode in REPORT_PUBLISH_MODES else "off"


def _report_path(row: Any, keys: Any) -> str:
    """The folder inside the repository, or the default when the column is absent or no longer valid."""
    value = str(row["report_publish_path"] or "").strip() if "report_publish_path" in keys else ""
    return value if is_report_path(value) else REPORT_PUBLISH_DEFAULT_PATH


def _report_branch(row: Any, keys: Any) -> str:
    """The reports branch, or the default when the column is absent or no longer a valid ref name."""
    value = str(row["report_publish_branch"] or "").strip() if "report_publish_branch" in keys else ""
    return value if is_git_ref_name(value) else REPORT_PUBLISH_DEFAULT_BRANCH


def _embeddings_remote(row: Any, keys: Any) -> str:
    """``allowed`` unless the project says otherwise; an unknown stored value is ``never`` (fail closed: nothing
    leaves the machine without an explicit setting)."""
    mode = (
        str(row["embeddings_remote"] or EMBEDDINGS_REMOTE_DEFAULT)
        if "embeddings_remote" in keys
        else EMBEDDINGS_REMOTE_DEFAULT
    )
    return mode if mode in EMBEDDINGS_REMOTE_MODES else "never"


def _display_name(row: Any, keys: Any, project_key: str) -> str:
    """The name the project is shown by, or its key when the row carries none."""
    value = str(row["display_name"] or "").strip() if "display_name" in keys else ""
    return value or project_key


class ProjectSettingsError(RuntimeError):
    """A project's settings cannot be read: the project is not registered.

    A ``RuntimeError``, so every caller that already catches one keeps working; the API answers it as a ``404``
    (ADR 0018 §2), because the project the request names does not exist.
    """


def get_settings(conn: sqlite3.Connection, project_key: str) -> dict[str, Any]:
    row = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
    if row is None:
        raise ProjectSettingsError(f"Project '{project_key}' is not registered.")
    keys = row.keys()
    mode = str(row["approval_mode"] or "simple") if "approval_mode" in keys else "simple"
    raw_cmd = row["test_command"] if "test_command" in keys else None
    try:
        cmd = json.loads(raw_cmd) if raw_cmd else None
    except ValueError:
        cmd = None
    return {
        "project_key": project_key,
        # The name the project is shown by; a database row without one falls back to the key it is addressed by.
        "display_name": _display_name(row, keys, project_key),
        "approval_mode": mode if mode in APPROVAL_MODES else "strict",  # unknown value: fail closed
        "delivery_mode": _delivery_mode(row, keys),
        "test_command": cmd,
        "test_timeout_seconds": (row["test_timeout_seconds"] if "test_timeout_seconds" in keys else None),
        "test_isolation": _test_isolation(row, keys),
        "test_image": (str(row["test_image"]) if "test_image" in keys and row["test_image"] else None),
        # A database migrated before this setting existed has no column: reserves stay off (fail closed).
        "allow_reserve_models": bool(row["allow_reserve_models"]) if "allow_reserve_models" in keys else False,
        "fix_mode": _fix_mode(row, keys),
        # A database migrated before this setting existed has no column: the configuration decides (ADR 0014 §5).
        "audit_profile": (str(row["audit_profile"]) if "audit_profile" in keys and row["audit_profile"] else None),
        # Publishing a run's report into the audited repository (ADR 0020 §6): off unless the owner turned it on.
        "report_publish": _report_publish(row, keys),
        "report_publish_path": _report_path(row, keys),
        "report_publish_branch": _report_branch(row, keys),
        # Whether a finding's redacted text may leave the machine for the remote embedding provider (ADR 0021 §3).
        "embeddings_remote": _embeddings_remote(row, keys),
        # The per-project model exposure (ADR 0016 §3): ``none`` unless the user set it from a terminal. Read-only
        # here; `agimaestro runtime exposure` is the only way to change it.
        "runtime_exposure": _runtime_exposure(row, keys),
    }


def _runtime_exposure(row: Any, keys: Any) -> str:
    """``none`` unless the project says otherwise; an unknown stored value is ``none`` (fail closed)."""
    from agi_maestro.runtime_signals.usage import DEFAULT_EXPOSURE, EXPOSURE_MODES

    mode = str(row["runtime_exposure"] or DEFAULT_EXPOSURE) if "runtime_exposure" in keys else DEFAULT_EXPOSURE
    return mode if mode in EXPOSURE_MODES else DEFAULT_EXPOSURE


def validate_changes(changes: Mapping[str, Any]) -> dict[str, Any]:
    """The changes ``set_settings`` would apply, validated without writing anything.

    It is the one validation `project-settings set` and the GUI's ``project.settings`` family run, so a value the
    terminal refuses is refused at the GUI's preview, before the password is asked (ADR 0018 §3). The answer holds only
    the keys given, normalized: an empty ``test_image`` or ``audit_profile`` is ``None`` (cleared), and a
    ``test_command`` is the argument list. A key the settings do not have, a value of the wrong type and a value out of
    its bounds are a ``ValueError`` naming the key.
    """
    if not isinstance(changes, Mapping):
        raise ValueError("changes must be an object.")
    unknown = sorted(str(key) for key in changes if str(key) not in SETTINGS_KEYS)
    if unknown:
        raise ValueError(
            f"Unknown project setting(s): {', '.join(unknown)}; the settings are {', '.join(SETTINGS_KEYS)}."
        )
    out: dict[str, Any] = {}
    if "display_name" in changes:
        value = changes["display_name"]
        if not isinstance(value, str):
            raise ValueError("display_name must be the project's name, as text.")
        name = value.strip()
        if not name:
            raise ValueError("display_name must not be empty.")
        if len(name) > MAX_DISPLAY_NAME_CHARS:
            raise ValueError(f"display_name must be at most {MAX_DISPLAY_NAME_CHARS} characters.")
        out["display_name"] = name
    if "approval_mode" in changes:
        value = changes["approval_mode"]
        if value not in APPROVAL_MODES:
            raise ValueError(f"approval_mode must be one of {APPROVAL_MODES}.")
        out["approval_mode"] = str(value)
    if "delivery_mode" in changes:
        value = changes["delivery_mode"]
        if value not in DELIVERY_MODES:
            raise ValueError(f"delivery_mode must be one of {DELIVERY_MODES}.")
        out["delivery_mode"] = str(value)
    if "clear_test_command" in changes:
        value = changes["clear_test_command"]
        if not isinstance(value, bool):
            raise ValueError("clear_test_command must be true or false.")
        out["clear_test_command"] = value
    if "test_command" in changes:
        value = changes["test_command"]
        if not isinstance(value, (list, tuple)) or not value or not all(isinstance(x, str) and x for x in value):
            raise ValueError("test_command must be a non-empty list of arguments.")
        out["test_command"] = [str(argument) for argument in value]
    if "test_timeout_seconds" in changes:
        value = changes["test_timeout_seconds"]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("test_timeout_seconds must be a whole number of seconds.")
        if not TEST_TIMEOUT_MIN_SECONDS <= value <= TEST_TIMEOUT_MAX_SECONDS:
            raise ValueError(
                f"test_timeout_seconds must be between {TEST_TIMEOUT_MIN_SECONDS} and {TEST_TIMEOUT_MAX_SECONDS}."
            )
        out["test_timeout_seconds"] = int(value)
    if "test_isolation" in changes:
        value = changes["test_isolation"]
        if value not in TEST_ISOLATION_MODES:
            raise ValueError(f"test_isolation must be one of {TEST_ISOLATION_MODES}.")
        out["test_isolation"] = str(value)
    if "test_image" in changes:
        value = changes["test_image"]
        if value is not None and not isinstance(value, str):
            raise ValueError("test_image must be a Docker image reference, as text.")
        image = (value or "").strip()
        if image and not is_image_reference(image):
            raise ValueError(f"test_image must be a Docker image reference (e.g. python:3.12-slim), not {value!r}.")
        out["test_image"] = image or None
    if "allow_reserve_models" in changes:
        value = changes["allow_reserve_models"]
        if not isinstance(value, bool):
            raise ValueError("allow_reserve_models must be true or false.")
        out["allow_reserve_models"] = value
    if "fix_mode" in changes:
        value = changes["fix_mode"]
        if value not in FIX_MODES:
            raise ValueError(f"fix_mode must be one of {FIX_MODES}.")
        out["fix_mode"] = str(value)
    if "audit_profile" in changes:
        value = changes["audit_profile"]
        if value is not None and not isinstance(value, str):
            raise ValueError("audit_profile must be a profile name, as text.")
        name = (value or "").strip()
        if name:
            # The profile must exist now: a stored name the catalog does not have would fail every weekly audit later.
            from agi_maestro.audit_catalog import CatalogError, load_profile

            try:
                load_profile(name)
            except CatalogError as exc:
                raise ValueError(f"audit_profile must be a known audit profile: {exc}") from None
        out["audit_profile"] = name or None
    if "report_publish" in changes:
        value = changes["report_publish"]
        if value not in REPORT_PUBLISH_MODES:
            raise ValueError(f"report_publish must be one of {REPORT_PUBLISH_MODES}.")
        out["report_publish"] = str(value)
    if "report_publish_path" in changes:
        value = changes["report_publish_path"]
        if not isinstance(value, str):
            raise ValueError("report_publish_path must be a folder inside the repository, as text.")
        path = value.strip()
        if not is_report_path(path):
            raise ValueError(
                "report_publish_path must be a relative POSIX path inside the repository "
                f"(e.g. {REPORT_PUBLISH_DEFAULT_PATH}), with no '..' and no leading '/'."
            )
        out["report_publish_path"] = path
    if "report_publish_branch" in changes:
        value = changes["report_publish_branch"]
        if not isinstance(value, str):
            raise ValueError("report_publish_branch must be a branch name, as text.")
        branch = value.strip()
        if not is_git_ref_name(branch):
            raise ValueError(
                f"report_publish_branch must be a valid git branch name (e.g. {REPORT_PUBLISH_DEFAULT_BRANCH})."
            )
        out["report_publish_branch"] = branch
    if "embeddings_remote" in changes:
        value = changes["embeddings_remote"]
        if value not in EMBEDDINGS_REMOTE_MODES:
            raise ValueError(f"embeddings_remote must be one of {EMBEDDINGS_REMOTE_MODES}.")
        out["embeddings_remote"] = str(value)
    return out


def set_settings(
    conn: sqlite3.Connection,
    project_key: str,
    *,
    display_name: str | None = None,
    approval_mode: str | None = None,
    delivery_mode: str | None = None,
    test_command: list[str] | None = None,
    clear_test_command: bool = False,
    test_timeout_seconds: int | None = None,
    test_isolation: str | None = None,
    test_image: str | None = None,
    allow_reserve_models: bool | None = None,
    fix_mode: str | None = None,
    audit_profile: str | None = None,
    report_publish: str | None = None,
    report_publish_path: str | None = None,
    report_publish_branch: str | None = None,
    embeddings_remote: str | None = None,
) -> dict[str, Any]:
    """Apply the settings the caller names, and answer the project's settings as they now read.

    Every value goes through :func:`validate_changes` before anything is written, so a refusal leaves the project
    untouched. ``clear_test_command`` wins over ``test_command``, as it does on the terminal's command line.
    """
    get_settings(conn, project_key)  # raises for an unknown project
    changes = validate_changes(
        {
            key: value
            for key, value in {
                "display_name": display_name,
                "approval_mode": approval_mode,
                "delivery_mode": delivery_mode,
                "test_command": test_command,
                "clear_test_command": clear_test_command or None,
                "test_timeout_seconds": test_timeout_seconds,
                "test_isolation": test_isolation,
                "test_image": test_image,
                "allow_reserve_models": allow_reserve_models,
                "fix_mode": fix_mode,
                "audit_profile": audit_profile,
                "report_publish": report_publish,
                "report_publish_path": report_publish_path,
                "report_publish_branch": report_publish_branch,
                "embeddings_remote": embeddings_remote,
            }.items()
            if value is not None
        }
    )
    if "display_name" in changes:
        conn.execute("UPDATE projects SET display_name=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["display_name"], project_key))
    if "approval_mode" in changes:
        conn.execute("UPDATE projects SET approval_mode=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["approval_mode"], project_key))
    if "delivery_mode" in changes:
        conn.execute("UPDATE projects SET delivery_mode=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["delivery_mode"], project_key))
    if changes.get("clear_test_command"):
        conn.execute("UPDATE projects SET test_command=NULL, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (project_key,))
    elif "test_command" in changes:
        conn.execute("UPDATE projects SET test_command=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (json.dumps(changes["test_command"]), project_key))
    if "test_timeout_seconds" in changes:
        conn.execute("UPDATE projects SET test_timeout_seconds=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["test_timeout_seconds"], project_key))
    if "test_isolation" in changes:
        conn.execute("UPDATE projects SET test_isolation=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["test_isolation"], project_key))
    if "test_image" in changes:
        conn.execute("UPDATE projects SET test_image=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["test_image"], project_key))
    if "allow_reserve_models" in changes:
        conn.execute("UPDATE projects SET allow_reserve_models=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (1 if changes["allow_reserve_models"] else 0, project_key))
    if "fix_mode" in changes:
        conn.execute("UPDATE projects SET fix_mode=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["fix_mode"], project_key))
    if "audit_profile" in changes:
        conn.execute("UPDATE projects SET audit_profile=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["audit_profile"], project_key))
    if "report_publish" in changes:
        conn.execute("UPDATE projects SET report_publish=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["report_publish"], project_key))
    if "report_publish_path" in changes:
        conn.execute("UPDATE projects SET report_publish_path=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["report_publish_path"], project_key))
    if "report_publish_branch" in changes:
        conn.execute("UPDATE projects SET report_publish_branch=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["report_publish_branch"], project_key))
    if "embeddings_remote" in changes:
        conn.execute("UPDATE projects SET embeddings_remote=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
                     (changes["embeddings_remote"], project_key))
    return get_settings(conn, project_key)


def latest_reviewable_run(conn: sqlite3.Connection, project_key: str) -> str | None:
    """The newest run whose findings can be decided/applied (what "the last report" means to the user)."""
    row = conn.execute(
        f"""SELECT run_id FROM audit_runs WHERE project_key=? AND status IN ({",".join("?" for _ in REVIEWABLE_RUN_STATES)})
            ORDER BY COALESCE(started_at, '') DESC, rowid DESC LIMIT 1""",
        (project_key, *REVIEWABLE_RUN_STATES),
    ).fetchone()
    return str(row[0]) if row else None


def resolve_run_id(conn: sqlite3.Connection, project_key: str, run_id: str | None) -> str:
    if run_id:
        return run_id
    latest = latest_reviewable_run(conn, project_key)
    if not latest:
        raise RuntimeError(f"Project '{project_key}' has no report waiting for review (READY_FOR_REVIEW).")
    return latest


def latest_verification_open_run(conn: sqlite3.Connection, project_key: str) -> str | None:
    """The newest run of the project whose second-pass verification is still open.

    A verification command reads a run that is being verified, which is not a report waiting for review: a run whose
    verification is ``FINALIZED`` is answered already, and a ``FAILED`` or ``STALE`` one cannot be verified. A run
    counts when it has a verification run in one of :data:`OPEN_VERIFICATION_STATES`.
    """
    row = conn.execute(
        f"""SELECT r.run_id FROM audit_runs r
             WHERE r.project_key=?
               AND EXISTS (SELECT 1 FROM audit_verification_runs v
                            WHERE v.audit_run_id = r.run_id
                              AND v.status IN ({",".join("?" for _ in OPEN_VERIFICATION_STATES)}))
             ORDER BY COALESCE(r.started_at, '') DESC, r.rowid DESC LIMIT 1""",
        (project_key, *OPEN_VERIFICATION_STATES),
    ).fetchone()
    return str(row[0]) if row else None


def pending_terminal_approval(conn: sqlite3.Connection, project_key: str, run_id: str | None) -> Any:
    """The newest unexpired, unused terminal approval (not policy, not chat) for ``run_id`` -- by default the
    latest report waiting for review, so an approval given for an older run is never picked up silently."""
    from datetime import datetime, timezone

    run_id = run_id or latest_reviewable_run(conn, project_key)
    if not run_id:
        return None
    return conn.execute(
        """SELECT * FROM execution_approvals
           WHERE project_key=? AND run_id=? AND status='AUTHORIZED' AND expires_at > ?
             AND execution_id IS NULL
             AND authorized_by NOT LIKE 'policy:%' AND authorized_by != 'chat'
           ORDER BY rowid DESC LIMIT 1""",
        (project_key, run_id, datetime.now(timezone.utc).isoformat()),
    ).fetchone()
