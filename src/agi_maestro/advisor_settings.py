"""The ``[advisor]`` table of config.toml: which backend is the advisor, and which of its models (ADR 0013 §2).

The user names the advisor here, through ``agimaestro setup`` or ``agimaestro advisor set``. A model of that backend
is an escalation candidate when the user policy keeps the backend out of regular work (``[policy] never_worker``) and
the backend can write (``write_mode = FILE_TOOLS``). Without the table the advisor is unknown and nothing is an
escalation.

The table also carries the GUI panel's permission mode, workspace and card expiry (ADR 0019 §3, ADR 0020 §1-§4):
``permission_mode`` is how much the panel's advisor may do on the computer, ``workspace`` is the folders it may do it
in, and ``card_expiry`` is how long a permission card waits for the owner. All three are unset until the owner chooses
them, and a writer that does not name them keeps what the file holds.

``auto_edits`` is the mode ADR 0020 §1 removed: a file that still names it is read as Auto, and
:attr:`AdvisorSettings.migrated_from` says so once, so the Settings screen can tell the owner.

Unknown keys, a wrong type and an unknown backend name are errors, like ``[policy]`` and ``[repair]``: a typo must not
silently turn escalation off, or turn it on for a backend the user did not mean.

:func:`write_advisor_table` is the only writer of the file. It replaces or inserts the ``[advisor]`` table and nothing
else, keeps every other line (comments included), writes atomically, and reads the result back with
:func:`paths.load_config` before it replaces the file: a table the program cannot read is never written.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import paths
from agi_maestro.advisor_permissions import (
    CARD_EXPIRY_CHOICES,
    DEFAULT_CARD_EXPIRY,
    MODE_AUTO,
    MODE_READ,
    MODES,
    is_acting,
    normalize_card_expiry,
    normalize_mode,
    workspace_problems,
)

_KEYS = ("backend", "model", "weekly_report", "permission_mode", "workspace", "card_expiry")
ADVISOR_TABLE = "advisor"


class AdvisorConfigError(ValueError):
    """The [advisor] table of config.toml is malformed."""


@dataclass(frozen=True)
class AdvisorSettings:
    """The ``[advisor]`` table of config.toml.

    ``backend`` is ``None`` when the user named no advisor; ``model`` is an optional model alias (or ref) of that
    backend, and ``None`` leaves the choice to the CLI. ``weekly_report`` is the advisor's report on the weekly job
    (ADR 0013 §3): ``None`` means the user did not say, and the report is on whenever an advisor is set.

    ``permission_mode``, ``workspace`` and ``card_expiry`` are the advisor's permission modes (ADR 0019 §3, ADR 0020
    §1-§4): how much the GUI's panel may do on the computer, the folders it may do it in, and how long a card waits
    for the owner. ``None`` means the user did not set the key, so the effective mode is Read (:attr:`mode`), the
    workspace is empty (:attr:`workspace_folders`) and a card waits forever (:attr:`card_expiry_value`); a writer that
    does not name them keeps what the file already holds.

    ``migrated_from`` is the mode ADR 0020 §1 removed, when the file still names it: ``auto_edits`` is read as Auto,
    and the Settings screen says so once.
    """

    backend: str | None = None
    model: str | None = None
    weekly_report: bool | None = None
    permission_mode: str | None = None
    workspace: tuple[str, ...] | None = None
    card_expiry: str | None = None
    migrated_from: str | None = None

    @classmethod
    def from_config(cls, config: Mapping[str, Any] | None) -> "AdvisorSettings":
        """Read ``[advisor]``. Unknown keys are an error, so a typo cannot silently disable escalation."""
        table = (config or {}).get("advisor", {})
        if not isinstance(table, Mapping):
            raise AdvisorConfigError("[advisor] must be a table.")
        unknown = set(table) - set(_KEYS)
        if unknown:
            raise AdvisorConfigError(f"Unknown [advisor] keys: {sorted(unknown)}.")
        backend = _backend_name(table.get("backend"))
        model = _model_name(table.get("model"), backend)
        mode, migrated = _permission_mode(table.get("permission_mode"))
        return cls(
            backend=backend,
            model=model,
            weekly_report=_weekly_report(table.get("weekly_report")),
            permission_mode=mode,
            workspace=_workspace(table.get("workspace")),
            card_expiry=_card_expiry(table.get("card_expiry")),
            migrated_from=migrated,
        )

    @property
    def weekly_report_enabled(self) -> bool:
        """Whether the weekly job asks the advisor for a report: on unless the user turned it off."""
        return True if self.weekly_report is None else self.weekly_report

    @property
    def mode(self) -> str:
        """The effective permission mode: Read unless the user set another one (ADR 0020 §1)."""
        return self.permission_mode or MODE_READ

    @property
    def workspace_folders(self) -> tuple[str, ...]:
        """The folders the advisor may work in, in the order the user listed them (ADR 0019 §3.2)."""
        return tuple(self.workspace or ())

    @property
    def card_expiry_value(self) -> str:
        """How long a card waits for the owner: ``never`` unless the user set another value (ADR 0020 §4)."""
        return self.card_expiry or DEFAULT_CARD_EXPIRY

    def to_table(self) -> dict[str, Any]:
        """The table as it is written: only the keys the user set."""
        table: dict[str, Any] = {}
        if self.backend is not None:
            table["backend"] = self.backend
        if self.model is not None:
            table["model"] = self.model
        if self.weekly_report is not None:
            table["weekly_report"] = self.weekly_report
        if self.permission_mode is not None:
            table["permission_mode"] = self.permission_mode
        if self.workspace is not None:
            table["workspace"] = list(self.workspace)
        if self.card_expiry is not None:
            table["card_expiry"] = self.card_expiry
        return table


def _backend_name(raw: Any) -> str | None:
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise AdvisorConfigError(f"advisor.backend must be a backend name, not {raw!r}.")
    name = raw.strip().lower()
    known = known_backend_names()
    if name not in known:
        raise AdvisorConfigError(f"advisor.backend must be one of {list(known)}, not {name!r}.")
    return name


def _model_name(raw: Any, backend: str | None) -> str | None:
    """A model alias, or a ``<backend>:<alias>`` ref of the configured backend, kept as the alias the CLI takes."""
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise AdvisorConfigError(f"advisor.model must be a model alias or ref, not {raw!r}.")
    model = raw.strip()
    prefix, sep, slug = model.partition(":")
    if sep:
        if not slug.strip():
            raise AdvisorConfigError(f"advisor.model {model!r} names no model after its backend.")
        if backend is not None and prefix.strip().lower() != backend:
            raise AdvisorConfigError(
                f"advisor.model {model!r} belongs to backend {prefix.strip().lower()!r}, not {backend!r}."
            )
        model = slug.strip()
    if backend is None:
        raise AdvisorConfigError("advisor.model needs advisor.backend: name the backend too.")
    return model


def _weekly_report(raw: Any) -> bool | None:
    """``advisor.weekly_report``: a TOML boolean, or ``None`` when the user did not set it."""
    if raw is None:
        return None
    if not isinstance(raw, bool):
        raise AdvisorConfigError(f"advisor.weekly_report must be true or false, not {raw!r}.")
    return raw


def _permission_mode(raw: Any) -> tuple[str | None, str | None]:
    """``advisor.permission_mode``: one of the four modes, and the removed mode it was read from.

    ``auto_edits`` is the mode ADR 0020 §1 removed: a file that still names it is read as Auto, and the second answer
    is ``auto_edits`` so the Settings screen can say the value was migrated once. Whether the advisor's backend offers
    the mode is a second question, answered from the installed CLI
    (:func:`agi_maestro.advisor_permissions.offered_modes`): the file may name a mode this machine cannot run, and the
    panel then refuses the turn with a message naming the setting instead of failing to read the whole table.
    """
    if raw is None:
        return None, None
    if not isinstance(raw, str) or not raw.strip():
        raise AdvisorConfigError(f"advisor.permission_mode must be a mode name, not {raw!r}.")
    text = raw.strip().lower()
    mode = normalize_mode(text)
    if mode is None:
        raise AdvisorConfigError(
            f"advisor.permission_mode must be one of {list(MODES)}, not {text!r}."
        )
    return mode, (text if text != mode else None)


def _card_expiry(raw: Any) -> str | None:
    """``advisor.card_expiry``: ``10m``, ``1h``, ``24h`` or ``never``, or ``None`` when the user did not set it.

    The default is ``never`` (ADR 0020 §4): a card waits until the owner answers it, so a value the file does not
    name never closes a card.
    """
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw.strip():
        raise AdvisorConfigError(f"advisor.card_expiry must be one of {list(CARD_EXPIRY_CHOICES)}, not {raw!r}.")
    value = normalize_card_expiry(raw)
    if value is None:
        raise AdvisorConfigError(
            f"advisor.card_expiry must be one of {list(CARD_EXPIRY_CHOICES)}, not {raw.strip().lower()!r}."
        )
    return value


def _workspace(raw: Any) -> tuple[str, ...] | None:
    """``advisor.workspace``: a list of absolute folder paths, or ``None`` when the user did not set it.

    Only the shape is checked here: a folder that does not exist, or one the advisor may not work in, is refused where
    the turn is started and where the GUI writes the setting, so a folder that is deleted later never makes the whole
    ``[advisor]`` table unreadable.
    """
    if raw is None:
        return None
    if isinstance(raw, (str, bytes)) or not isinstance(raw, (list, tuple)):
        raise AdvisorConfigError(f"advisor.workspace must be a list of folder paths, not {raw!r}.")
    folders: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise AdvisorConfigError(f"advisor.workspace must be a list of folder paths, not {raw!r}.")
        folder = item.strip()
        if not Path(folder).expanduser().is_absolute():
            raise AdvisorConfigError(f"advisor.workspace: {folder!r} is not an absolute path.")
        folders.append(folder)
    return tuple(folders)


def known_backend_names() -> tuple[str, ...]:
    """The backend names a user may name as the advisor (imported here: the registry imports the backends)."""
    from agi_maestro.backends.registry import KNOWN_BACKEND_NAMES

    return KNOWN_BACKEND_NAMES


def advisor_settings(config: Mapping[str, Any] | None = None) -> AdvisorSettings:
    """The ``[advisor]`` table of config.toml; the file is read only when the caller passes no config."""
    return AdvisorSettings.from_config(paths.load_config() if config is None else config)


# --- writing the table ---------------------------------------------------------------------------------------------

def advisor_table_text(settings: AdvisorSettings, *, newline: str = "\n") -> str:
    """The ``[advisor]`` table as TOML lines, with only the keys the user set."""
    lines = [f"[{ADVISOR_TABLE}]"]
    for key, value in settings.to_table().items():
        lines.append(f"{key} = {json.dumps(value, ensure_ascii=False)}")
    return newline.join(lines) + newline


def write_advisor_table(settings: AdvisorSettings, path: Path | None = None) -> Path:
    """Replace or insert only the ``[advisor]`` table of config.toml (ADR 0013 §2).

    Every other line, comments included, is kept. The new text goes to a temporary file next to the target, is read
    back with :func:`paths.load_config`, and is compared with what was asked for and with the tables that were already
    there; only then does it replace the file. A table the program cannot read back is never written, and a writer
    that changed another table writes nothing at all. A write that names ``permission_mode`` or ``workspace`` and
    would leave an acting mode without a usable folder is refused before anything is written (ADR 0019 §3.2).
    """
    target = Path(path) if path is not None else paths.config_path()
    original = _read_text(target)
    before = paths.load_config(target) if target.is_file() else {}
    # A writer that names the mode or the workspace must not leave an acting mode without a usable folder (ADR 0019
    # §3.2); a writer that names neither keeps the file as it is, so a configuration already in that state stays
    # writable and the GUI's panel guides the owner instead.
    names_the_workspace = settings.permission_mode is not None or settings.workspace is not None
    settings = _keep_unset(settings, before)
    if names_the_workspace:
        _refuse_acting_mode_without_workspace(settings)
    newline = "\r\n" if "\r\n" in original else "\n"
    updated = _replace_table(original, advisor_table_text(settings, newline=newline), newline=newline)
    _write_checked(target, updated, expected=settings.to_table(), before=before)
    return target


def _refuse_acting_mode_without_workspace(settings: AdvisorSettings) -> None:
    """Refuse a table that would leave an acting mode with no usable ``[advisor] workspace`` (ADR 0019 §3.2).

    The same rule the GUI's ``config.set`` applies, for the terminal's own writer: every mode but Read works only in
    the folders the owner lists, so a write that names the mode or the workspace and leaves one of them unusable is
    refused before anything is written, with the reason the owner can act on.
    """
    if not is_acting(settings.mode):
        return
    folders = settings.workspace_folders
    if not folders:
        raise AdvisorConfigError(
            f"the '{settings.mode}' permission mode needs `[advisor] workspace`: name the folders the advisor may "
            "work in, or switch the mode to read (ADR 0019 §3.2)."
        )
    problems = workspace_problems(folders)
    if problems:
        raise AdvisorConfigError(
            f"the '{settings.mode}' permission mode needs a usable `[advisor] workspace`: "
            + "; ".join(problems)
            + " (ADR 0019 §3.2)."
        )


def _keep_unset(settings: AdvisorSettings, before: Mapping[str, Any]) -> AdvisorSettings:
    """``settings`` with the keys the file already holds, for every key the caller did not name.

    ``setup`` and ``advisor set`` choose a backend and a model; they must not silently turn the weekly report back on,
    reset the permission mode to Read, drop the workspace or reset the card expiry of a user who set them (ADR 0019
    §3.1-§3.2, ADR 0020 §1-§4). A file that still names ``auto_edits`` is written back as Auto, which is the mode the
    program now reads it as.
    """
    existing = (before.get(ADVISOR_TABLE) or {}) if isinstance(before.get(ADVISOR_TABLE), Mapping) else {}
    changes: dict[str, Any] = {}
    if settings.weekly_report is None and isinstance(existing.get("weekly_report"), bool):
        changes["weekly_report"] = existing["weekly_report"]
    if settings.permission_mode is None and isinstance(existing.get("permission_mode"), str):
        mode, migrated = _permission_mode(existing["permission_mode"])
        if mode is not None:
            changes["permission_mode"] = mode
            changes["migrated_from"] = migrated
    if settings.workspace is None and isinstance(existing.get("workspace"), (list, tuple)):
        changes["workspace"] = tuple(str(item) for item in existing["workspace"])
    if settings.card_expiry is None and isinstance(existing.get("card_expiry"), str):
        value = normalize_card_expiry(existing["card_expiry"])
        if value is not None:
            changes["card_expiry"] = value
    return replace(settings, **changes) if changes else settings


def _read_text(path: Path) -> str:
    """The file's text, or ``""`` when it does not exist. An unreadable file is an error, never an empty file.

    The bytes are decoded as they are, so the file's own line endings survive the rewrite.
    """
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return ""
    except OSError as exc:
        raise paths.ConfigError(f"{path}: {exc}") from exc
    return raw.decode("utf-8-sig")


def _replace_table(text: str, table_text: str, *, newline: str = "\n") -> str:
    """``text`` with its ``[advisor]`` table replaced, or the table appended when there is none."""
    lines = text.splitlines(keepends=True)
    span = _table_span(lines)
    if span is None:
        body = text
        if body and not body.endswith(("\n", "\r")):
            body += newline
        if body.strip():
            body += newline
        return body + table_text
    start, end = span
    tail = "".join(lines[end:])
    return "".join(lines[:start]) + table_text + (newline if tail else "") + tail


def _table_span(lines: list[str]) -> tuple[int, int] | None:
    """The line range of the ``[advisor]`` table: its header through the line before the next table's comment block.

    A line inside a multi-line string is not a table header, so a prompt or a comment that holds one is left alone.
    The comments and blank lines directly above the next header introduce that table, not this one, so they stay with
    it. The read-back check in :func:`write_advisor_table` is what makes a wrong guess harmless: it refuses to write.
    """
    start: int | None = None
    in_multiline: str | None = None
    for index, line in enumerate(lines):
        if in_multiline is not None:
            if line.count(in_multiline) % 2 == 1:
                in_multiline = None
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            if start is not None:
                return start, _table_end(lines, index)
            if _is_advisor_header(stripped):
                start = index
            continue
        for delimiter in ('"""', "'''"):
            if line.count(delimiter) % 2 == 1:
                in_multiline = delimiter
                break
    if start is None:
        return None
    return start, len(lines)


def _table_end(lines: list[str], header_index: int) -> int:
    """The end of a table: the line before the comments and blank lines that introduce the next table.

    ``lines[header_index]`` is the next table's header; the comment block right above it describes that table, so
    replacing the table before it must keep the block. The walk stops at the table's own header, which is neither
    blank nor a comment.
    """
    end = header_index
    while end > 0:
        previous = lines[end - 1].strip()
        if previous and not previous.startswith("#"):
            break
        end -= 1
    return end


def _is_advisor_header(stripped: str) -> bool:
    """Whether a stripped line is the ``[advisor]`` header (a trailing comment is allowed, a sub-table is not)."""
    if stripped.startswith("[["):
        return False
    close = stripped.find("]")
    if close < 0:
        return False
    return stripped[1:close].strip() == ADVISOR_TABLE


def _write_checked(target: Path, text: str, *, expected: Mapping[str, Any], before: Mapping[str, Any]) -> None:
    """Write ``text`` to a temporary file, read it back, compare, and only then replace ``target``."""
    target.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp_name = tempfile.mkstemp(prefix=".config-", suffix=".toml", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        after = paths.load_config(tmp)  # exactly what the program will read
        if dict(after.get(ADVISOR_TABLE) or {}) != dict(expected):
            raise RuntimeError(
                f"the [advisor] table did not read back as written ({after.get(ADVISOR_TABLE)!r} != {dict(expected)!r}); "
                "config.toml was not changed."
            )
        others_before = {key: value for key, value in before.items() if key != ADVISOR_TABLE}
        others_after = {key: value for key, value in after.items() if key != ADVISOR_TABLE}
        if others_before != others_after:
            raise RuntimeError("writing [advisor] would change another table; config.toml was not changed.")
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
