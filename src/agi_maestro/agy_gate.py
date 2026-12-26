"""The agy tool gate: the allow-list hook of a write dispatch (ADR 0012 §2).

agy runs the hooks named in ``<workspace>/.agents/hooks.json``. Before every tool call it runs the ``PreToolUse``
hook with one JSON object on stdin and reads one JSON object on stdout::

    {"toolCall": {"name": "read_file", "args": {"Path": "src/app.py"}}, "cwd": "...", "workspacePaths": ["..."]}

``python -I .../agy_gate.py write`` answers ``{"decision": "allow"}`` for the three file tools when their
``Path`` argument resolves inside the workspace, and ``{"decision": "deny", "reason": "..."}`` for everything else.
``python -I .../agy_gate.py start`` answers the ``SessionStart`` event with ``{}``. The hook names this file and runs
isolated, because its working directory is the repository the agent works on (``agy_hooks.gate_commands``).

The gate is an allow-list and fails closed: an unknown tool, a malformed payload, an unreadable stdin or any
exception is a deny, and the exit code is always 0. It reads only the ``Path`` argument, never ``Target`` or
``Replacement``: those are file content, and content that looks like a path must not be judged as one. It writes
nothing but its optional log file, so a denied call leaves no trace in the workspace.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

if not __package__:  # run by its path: the package's own parent folder is the only place added to the search path
    sys.path.insert(0, str(Path(sys.argv[0]).resolve().parents[1]))

from agi_maestro import osplatform  # noqa: E402 - after the line above, when the file runs by its path

MODE_START = "start"
MODE_WRITE = "write"

# The only tools a write dispatch may use. Everything else (shell, web, MCP, subagents, questions) is denied.
FILE_TOOLS = frozenset({"read_file", "write_file", "edit_file"})
# `finish` is how agy submits the answer of a `--json-schema` dispatch (its final `result` event carries it as
# `structured_output`); it touches no file. Denying it left every write dispatch without a structured answer.
# `update_steps` is agy's own to-do list.
ALWAYS_ALLOWED_TOOLS = frozenset({"manage_task", "update_steps", "finish"})
PATH_ARGUMENT = "Path"
# The repository metadata and the folders agy reads its hooks from are never the agent's to read or edit.
PROTECTED_DIRECTORIES = frozenset({".git", ".agents", ".agent", "_agents", "_agent"})
LOG_ARGUMENT = "--log"

_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")
_DRIVE_ABSOLUTE = re.compile(r"^[A-Za-z]:[\\/]")


def _allow() -> dict[str, str]:
    return {"decision": "allow"}


def _deny(reason: str) -> dict[str, str]:
    return {"decision": "deny", "reason": reason}


def _from_file_uri(rest: str) -> str | None:
    """The local path of a ``file:`` URI, or None when it names a host or is not absolute."""
    if rest.startswith("//"):
        authority, _, path = rest[2:].partition("/")
        if authority:
            return None  # file://host/... names another machine
        rest = "/" + path
    if not rest.startswith("/"):
        return None
    if osplatform.IS_WINDOWS and _DRIVE_PREFIX.match(rest[1:]):
        return rest[1:]  # file:///C:/x -> C:/x
    return rest


def _plain_path(raw: object) -> tuple[str | None, str]:
    """The plain local path a tool argument names, or ``(None, reason)`` when it is not one."""
    if not isinstance(raw, str):
        return None, "the Path argument is not a string"
    text = raw
    if not text:
        return None, "the Path argument is empty"
    if "\x00" in text:
        return None, "the Path argument contains a NUL byte"
    if text[:5].lower() == "file:":
        if "%" in text:
            # The agent's runtime may decode %2e%2e or %2f when it opens the URI; the gate would check the literal
            # text. A percent sign is never needed for a workspace file, so it is refused rather than decoded.
            return None, "percent-encoded file: URIs are not allowed"
        text = _from_file_uri(text[5:])
        if text is None:
            return None, "only a local absolute file: URI is allowed"
    if text.startswith("\\\\") or text.startswith("//"):
        return None, "UNC and device paths are not allowed"
    if _DRIVE_PREFIX.match(text) and not _DRIVE_ABSOLUTE.match(text):
        return None, "drive-relative paths are not allowed"
    if not osplatform.IS_WINDOWS and "\\" in text:
        # agy may read a backslash as a separator whatever the platform; a POSIX file name that contains one is
        # not worth the ambiguity.
        return None, "backslash separators are not allowed on this platform"
    return text, ""


def _strip_device_prefix(text: str) -> str:
    if text.startswith("\\\\?\\"):
        text = text[4:]
        if text[:4].upper() == "UNC\\":
            return "\\\\" + text[4:]
    return text


def _real(text: str) -> str | None:
    """The path with every link resolved, normcased for the platform's case rules; None when a link cannot be
    resolved (a loop, an unreadable target): the caller then denies, never falls back to the unresolved text."""
    try:
        resolved = os.path.realpath(text, strict=False)
    except (OSError, ValueError, RuntimeError):
        return None
    return os.path.normcase(_strip_device_prefix(resolved))


def _relative_parts(path: str, root: str) -> tuple[str, ...] | None:
    """The normcased parts of ``path`` below ``root``, or None when it is not below it."""
    p = os.path.normcase(os.path.normpath(path))
    r = os.path.normcase(os.path.normpath(root))
    if p == r:
        return ()
    prefix = r if r.endswith(os.sep) else r + os.sep
    if not p.startswith(prefix):
        return None
    return tuple(part for part in p[len(prefix):].split(os.sep) if part)


def _workspace(payload: Mapping[str, Any]) -> tuple[tuple[Path, ...], Path | None]:
    """The roots a tool path must stay inside, and the directory a relative path is resolved against."""
    roots: list[Path] = []
    raw_roots = payload.get("workspacePaths")
    if isinstance(raw_roots, (list, tuple)):
        for item in raw_roots:
            if isinstance(item, str) and item and Path(item).is_absolute():
                roots.append(Path(item))
    cwd: Path | None = None
    raw_cwd = payload.get("cwd")
    if isinstance(raw_cwd, str) and raw_cwd and Path(raw_cwd).is_absolute():
        cwd = Path(raw_cwd)
    if not roots and cwd is not None:
        roots.append(cwd)
    return tuple(roots), cwd


def _resolve(raw: object, roots: Sequence[Path], base: Path | None) -> tuple[Path | None, str]:
    """The path a tool argument names, or ``(None, reason)`` when it is not a plain path inside the workspace."""
    text, reason = _plain_path(raw)
    if text is None:
        return None, reason
    candidate = Path(text)
    if not candidate.is_absolute():
        if base is None:
            return None, "a relative Path argument needs a cwd"
        candidate = base / candidate
    normalized = os.path.normpath(str(candidate))
    if not os.path.isabs(normalized):
        return None, "the Path argument does not resolve to an absolute path"
    for root in roots:
        root_text = str(root)
        parts = _relative_parts(normalized, root_text)
        if parts is None:
            continue
        real_path, real_root = _real(normalized), _real(root_text)
        if real_path is None or real_root is None:
            return None, "the Path argument cannot be resolved (a link loop or an unreadable link)"
        real_parts = _relative_parts(real_path, real_root)
        if real_parts is None:
            return None, "the Path argument resolves outside the workspace through a link"
        # Compared without case on every platform: macOS and Windows file systems ignore case, so .GIT is .git.
        if any(part.casefold() in PROTECTED_DIRECTORIES for part in parts + real_parts):
            return None, "the Path argument is inside a protected directory (.git, or a folder agy reads its configuration from)"
        return Path(normalized), ""
    return None, "the Path argument is outside the workspace"


def evaluate(payload: object, mode: str) -> dict[str, str]:
    """The decision for one hook event: ``{}`` for ``start``, allow or deny for ``write``."""
    if mode == MODE_START:
        return {}
    if mode != MODE_WRITE:
        return _deny(f"unknown gate mode {mode!r}")
    if not isinstance(payload, Mapping):
        return _deny("the hook payload is not a JSON object")
    call = payload.get("toolCall")
    if not isinstance(call, Mapping):
        return _deny("the hook payload has no toolCall object")
    name = call.get("name")
    if not isinstance(name, str) or not name:
        return _deny("the tool call has no name")
    if name in ALWAYS_ALLOWED_TOOLS:
        return _allow()
    if name not in FILE_TOOLS:
        return _deny(f"tool {name!r} is not allowed in a write dispatch")
    args = call.get("args")
    if not isinstance(args, Mapping):
        return _deny(f"tool {name!r} has no argument object")
    roots, cwd = _workspace(payload)
    if not roots:
        return _deny("the hook payload names no workspace")
    path, reason = _resolve(args.get(PATH_ARGUMENT), roots, cwd if cwd is not None else roots[0])
    if path is None:
        return _deny(f"tool {name!r}: {reason}")
    return _allow()


def _read_payload() -> object:
    raw = sys.stdin.read()
    if not raw.strip():
        raise ValueError("empty payload")
    return json.loads(raw)


def _emit(decision: Mapping[str, str]) -> None:
    try:
        sys.stdout.write(json.dumps(dict(decision), ensure_ascii=False) + "\n")
        sys.stdout.flush()
    except Exception:  # noqa: BLE001 - a closed stdout cannot change the decision
        pass


def _log_path(args: Sequence[str]) -> Path | None:
    for index, arg in enumerate(args):
        if arg == LOG_ARGUMENT and index + 1 < len(args):
            return Path(args[index + 1])
        if arg.startswith(LOG_ARGUMENT + "="):
            return Path(arg[len(LOG_ARGUMENT) + 1:])
    return None


def _log(log_path: Path | None, mode: str, payload: object, decision: Mapping[str, str]) -> None:
    """One line per decision, and nothing else: never the path, never the file content."""
    if log_path is None:
        return
    tool = ""
    if isinstance(payload, Mapping):
        call = payload.get("toolCall")
        if isinstance(call, Mapping) and isinstance(call.get("name"), str):
            tool = call["name"]
    record = {"mode": mode, "tool": tool, "decision": decision.get("decision", ""),
              "reason": decision.get("reason", "")}
    try:
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001 - a log failure never changes the decision
        pass


def main(argv: Sequence[str] | None = None) -> int:
    """Read one hook event, print one decision, exit 0 whatever happens."""
    args = list(sys.argv[1:] if argv is None else argv)
    mode = args[0] if args else ""
    payload: object = None
    log_path: Path | None = None
    try:
        log_path = _log_path(args[1:])
        payload = _read_payload()
        decision = evaluate(payload, mode)
    except Exception as exc:  # noqa: BLE001 - the gate fails closed, it never raises
        decision = {} if mode == MODE_START else _deny(f"the gate failed: {type(exc).__name__}")
    _emit(decision)
    _log(log_path, mode, payload, decision)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
