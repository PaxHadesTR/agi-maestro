"""Repository suppression files the user may approve (ADR 0014 §4 and §6, step 8b).

Today a hit on a line with the tool's inline marker (``# noqa``, ``gitleaks:allow``, ``nosemgrep``,
``zizmor: ignore``) is repository-suppressed: it is counted, listed in the report's Scope section, and does not
become a finding. The repository's suppression *files*, on the other hand, are never read at all, so a secret a
``.gitleaksignore`` line names still becomes a finding.

This module lets the user approve those files, pinned by hash exactly like a repository rubric (ADR 0014 §6):
``agimaestro suppressions approve`` stores the hash of the set of approvable files on the project
(``projects.repo_suppression_hash``, migration 24), and only while the files on disk still match that hash are
their entries used - then a hit they cover behaves exactly like an inline-marked one.

Only *scoped* suppressions are ever honored, never a rule switched off for the whole repository:

- ``.gitleaksignore``: one gitleaks fingerprint (``file:rule:line``, optionally with a leading ``commit:``) per
  line, and the fingerprint names one hit of one rule at one line;
- ``.semgrepignore``: gitignore-style path patterns, matched with ``fnmatch`` against a hit's path and each of
  its parent prefixes (a leading ``/`` anchors the pattern at the root); a negation (``!``) or ``:include`` line
  is refused, because it is not a scoped suppression the program could check, and so is a pattern whose
  components are all wildcards (``*``, ``**``, ``*.py``), because it covers the whole repository;
- ruff per-file ignores (``[tool.ruff.lint.per-file-ignores]`` or ``[tool.ruff.per-file-ignores]`` in
  ``pyproject.toml``, ``[lint.per-file-ignores]`` or ``[per-file-ignores]`` in ``ruff.toml`` / ``.ruff.toml``):
  each glob maps to codes, and a code covers the rules that start with it, in a matching file only; a glob that
  covers the whole repository, ``ALL`` and an empty code are refused.

Everything else a tool would read on its own stays ignored exactly as before: ``.gitleaks.toml`` allowlists and the
zizmor, actionlint, osv-scanner and Semgrep rule files are reported as *not approvable*, because they switch checks
off repository-wide. The global ruff settings (``ignore``, ``extend-ignore``, ``select``, ``extend-select``,
``exclude``, ``extend-exclude``) are refused for the same reason, entry by entry.

Everything fails closed: a file over 64 KB is not used and is reported, at most 500 entries are honored in all
(the rest is refused and reported), and an unapproved, changed or absent file set means no entry is used at all.
A file that is a symlink, a junction, a non-regular file or a path outside the repository is refused and never
parsed, and an entry that holds a control or bidi character is refused and never echoed.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agi_maestro.audit_catalog import with_profile_hash

# The approvable files, at the root of the audited repository.
GITLEAKSIGNORE_FILE = ".gitleaksignore"
SEMGREPIGNORE_FILE = ".semgrepignore"
RUFF_CONFIG_FILES: tuple[str, ...] = ("pyproject.toml", "ruff.toml", ".ruff.toml")
# The limits: a file of at most 64 KB, and at most 500 entries in all (the rest is refused and reported).
MAX_FILE_BYTES = 64 * 1024
MAX_ENTRIES = 500
# The ruff keys that switch a rule off for the whole repository: each is refused, never honored.
RUFF_GLOBAL_KEYS: tuple[str, ...] = (
    "ignore",
    "extend-ignore",
    "select",
    "extend-select",
    "exclude",
    "extend-exclude",
)
# Why a repository configuration file is not approvable at all (ADR 0014 §4).
NOT_APPROVABLE_REASON = "not approvable: switches checks off repository-wide"
# Why a pattern or a code that covers the whole repository is refused: only scoped suppressions are honored.
BROAD_PATTERN_REASON = "matches files repository-wide; only scoped patterns are honored"
# Why an entry that holds a control or bidi character is refused: it is never echoed.
CONTROL_CHARACTER_REASON = "the entry contains a control or bidi character; it is refused and not shown"
# A component that covers everything: ``**``, or only ``*``/``?`` wildcards with at most one extension.
_BROAD_COMPONENT_RE = re.compile(r"^[*?]+(\.[A-Za-z0-9]+)?$")
# The tools whose hits the approvable files can suppress.
SUPPRESSED_TOOLS: tuple[str, ...] = ("gitleaks", "semgrep", "ruff")
MARKER_SOURCE = "marker"


class SuppressionError(RuntimeError):
    """The suppression files cannot be approved or revoked at all."""


@dataclass
class SuppressionFile:
    """One approvable file: its parsed entries, the entries it refused and why it cannot be used."""

    path: str
    tool: str
    sha256: str
    entries: list[dict[str, Any]] = field(default_factory=list)
    refused: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None

    def as_record(self) -> dict[str, Any]:
        record: dict[str, Any] = {"path": self.path, "tool": self.tool, "sha256": self.sha256}
        if self.error is not None:
            record["error"] = self.error
        return record


@dataclass
class SuppressionSet:
    """The repository's approvable suppression files, with their shared approval state (ADR 0014 §6)."""

    files: list[SuppressionFile] = field(default_factory=list)
    refused: list[dict[str, Any]] = field(default_factory=list)
    not_approvable: list[dict[str, Any]] = field(default_factory=list)
    hash: str | None = None
    state: str = "absent"

    def entries_by_tool(self) -> dict[str, list[dict[str, Any]]]:
        """The parsed entries grouped by tool, in a stable tool order."""
        return {tool: [entry for one in self.files if one.tool == tool for entry in one.entries]
                for tool in SUPPRESSED_TOOLS}

    def all_refused(self) -> list[dict[str, Any]]:
        """Every refused entry: each file's own, then the ones the global limit refused."""
        return [entry for one in self.files for entry in one.refused] + list(self.refused)


def neutralize_text(value: Any) -> str:
    """One untrusted string with newlines, carriage returns, control and bidi characters replaced by ``?``.

    Every string parsed from a repository file is untrusted: it is neutralized before the terminal, the ``--json``
    document or the report shows it.
    """
    from agi_maestro.rubrics import sanitize_terminal_text

    return sanitize_terminal_text(str(value).replace("\r", "?").replace("\n", "?"))


def _has_forbidden_characters(value: str) -> bool:
    """Whether a parsed entry holds a control or bidi character, or a newline: it is refused, never shown."""
    from agi_maestro.rubrics import has_forbidden_control

    return has_forbidden_control(value) or "\n" in value or "\r" in value


def _refused(path: str, line: int | None, entry: str, reason: str) -> dict[str, Any]:
    """One refused entry, as the report and ``suppressions show`` list it.

    The entry text is capped and neutralized: a suppression file is repository content, so no control or bidi
    character it holds reaches the terminal or the report.
    """
    return {
        "file": path,
        "line": line,
        "entry": neutralize_text(entry)[:80],
        "reason": reason,
    }


def _refused_without_excerpt(path: str, line: int | None, reason: str) -> dict[str, Any]:
    """One refused entry whose text is never echoed: it holds a control or bidi character, or a newline."""
    return {"file": path, "line": line, "entry": "", "reason": reason}


def _is_broad_pattern(pattern: str) -> bool:
    """Whether a suppression pattern covers files repository-wide, so it is refused, never honored.

    A pattern is broad when every one of its components (split on ``/``, ignoring empty ones) is ``**`` or only
    ``*``/``?`` wildcards with at most one extension, and when it has no component at all (an empty pattern or one
    that is only slashes). ``tests/``, ``src/*.py``, ``*_test.py``, ``/src/gen`` and ``docs/**`` stay scoped.
    """
    components = [part for part in pattern.strip().split("/") if part]
    if not components:
        return True
    return all(part == "**" or _BROAD_COMPONENT_RE.match(part) for part in components)


def _ruff_code_matches(code: str, rule: str) -> bool:
    """Whether a per-file-ignores code covers a rule id (ADR 0014 §4).

    A code that is all letters is a linter prefix: it covers that linter's rules only, so ``E`` covers ``E501`` and
    never ``EM101``, ``ERA001`` or ``EXE001``. Any other code matches by prefix, so ``E5`` covers ``E501``.
    """
    if not code or not rule.startswith(code):
        return False
    if code.isalpha():
        return len(rule) > len(code) and rule[len(code)].isdigit()
    return True


def _normalize_path(value: str) -> str:
    """A repository-relative path with ``/`` separators, as the normalized hits spell it."""
    return value.strip().replace("\\", "/")


# --- parsing ----------------------------------------------------------------------------------------------------


def _parse_gitleaksignore(text: str, path: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """One ``.gitleaksignore``: a fingerprint per line, ``file:rule:line`` with an optional leading ``commit:``."""
    entries: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _has_forbidden_characters(line):
            refused.append(_refused_without_excerpt(path, lineno, CONTROL_CHARACTER_REASON))
            continue
        parts = line.split(":")
        if len(parts) == 4:
            parts = parts[1:]
        if len(parts) != 3:
            refused.append(_refused(
                path, lineno, line, "the line is not a gitleaks fingerprint (file:rule:line)"
            ))
            continue
        file_part, rule, line_part = parts
        try:
            number = int(line_part)
        except ValueError:
            refused.append(_refused(
                path, lineno, line, "the line is not a gitleaks fingerprint (file:rule:line)"
            ))
            continue
        if not file_part.strip() or not rule.strip() or number < 1:
            refused.append(_refused(
                path, lineno, line, "the line is not a gitleaks fingerprint (file:rule:line)"
            ))
            continue
        entries.append({"file": _normalize_path(file_part), "rule": rule.strip(), "line": number})
    return entries, refused


def _semgrep_matches(pattern: str, path: str) -> bool:
    """Whether a ``.semgrepignore`` pattern covers a hit's path (ADR 0014 §4, gitignore-style matching).

    As in gitignore:

    - A pattern with a ``/`` at its start or in its middle is anchored at the root: it is matched against the path
      and its parent prefixes.
    - Any other pattern matches at any depth: it is matched against every run of path components, so ``tests/``
      covers ``src/tests/helper.py``.
    - A trailing ``/`` names a directory only: it never matches the file itself.
    - A directory match covers everything under it.
    """
    text = pattern.strip()
    if _is_broad_pattern(text):
        return False
    directory_only = text.endswith("/")
    core = text.strip("/")
    if not core:
        return False
    anchored = text.startswith("/") or "/" in core
    parts = path.split("/")
    # The end of a candidate: the file itself (not for a directory-only pattern) or a directory above it.
    ends = range(1, len(parts)) if directory_only else range(1, len(parts) + 1)
    starts = (0,) if anchored else range(len(parts))
    return any(
        fnmatch.fnmatchcase("/".join(parts[start:end]), core)
        for start in starts
        for end in ends
        if start < end
    )


def _ruff_glob_matches(glob: str, path: str) -> bool:
    """Whether a ruff per-file-ignores glob covers a path: a glob without ``/`` matches the file name at any depth."""
    if not glob or _is_broad_pattern(glob):
        return False
    if fnmatch.fnmatchcase(path, glob):
        return True
    return "/" not in glob and fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], glob)


def _parse_semgrepignore(text: str, path: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """One ``.semgrepignore``: gitignore-style path patterns; ``!``, ``:include`` and repository-wide lines are refused."""
    entries: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if _has_forbidden_characters(line):
            refused.append(_refused_without_excerpt(path, lineno, CONTROL_CHARACTER_REASON))
            continue
        if line.startswith("!"):
            refused.append(_refused(
                path, lineno, line, "a negation line is not a scoped suppression; it is not honored"
            ))
            continue
        if line.startswith(":include"):
            refused.append(_refused(
                path, lineno, line, "an :include line is not a scoped suppression; it is not honored"
            ))
            continue
        if _is_broad_pattern(line):
            refused.append(_refused(path, lineno, line, BROAD_PATTERN_REASON))
            continue
        entries.append({"pattern": line})
    return entries, refused


def _ruff_tables(name: str, data: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The tables a ruff global setting may live in: ``[tool.ruff]``/``[tool.ruff.lint]``, or the file's own top."""
    if name == "pyproject.toml":
        tool = data.get("tool")
        ruff = tool.get("ruff") if isinstance(tool, Mapping) else None
        if not isinstance(ruff, Mapping):
            return []
        return [ruff, ruff.get("lint")] if isinstance(ruff.get("lint"), Mapping) else [ruff]
    tables = [data]
    lint = data.get("lint")
    if isinstance(lint, Mapping):
        tables.append(lint)
    return tables


def _parse_ruff_config(
    name: str, data: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """One ruff configuration file: its per-file ignores, and its global settings refused one by one.

    ``has_table`` says whether the file has a ruff per-file-ignores table at all: a ``pyproject.toml`` without one
    is not an approvable file, while a ``ruff.toml`` / ``.ruff.toml`` always is.
    """
    entries: list[dict[str, Any]] = []
    refused: list[dict[str, Any]] = []
    for table in _ruff_tables(name, data):
        for key in RUFF_GLOBAL_KEYS:
            if key in table:
                refused.append(_refused(
                    name, None, key,
                    f"the key {key!r} switches a rule off for the whole repository; it is not honored",
                ))
    per_file = None
    for table in _ruff_tables(name, data):
        value = table.get("per-file-ignores")
        if isinstance(value, Mapping):
            per_file = value
            break
    if per_file is None:
        return entries, refused, False
    for glob, codes in per_file.items():
        glob_text = str(glob)
        if _has_forbidden_characters(glob_text):
            refused.append(_refused_without_excerpt(name, None, CONTROL_CHARACTER_REASON))
            continue
        if _is_broad_pattern(glob_text):
            refused.append(_refused(name, None, glob_text, BROAD_PATTERN_REASON))
            continue
        if not isinstance(codes, list):
            refused.append(_refused(
                name, None, glob_text, "the per-file-ignores value must be an array of codes"
            ))
            continue
        for code in codes:
            if not isinstance(code, str):
                refused.append(_refused(
                    name, None, glob_text, "the per-file-ignores value must be an array of codes"
                ))
                continue
            if _has_forbidden_characters(code):
                refused.append(_refused_without_excerpt(name, None, CONTROL_CHARACTER_REASON))
                continue
            code_text = code.strip()
            if not code_text or code_text.upper() == "ALL":
                refused.append(_refused(name, None, f"{glob_text}: {code_text}", BROAD_PATTERN_REASON))
                continue
            entries.append({"config": name, "glob": glob_text, "code": code_text})
    return entries, refused, True


def _read_file(repo: Path, relative: str) -> tuple[bytes | None, str | None]:
    """One repository file's bytes, or ``None`` with the reason it cannot be read (never an exception).

    The read is the hardened one ``rubrics.read_repository_file`` uses: a symlink, a junction, a non-regular file or
    a path outside the repository is refused, and at most :data:`MAX_FILE_BYTES` bytes are read. A file over the
    limit is reported and its entries are not used, but the bytes read are still returned: the approval hash covers
    every approvable file present, so the file shrinking under the limit is a change the user has to approve again.
    """
    from agi_maestro.rubrics import read_repository_file_at

    raw, _present, error = read_repository_file_at(repo, relative, MAX_FILE_BYTES)
    return raw, error


def _has_ruff_per_file_table(text: str) -> bool:
    """Whether a ``pyproject.toml``'s text has a ruff per-file-ignores table header at all.

    A ``pyproject.toml`` without one is not an approvable suppression file, whatever else it holds: an unrelated
    project file that is oversized, not UTF-8 or does not parse must not turn the set ``pending``.
    """
    for line in text.splitlines():
        header = line.split("#", 1)[0].strip()
        if not (header.startswith("[") and header.endswith("]")):
            continue
        parts = [part.strip().strip("\"'") for part in header.strip("[]").split(".")]
        if parts[:2] == ["tool", "ruff"] and parts[-1] == "per-file-ignores":
            return True
    return False


def _parse_file(repo: Path, relative: str, tool: str) -> SuppressionFile | None:
    """One approvable file, parsed and validated; ``None`` when it is not an approvable file at all."""
    raw, error = _read_file(repo, relative)
    if raw is None:
        if error is None:
            return None
        return SuppressionFile(path=relative, tool=tool, sha256="", error=error)
    if relative == "pyproject.toml" and not _has_ruff_per_file_table(
        raw[:MAX_FILE_BYTES].decode("utf-8-sig", errors="replace")
    ):
        # An unrelated pyproject.toml is not a suppression file at all: no hash, no error, no state change.
        return None
    digest = hashlib.sha256(raw).hexdigest()
    if error is not None:
        return SuppressionFile(path=relative, tool=tool, sha256=digest, error=error)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return SuppressionFile(
            path=relative, tool=tool, sha256=digest, error=f"{relative} is not valid UTF-8 and is not used"
        )
    if tool == "gitleaks":
        entries, refused = _parse_gitleaksignore(text, relative)
    elif tool == "semgrep":
        entries, refused = _parse_semgrepignore(text, relative)
    else:
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return SuppressionFile(
                path=relative, tool=tool, sha256=digest, error=f"{relative} does not parse and is not used"
            )
        entries, refused, has_table = _parse_ruff_config(relative, data)
        if relative == "pyproject.toml" and not has_table:
            # A pyproject.toml without a ruff per-file-ignores table is not an approvable file at all.
            return None
    return SuppressionFile(path=relative, tool=tool, sha256=digest, entries=entries, refused=refused)


def tool_of_file(relative: str) -> str | None:
    """The tool whose hits an approvable file can suppress, or ``None`` for any other path."""
    if relative == GITLEAKSIGNORE_FILE:
        return "gitleaks"
    if relative == SEMGREPIGNORE_FILE:
        return "semgrep"
    if relative in RUFF_CONFIG_FILES:
        return "ruff"
    return None


def not_approvable_files(repo: Path) -> list[str]:
    """The repository configuration files that stay ignored, in the tool data's own order.

    Every file a tool would read on its own that is not approvable is listed: the user is told it cannot be
    approved, instead of wondering why it never appears among the approvable ones.
    """
    from agi_maestro.tool_runner import REPOSITORY_CONFIGS

    approvable = {GITLEAKSIGNORE_FILE, SEMGREPIGNORE_FILE, *RUFF_CONFIG_FILES}
    found: list[str] = []
    for relative in [one for paths in REPOSITORY_CONFIGS.values() for one in paths]:
        if relative in approvable or relative in found:
            continue
        target = repo / relative
        if target.is_file() or target.is_dir():
            found.append(relative)
    return found


def suppression_hash(files: list[SuppressionFile]) -> str | None:
    """The sha256 over the sorted ``relative_path + "\\0" + sha256(file bytes) + "\\n"`` lines (ADR 0014 §6).

    The hash covers the set of approvable files present in the snapshot, so it changes whenever any of them
    changes; a file that could not be read at all (a symlink, a junction, a non-regular file) has no sha256 and is
    not part of the set.
    """
    lines = sorted(f"{one.path}\0{one.sha256}\n" for one in files if one.sha256)
    if not lines:
        return None
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def _state_for(files: list[SuppressionFile], digest: str | None, approved_hash: str | None) -> str:
    """``absent``, ``pending``, ``changed`` or ``approved`` (ADR 0014 §6, exactly like a repository rubric)."""
    if not files:
        return "absent"
    if approved_hash and digest == approved_hash:
        return "approved"
    return "changed" if approved_hash else "pending"


def load_repo_suppressions(repo: Path, *, approved_hash: str | None = None) -> SuppressionSet:
    """The repository's approvable suppression files, parsed and validated, with their approval state.

    This never raises: a file that is too large, unreadable, invalid UTF-8 or unparseable TOML is reported in the
    file's ``error`` and none of its entries is used. The entries over :data:`MAX_ENTRIES` are refused and
    reported, and the not-approvable repository configuration files are listed with the reason.
    """
    repo_path = Path(repo)
    result = SuppressionSet()
    for relative, tool in (
        (GITLEAKSIGNORE_FILE, "gitleaks"),
        (SEMGREPIGNORE_FILE, "semgrep"),
        *[(name, "ruff") for name in RUFF_CONFIG_FILES],
    ):
        parsed = _parse_file(repo_path, relative, tool)
        if parsed is not None:
            result.files.append(parsed)
    for relative in not_approvable_files(repo_path):
        result.not_approvable.append({"path": relative, "reason": NOT_APPROVABLE_REASON})
    result.hash = suppression_hash(result.files)
    result.state = _state_for(result.files, result.hash, approved_hash)
    total = 0
    for one in result.files:
        kept = one.entries[: max(0, MAX_ENTRIES - total)]
        for entry in one.entries[len(kept):]:
            one.refused.append(_refused(
                one.path, None, entry_text(entry),
                f"beyond the {MAX_ENTRIES}-entry limit of all suppression files",
            ))
        one.entries = kept
        total += len(kept)
    return result


def entry_text(entry: Mapping[str, Any]) -> str:
    """One parsed entry back as a short single line, so a refused entry can say which one it was."""
    if "pattern" in entry:
        return str(entry["pattern"])
    if "glob" in entry:
        return f"{entry['glob']}: {entry['code']}"
    return f"{entry.get('file')}:{entry.get('rule')}:{entry.get('line')}"


# --- the commands' view -----------------------------------------------------------------------------------------


def approve_command(project_key: str) -> str:
    """The command that approves a project's repository suppression files, as the report and MCP show it."""
    return f"agimaestro suppressions approve --project {project_key}"


def _sanitized_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """One parsed entry with every untrusted string neutralized, as ``show`` and ``--json`` print it."""
    return {
        str(key): neutralize_text(value) if isinstance(value, str) else value
        for key, value in entry.items()
    }


def describe(
    *, project_key: str, repo: Path, approved_hash: str | None, loaded: SuppressionSet | None = None
) -> dict[str, Any]:
    """The repository suppression state of one project, with everything ``suppressions show`` needs.

    ``loaded`` is the set the caller already read, so ``approve`` previews exactly the set it will pin: the files are
    never read a second time between the preview and the approval.
    """
    if loaded is None:
        loaded = load_repo_suppressions(repo, approved_hash=approved_hash)
    return {
        "project_key": project_key,
        "state": loaded.state,
        "hash": loaded.hash,
        "approved_hash": approved_hash,
        "files": [one.as_record() for one in loaded.files],
        "entries": {
            tool: [_sanitized_entry(entry) for entry in entries]
            for tool, entries in loaded.entries_by_tool().items() if entries
        },
        "refused": loaded.all_refused(),
        "not_approvable": list(loaded.not_approvable),
        "approve_command": approve_command(project_key),
    }


def approval_preview(conn: Any, project_key: str) -> dict[str, Any]:
    """The document `agimaestro suppressions approve` shows, and the set the approval pins (ADR 0014 §4).

    One function for the terminal and the GUI, so the confirmation and the command can never show different content:
    it reads the project's approvable files once, refuses a repository with none and a set no file of which can be
    used, and answers the document :func:`describe` builds plus the set :func:`approve` takes. It writes nothing.
    """
    row = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
    if row is None:
        raise SuppressionError(f"Project '{project_key}' is not registered.")
    repo = Path(str(row["repo_path"]))
    approved = (
        str(row["repo_suppression_hash"])
        if "repo_suppression_hash" in row.keys() and row["repo_suppression_hash"]
        else None
    )
    loaded = load_repo_suppressions(repo, approved_hash=approved)
    if not loaded.files:
        raise SuppressionError(f"'{repo}' has no approvable suppression file; nothing to approve.")
    if all(one.error is not None for one in loaded.files):
        raise SuppressionError(
            "no suppression file can be used: "
            + "; ".join(str(one.error) for one in loaded.files if one.error is not None)
        )
    return {
        "project_key": project_key,
        "repo": repo,
        "approved_hash": approved,
        "loaded": loaded,
        "document": describe(project_key=project_key, repo=repo, approved_hash=approved, loaded=loaded),
    }


def approve(conn: Any, project_key: str, loaded: SuppressionSet) -> dict[str, Any]:
    """Store the previewed files' shared hash on the project, refusing if a file changed (ADR 0014 §6).

    Only a set with at least one approvable file can be approved, and the hash of the files that are on disk now
    must still match the hash of the set the user confirmed.
    """
    if not loaded.files:
        raise SuppressionError(
            "the project's repository has no approvable suppression file "
            f"({GITLEAKSIGNORE_FILE}, {SEMGREPIGNORE_FILE} or a ruff per-file-ignores table); nothing to approve."
        )
    if not loaded.hash:
        raise SuppressionError("the suppression files cannot be approved: no file could be read.")
    row = conn.execute("SELECT project_key, repo_path FROM projects WHERE project_key=?", (project_key,)).fetchone()
    if row is None:
        raise SuppressionError(f"Project '{project_key}' is not registered.")
    repo = Path(str(row["repo_path"]))
    current = load_repo_suppressions(repo)
    if current.hash != loaded.hash:
        raise SuppressionError("a suppression file changed while you were reviewing it; run the command again")
    conn.execute(
        "UPDATE projects SET repo_suppression_hash=?, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
        (loaded.hash, project_key),
    )
    return {
        "project_key": project_key,
        "approved": True,
        "hash": loaded.hash,
        "files": [one.path for one in loaded.files],
        "refused": loaded.all_refused(),
    }


def revoke(conn: Any, project_key: str) -> dict[str, Any]:
    """Clear the project's approved suppression hash: the files are not used again until they are approved."""
    row = conn.execute("SELECT project_key FROM projects WHERE project_key=?", (project_key,)).fetchone()
    if row is None:
        raise SuppressionError(f"Project '{project_key}' is not registered.")
    conn.execute(
        "UPDATE projects SET repo_suppression_hash=NULL, updated_at=CURRENT_TIMESTAMP WHERE project_key=?",
        (project_key,),
    )
    return {"project_key": project_key, "revoked": True, "hash": None}


# --- the run's view ---------------------------------------------------------------------------------------------


def resolve_run_suppressions(
    resolved: dict[str, Any], *, project_key: str, repo: Path, approved_hash: str | None
) -> dict[str, Any]:
    """The run's resolved profile with the repository suppression files resolved into it (ADR 0014 §4).

    ``dispatch`` calls this once, right after the rubrics, so the run's ``profile_json`` and ``profile_hash`` cover
    the suppressions it honored. Only an approved set's entries are stored as usable; every other state stores an
    empty entry list, so the record says what was there and the run still uses none of it. A file the run could not
    use is recorded with its error, so the report can say why it was not used.
    """
    loaded = load_repo_suppressions(repo, approved_hash=approved_hash)
    entries = loaded.entries_by_tool() if loaded.state == "approved" else {tool: [] for tool in SUPPRESSED_TOOLS}
    result = dict(resolved)
    result["repo_suppressions"] = {
        "state": loaded.state,
        "hash": loaded.hash,
        "files": [one.path for one in loaded.files],
        "file_errors": [
            {"path": one.path, "error": one.error} for one in loaded.files if one.error is not None
        ],
        "entries": entries,
        "refused": loaded.all_refused(),
        "not_approvable": list(loaded.not_approvable),
    }
    return with_profile_hash(result)


def approved_entries(suppressions: Mapping[str, Any] | None, tool: str) -> list[dict[str, Any]]:
    """The parsed entries one tool may use: only an approved set ever has any."""
    if not isinstance(suppressions, Mapping) or suppressions.get("state") != "approved":
        return []
    entries = suppressions.get("entries")
    if not isinstance(entries, Mapping):
        return []
    return [entry for entry in entries.get(tool) or [] if isinstance(entry, Mapping)]


def used_suppression_files(suppressions: Mapping[str, Any] | None, tool: str) -> set[str]:
    """The approved suppression files of one tool: no longer ignored repository configs, but used (ADR 0014 §4).

    A file the run recorded an error for is not used: its entries were never parsed, so it stays an ignored
    repository config and the report says why.
    """
    if not isinstance(suppressions, Mapping) or suppressions.get("state") != "approved":
        return set()
    errored = {
        str(one.get("path") or "")
        for one in suppressions.get("file_errors") or []
        if isinstance(one, Mapping)
    }
    return {
        str(one)
        for one in suppressions.get("files") or []
        if tool_of_file(str(one)) == tool and str(one) not in errored
    }


def suppression_source(tool: str, entries: list[dict[str, Any]], hit: Mapping[str, Any]) -> str | None:
    """The file whose approved entry suppresses this hit, or ``None`` (the ``by`` of the suppressed record).

    gitleaks: the fingerprint names one file, rule and start line. Semgrep: a pattern covers the hit's path or a
    directory above it. ruff: a code covers the rules that start with it, in a file that matches its glob.
    """
    path = str(hit.get("file") or "")
    rule = str(hit.get("rule") or "")
    if tool == "gitleaks":
        line = hit.get("line_start")
        for entry in entries:
            if (
                path == str(entry.get("file") or "")
                and rule == str(entry.get("rule") or "")
                and line is not None
                and line == entry.get("line")
            ):
                return GITLEAKSIGNORE_FILE
        return None
    if tool == "semgrep":
        for entry in entries:
            if _semgrep_matches(str(entry.get("pattern") or ""), path):
                return SEMGREPIGNORE_FILE
        return None
    if tool == "ruff":
        for entry in entries:
            code = str(entry.get("code") or "")
            if not code or code.upper() == "ALL":
                continue
            if _ruff_code_matches(code, rule) and _ruff_glob_matches(str(entry.get("glob") or ""), path):
                return str(entry.get("config") or "")
        return None
    return None


def apply_approved_suppressions(
    hits: list[dict[str, Any]], tool: str, suppressions: Mapping[str, Any] | None
) -> None:
    """Mark the hits an approved suppression file covers, exactly like an inline-marked hit (ADR 0014 §4).

    ``tool_runner`` calls this right after ``_enrich``: a hit already marked by an inline marker stays as it is
    (``by`` the marker), and a hit a file covers is marked with the file as its source.
    """
    entries = approved_entries(suppressions, tool)
    for hit in hits:
        if hit.get("suppressed"):
            hit["suppressed_by"] = MARKER_SOURCE
            continue
        source = suppression_source(tool, entries, hit)
        if source is not None:
            hit["suppressed"] = True
            hit["suppressed_by"] = source
