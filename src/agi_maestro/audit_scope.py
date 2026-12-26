"""The diff scope of an audit run and its time budget (ADR 0014 §5, step 4b).

A profile whose ``scope`` is ``diff`` reports only findings that cite a changed line. This module decides what
"changed" means for one run:

- **The base.** On a branch, the merge base with the default branch, which is what a pull request shows. On the
  default branch, or with a detached HEAD, the ``base_commit`` of the project's most recent audit that completed
  verification, which is the incremental audit the roadmap asks for.
- **The changed lines.** ``git diff -U0`` against the working tree, so uncommitted changes count, as they do for the
  audit snapshot. Each hunk's new-side range is kept; a pure deletion keeps the line where the code was removed.
- **The fallbacks.** No default branch, no earlier audit, a commit that is gone, a git error or a diff too large to
  be useful all give ``full`` with a reason, never an exception: a scope problem must not stop an audit.

The time budget lives here too, because it is the other half of the same decision: the discovery share is two thirds
of the profile's time target, and a pass never runs longer than that share. Verification is never cut by it.

Nothing here runs a shell: every git call is an argument list with the timeout ``cli.safe_git_query`` uses, and a
failure is a reason, not a raise.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

# A diff larger than this is not a review of a change any more: the whole repository is audited instead.
MAX_DIFF_FILES = 300
MAX_DIFF_RANGES = 3000
# The shortest a pass may run, whatever the budget says: a pass that cannot look at anything is not a pass.
MIN_PASS_TIMEOUT_SECONDS = 120
# Two thirds of the budget go to discovery; the rest is reserved for verification, which is never cut.
DISCOVERY_SHARE_NUMERATOR = 2
DISCOVERY_SHARE_DENOMINATOR = 3
# The timeout `cli.safe_git_query` gives its own git calls.
GIT_TIMEOUT_SECONDS = 20
DEFAULT_BRANCH_NAMES = ("main", "master")
# The run statuses that mean the audit's verification completed: the list `_weekly_gate` and the launcher read, plus
# PENDING_APPROVAL, whose report has been verified and now waits for the user's approval.
FINISHED_RUN_STATUSES = ("READY_FOR_REVIEW", "PENDING_APPROVAL", "PARTIAL", "COMPLETED")

_HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_C_ESCAPES = {
    "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", '"': '"',
}


def _git(repo: Path, *args: str) -> tuple[bool, str, str]:
    """Run one read-only git command without a shell: ``(ok, stdout, stderr)``. Never raises."""
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT_SECONDS,
            shell=False,
            cwd=str(repo),
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, "", str(exc)
    if result.returncode != 0:
        return False, "", (result.stderr or "").strip()
    return True, result.stdout, ""


def _ref_exists(repo: Path, ref: str) -> bool:
    ok, out, _ = _git(repo, "rev-parse", "--verify", "--quiet", ref)
    return ok and bool(out.strip())


def _commit_exists(repo: Path, sha: str) -> bool:
    ok, out, _ = _git(repo, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}")
    return ok and bool(out.strip())


def default_branch(repo: Path) -> str | None:
    """The repository's default branch: ``origin/HEAD`` when it resolves, else the first of main and master.

    "Exists" means a local branch or ``origin/<name>``: a clone that only has the remote branch still has a default.
    """
    ok, out, _ = _git(repo, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD")
    if ok:
        name = out.strip()
        if name.startswith("origin/"):
            name = name[len("origin/"):]
        if name:
            return name
    for name in DEFAULT_BRANCH_NAMES:
        if _ref_exists(repo, f"refs/heads/{name}") or _ref_exists(repo, f"refs/remotes/origin/{name}"):
            return name
    return None


def current_branch(repo: Path) -> str | None:
    """The checked-out branch, or ``None`` for a detached HEAD."""
    ok, out, _ = _git(repo, "symbolic-ref", "--quiet", "--short", "HEAD")
    name = out.strip() if ok else ""
    return name or None


def _merge_base(repo: Path, default: str) -> str | None:
    """The merge base of HEAD and the default branch, preferring ``origin/<default>`` when it exists."""
    for ref in (f"origin/{default}", default):
        if not _ref_exists(repo, ref):
            continue
        ok, out, _ = _git(repo, "merge-base", "HEAD", ref)
        if ok and out.strip():
            return out.strip()
    return None


UNFINISHED_PASS_EVENTS = ("PRIMARY_PASS_FAILED", "PRIMARY_PASS_TIMEOUT")


def _unfinished_passes(conn: Any, run_id: str) -> set[str]:
    """The passes a run recorded as failed or stopped by its budget and never finished (ADR 0015 §3).

    A pass can fail in one attempt and finish in a later one of the same run, and only the last word counts: the
    passes whose ``audit_primary_passes`` row is ``FINISHED`` are not in the answer, whatever the events say.
    """
    placeholders = ", ".join("?" for _ in UNFINISHED_PASS_EVENTS)
    try:
        rows = conn.execute(
            f"""SELECT event_type, details FROM audit_events
                WHERE run_id=? AND event_type IN ({placeholders}) ORDER BY rowid""",
            (run_id, *UNFINISHED_PASS_EVENTS),
        ).fetchall()
        finished = {
            str(row["pass_name"])
            for row in conn.execute(
                "SELECT pass_name FROM audit_primary_passes WHERE run_id=? AND status='FINISHED'", (run_id,)
            ).fetchall()
        }
    except Exception:  # noqa: BLE001 - an unreadable record must not deny a run its own base
        return set()
    unfinished: set[str] = set()
    for row in rows:
        try:
            details = json.loads(str(row["details"] or "{}"))
        except (TypeError, ValueError):
            continue
        if not isinstance(details, dict):
            continue
        keys = [one.get("pass") for one in details.get("failed_passes") or [] if isinstance(one, dict)]
        keys += [key for key in details.get("passes") or [] if isinstance(key, str)]
        if not any(str(key or "").strip() for key in keys):
            # An event written before the pass details existed names its passes in its ``errors`` lines.
            keys += [str(line).partition(": ")[0] for line in details.get("errors") or []]
        unfinished.update(str(key).strip() for key in keys if str(key or "").strip())
    return unfinished - finished


def last_finished_run(conn: Any, project_key: str) -> Any | None:
    """The project's most recent audit run that completed verification with all its passes finished, or ``None``.

    A run whose pass failed or was stopped by the time budget still ends ``READY_FOR_REVIEW`` with a report that says
    ``PARTIAL``, so its ``base_commit`` is not a complete baseline: the previous run whose passes all finished is the
    one a diff audit compares against. With none, the caller's full-scope fallback applies.
    """
    placeholders = ",".join("?" for _ in FINISHED_RUN_STATUSES)
    rows = conn.execute(
        f"""SELECT run_id, base_commit FROM audit_runs
            WHERE project_key=? AND status IN ({placeholders})
            ORDER BY started_at DESC, rowid DESC""",
        (project_key, *FINISHED_RUN_STATUSES),
    ).fetchall()
    for row in rows:
        if not _unfinished_passes(conn, str(row["run_id"])):
            return row
    return None


def full_scope(reason: str) -> dict[str, Any]:
    """A ``full`` scope result: the whole repository is audited, and ``reason`` says why."""
    return {"scope": "full", "base": None, "files": {}, "reason": str(reason), "file_count": 0, "range_count": 0}


def _unquote_git_path(text: str) -> str:
    """A path as git prints it: C-quoted when it holds a quote or a control character, plain otherwise."""
    if len(text) < 2 or not (text.startswith('"') and text.endswith('"')):
        return text
    body = text[1:-1]
    # Git quotes the bytes of the path: an octal escape is one UTF-8 byte, so the result is decoded once, at the end.
    out = bytearray()
    index = 0
    while index < len(body):
        char = body[index]
        if char != "\\" or index + 1 >= len(body):
            out.extend(char.encode("utf-8"))
            index += 1
            continue
        nxt = body[index + 1]
        if nxt in _C_ESCAPES:
            out.extend(_C_ESCAPES[nxt].encode("utf-8"))
            index += 2
            continue
        octal = body[index + 1:index + 4]
        if len(octal) == 3 and all(digit in "01234567" for digit in octal):
            out.append(int(octal, 8) & 0xFF)
            index += 4
            continue
        out.extend(nxt.encode("utf-8"))
        index += 2
    return out.decode("utf-8", errors="replace")


def _new_side_path(line: str) -> str | None:
    """The new-side path of a ``+++`` line, or ``None`` for a deleted file (``/dev/null``)."""
    target = line[4:].strip()
    if not target or target == "/dev/null":
        return None
    path = _unquote_git_path(target)
    if path.startswith("b/"):
        path = path[2:]
    return path or None


def _parse_diff(text: str) -> dict[str, list[list[int]]]:
    """The new-side line ranges of a ``git diff -U0`` patch, per normalized path.

    A pure deletion (``+start,0``) keeps ``[start, start]``: the line where the code was removed. Binary files and
    deleted files have no new side and are skipped, and so is every file the audit's own manifest excludes.

    A hunk's body is consumed by counting its old and new lines, so a body line that happens to start with ``+++``
    (an added line whose text begins with ``++``) is never mistaken for a file header.
    """
    from agi_maestro.db import normalize_rel_path
    from agi_maestro.verification import is_forbidden_evidence_path

    files: dict[str, list[list[int]]] = {}
    current: str | None = None
    binary = False
    old_left = new_left = 0
    # Git's lines end at "\n" only: str.splitlines() would also split at a form feed or U+2028 inside a line and
    # throw the hunk counting off.
    for raw_line in text.split("\n"):
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line
        if old_left > 0 or new_left > 0:
            if line.startswith("\\"):
                continue  # "\ No newline at end of file" belongs to neither side
            if line.startswith("-"):
                old_left -= 1
            elif line.startswith("+"):
                new_left -= 1
            else:
                old_left -= 1
                new_left -= 1
            continue
        if line.startswith("diff --git "):
            current, binary = None, False
            continue
        if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            binary, current = True, None
            continue
        if line.startswith("+++ "):
            path = _new_side_path(line)
            current = None
            if path is not None and not binary:
                normalized = normalize_rel_path(path)
                if normalized and not is_forbidden_evidence_path(normalized):
                    current = normalized
            continue
        if line.startswith("--- "):
            continue
        match = _HUNK_HEADER.match(line)
        if match is None:
            continue
        old_left = int(match.group(2)) if match.group(2) is not None else 1
        new_left = int(match.group(4)) if match.group(4) is not None else 1
        if current is None:
            continue
        start = int(match.group(3))
        if new_left == 0:
            low = high = max(start, 1)
        else:
            low, high = start, start + new_left - 1
        files.setdefault(current, []).append([low, high])
    return files


UNTRACKED_SNIFF_BYTES = 8192


def _untracked_files(repo: Path) -> dict[str, int] | None:
    """The untracked, not ignored text files the audit snapshot holds, with their line counts; ``None`` on a git error.

    Symlinks, binary files and every path the audit never reads (``is_forbidden_evidence_path``, the snapshot's
    skipped directories) are left out.
    """
    from agi_maestro.db import normalize_rel_path
    from agi_maestro.verification import SNAPSHOT_SKIP_DIRS, is_forbidden_evidence_path

    ok, out, _ = _git(repo, "-c", "core.quotePath=false", "ls-files", "--others", "--exclude-standard", "-z")
    if not ok:
        return None
    found: dict[str, int] = {}
    for raw in out.split("\0"):
        if not raw:
            continue
        normalized = normalize_rel_path(raw)
        if not normalized or is_forbidden_evidence_path(normalized):
            continue
        if any(part in SNAPSHOT_SKIP_DIRS for part in normalized.split("/")[:-1]):
            continue
        target = repo / normalized
        try:
            if target.is_symlink() or not target.is_file():
                continue
            with open(target, "rb") as handle:
                head = handle.read(UNTRACKED_SNIFF_BYTES)
                if b"\0" in head:
                    continue
                data = head + handle.read()
        except OSError:
            continue
        found[normalized] = data.count(b"\n") + (0 if data.endswith(b"\n") or not data else 1)
    return found


def compute_diff_scope(conn: Any, project_key: str, repo_path: str | Path) -> dict[str, Any]:
    """The diff scope of a run: its base, the changed lines of every changed file, and why.

    Returns ``scope`` (``"diff"`` or ``"full"``), ``base`` (a commit sha or ``None``), ``files``
    (``{path: [[start, end], ...]}``, new-side, 1-based and inclusive), ``reason``, ``file_count`` and
    ``range_count``. An empty diff is a ``diff`` scope with no files: the caller treats that as no changes. Every
    failure is a ``full`` scope with the reason, never an exception.
    """
    repo = Path(repo_path)
    if not repo.is_dir():
        return full_scope(f"the repository path {repo} is not a directory: the whole repository is audited")

    default = default_branch(repo)
    if default is None:
        return full_scope(
            "no default branch (neither main nor master exists): the whole repository is audited"
        )

    branch = current_branch(repo)
    if branch and branch != default:
        base = _merge_base(repo, default)
        if base is None:
            return full_scope(f"no merge base with {default}: the whole repository is audited")
    else:
        last = last_finished_run(conn, project_key)
        base = str(last["base_commit"] or "").strip() if last is not None else ""
        if not base:
            return full_scope("no earlier audit to diff against: the whole repository is audited")
        if not _commit_exists(repo, base):
            return full_scope(
                f"the commit of the last audit ({base[:10]}) is not in the repository: "
                "the whole repository is audited"
            )
        if not _git(repo, "merge-base", "--is-ancestor", base, "HEAD")[0]:
            # A last audit on another branch, or a HEAD moved back before it: a diff would run the wrong way.
            return full_scope(
                f"the commit of the last audit ({base[:10]}) is not an ancestor of HEAD: "
                "the whole repository is audited"
            )

    # The prefixes are fixed whatever the user's git config says (diff.noprefix, diff.mnemonicPrefix): the parser
    # strips exactly "b/".
    ok, out, error = _git(
        repo, "-c", "core.quotePath=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
        "diff", "-U0", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/", base, "--",
    )
    if not ok:
        return full_scope(
            f"git diff against {base[:10]} failed ({error or 'no output'}): the whole repository is audited"
        )

    files = _parse_diff(out)
    # Untracked files are part of the audit snapshot, so they are changed in full (git diff does not show them).
    untracked = _untracked_files(repo)
    if untracked is None:
        return full_scope("git could not list the untracked files: the whole repository is audited")
    for path, line_count in untracked.items():
        files.setdefault(path, []).append([1, max(1, line_count)])
    file_count = len(files)
    range_count = sum(len(ranges) for ranges in files.values())
    if file_count > MAX_DIFF_FILES or range_count > MAX_DIFF_RANGES:
        return full_scope(
            f"the diff is too large for a diff-scope audit ({file_count} files): the whole repository is audited"
        )
    short = base[:10]
    reason = (
        f"diff against {short} ({file_count} changed file(s))"
        if file_count
        else f"no changes since {short}: the diff is empty"
    )
    return {
        "scope": "diff",
        "base": base,
        "files": files,
        "reason": reason,
        "file_count": file_count,
        "range_count": range_count,
    }


def canonical_scope_json(scope: dict[str, Any]) -> str:
    """A scope result as canonical JSON, the form a run stores in ``audit_runs.scope_json``."""
    return json.dumps(scope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def finding_in_scope(item: dict[str, Any], scope: dict[str, Any]) -> bool:
    """Whether a finding's evidence cites a changed line of a diff-scope run (ADR 0014 §5).

    The file must be one of the changed files and ``[line_start, line_end]`` must overlap one of its changed ranges.
    A finding without a location (a repository-wide claim) cites no changed line, so it is out of scope.
    """
    from agi_maestro.db import normalize_rel_path

    path = normalize_rel_path(item.get("file_path"))
    ranges = (scope.get("files") or {}).get(path)
    if not ranges:
        return False
    try:
        start = int(item["line_start"])
        end = int(item["line_end"]) if item.get("line_end") is not None else start
    except (KeyError, TypeError, ValueError):
        return False
    return any(start <= int(high) and int(low) <= end for low, high in ranges)


def budget_seconds_for(resolved: dict[str, Any]) -> int:
    """The run's budget: the profile's time target in seconds (ADR 0014 §5)."""
    try:
        minutes = int(resolved.get("time_target_minutes") or 0)
    except (TypeError, ValueError):
        minutes = 0
    return max(0, minutes) * 60


def discovery_share_seconds(budget_seconds: int) -> int:
    """Two thirds of the budget: the rest is reserved for verification, which is never cut."""
    return max(0, int(budget_seconds)) * DISCOVERY_SHARE_NUMERATOR // DISCOVERY_SHARE_DENOMINATOR


def discovery_pass_timeout(budget_seconds: int, today_seconds: int) -> int:
    """A pass's timeout: ``min(today's timeout, the discovery share)``, never below 120 seconds.

    With today's numbers ``standard`` (30 min) keeps its 900-second passes and ``quick-pr`` (10 min) gets 400.
    """
    return max(MIN_PASS_TIMEOUT_SECONDS, min(int(today_seconds), discovery_share_seconds(budget_seconds)))
