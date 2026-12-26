from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import osplatform
from agi_maestro.cli_exit import StaleState
from agi_maestro.db import (
    compute_file_blob_hash,
    connect,
    normalize_rel_path,
    record_event,
)
from agi_maestro.recovery import (
    check_disk_space,
    detect_moved_repositories,
    git_output,
    quarantine_worktree,
)
from agi_maestro.repair_settings import RepairSettings, repair_settings
from agi_maestro.review import assert_not_markdown_checkbox
from agi_maestro.verification import transition_audit_run_status, verify_snapshot_consistency

FORBIDDEN_SECRET_NAMES = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    ".env.staging",
    ".env.test",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "service-account.json",
    "secrets.json",
}
ALLOWED_ENV_TEMPLATES = {
    ".env.example",
    ".env.sample",
    ".env.template",
}
FORBIDDEN_SECRET_SUFFIXES = {
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".wal",
    ".shm",
}
FORBIDDEN_SHARED_DIRS = {
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
}

RAW_PRINT_PATTERN = re.compile(r"^\+\s*print\s*\(", re.MULTILINE)
SECRET_DIFF_PATTERNS = [
    re.compile(r"^\+.*(AIza[0-9A-Za-z_-]{20,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY)", re.MULTILINE),
]
DESTRUCTIVE_DIFF_PATTERNS = [
    re.compile(r"^\+.*(git\s+push\s+--force|git\s+reset\s+--hard|DROP\s+TABLE|DROP\s+DATABASE)", re.IGNORECASE | re.MULTILINE),
]

# Test collection and runner configuration: a fix may add or change a test, never the file that decides which tests
# run (ADR 0012 §3). The names are matched on the file name, in any directory.
_TEST_RUNNER_CONFIG_NAMES = ("pytest.ini", "tox.ini", "setup.cfg", "conftest.py")
_TEST_RUNNER_CONFIG_PREFIXES = ("jest.config.", "vitest.config.", ".mocharc")
# Markers that stop a test from running. ``@pytest.mark.skip`` also covers ``skipif``/``skipUnless``: a decorator
# that can disable a test is a skip marker. The specific JavaScript forms come before the generic ``.skip(``.
_SKIP_MARKERS = (
    "@pytest.mark.skip",
    "pytest.skip(",
    "@unittest.skip",
    "it.skip",
    "describe.skip",
    "test.skip",
    ".skip(",
    "xit(",
    "xdescribe(",
)
# Subject prefixes of the review-branch commit that carries the changes made after the last verified finding. The
# old prefix stays recognized: a branch created by an older version must still be undoable after an upgrade.
_REVIEW_COMMIT_SUBJECT_PREFIXES = ("AGI Maestro fix for ", "Auditor fix for ")


def is_forbidden_secret_or_db_file(rel_path: Path | str) -> bool:
    p = Path(str(rel_path).replace("\\", "/"))
    for part in p.parts:
        lower = part.lower()
        if lower in ALLOWED_ENV_TEMPLATES:
            continue
        if lower in FORBIDDEN_SECRET_NAMES or lower.startswith(".env."):
            return True
    name_lower = p.name.lower()
    if name_lower in ALLOWED_ENV_TEMPLATES:
        return False
    if name_lower in FORBIDDEN_SECRET_NAMES or name_lower.startswith(".env."):
        return True
    if p.suffix.lower() in FORBIDDEN_SECRET_SUFFIXES:
        return True
    return False


def _is_link_or_junction(path: Path) -> bool:
    return path.is_symlink() or osplatform.is_junction(path)


def _tracked_at_head(worktree_path: Path) -> dict[str, str]:
    """Every path Git tracks in the worktree's ``HEAD``, with the file mode Git records for it.

    ``git ls-tree -r -z --full-tree HEAD`` lists the commit's tree, one entry per path: ``<mode> SP <type> SP
    <object> TAB <path> NUL``. The mode is what tells a symlink (``120000``) from a file, which is the difference the
    sanitizer needs: the repository's own files stay the repository's. A directory that is not a repository at all
    (the runtime-context snapshot export) has no tracked path, and everything there is treated as untracked.
    """
    try:
        res = subprocess.run(
            ["git", "-C", str(worktree_path), "ls-tree", "-r", "-z", "--full-tree", "HEAD"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if res.returncode != 0:
        return {}
    tracked: dict[str, str] = {}
    for entry in (res.stdout or "").split("\0"):
        meta, _, path = entry.partition("\t")
        fields = meta.split()
        if len(fields) < 3 or not path:
            continue
        tracked[path] = fields[0]
    return tracked


def _link_stays_inside(worktree_path: Path, link_path: Path) -> bool:
    """Whether a link's target is inside the worktree itself (a tracked ``docs/latest -> v2``), never outside it.

    Only a link the repository tracks and whose target stays inside is kept: a link that leaves the worktree (a
    ``node_modules`` junction into the user's real checkout, a link to ``C:\\Users``) is the escape the sanitizer
    exists for.
    """
    try:
        target = os.readlink(link_path)
    except (OSError, ValueError):
        return False
    resolved = Path(target) if os.path.isabs(target) else link_path.parent / target
    try:
        resolved.resolve().relative_to(worktree_path.resolve())
    except (OSError, ValueError):
        return False
    return True


def sanitize_and_verify_worktree_isolation(worktree_path: Path) -> dict[str, Any]:
    """Enforce Phase 5 worktree isolation: no shared mutable node_modules/.venv links and no secret/DB files.

    What Git tracks is never taken out of the repository, only out of the agent's sight. A tracked secret or database
    file (``tests/fixtures/test_cert.pem``, a ``sample.sqlite`` a test reads) is removed while the agent works, so it
    cannot read it, and :func:`restore_sanitized_tracked_paths` puts it back from ``HEAD`` before the tests and before
    every commit: the delivered branch never carries the deletion of a file the user committed. A tracked symlink is
    treated the same way, except that one whose target stays inside the worktree is kept as it is. Everything
    untracked is removed as before: an ignored ``.env``, a virtualenv link, a leftover database.

    The returned ``removed_tracked_paths`` lists the tracked paths this call hid (they are also in ``removed_links``
    or ``removed_forbidden_files``, which keep reporting everything that was taken away), for a caller that wants the
    worktree complete again.
    """
    removed_links: list[str] = []
    removed_forbidden_files: list[str] = []
    removed_tracked_paths: list[str] = []
    tracked = _tracked_at_head(worktree_path)

    def hide_tracked(rel_posix: str) -> None:
        """Record a tracked path this call removed, so the restore knows this is not a deletion of the fix."""
        if rel_posix in tracked:
            removed_tracked_paths.append(rel_posix)

    for root_str, dirs, files in os.walk(worktree_path, topdown=True, followlinks=False):
        root_path = Path(root_str)
        if ".git" in dirs:
            dirs.remove(".git")

        for d in list(dirs):
            d_path = root_path / d
            rel = d_path.relative_to(worktree_path).as_posix()
            if _is_link_or_junction(d_path) or d.lower() in FORBIDDEN_SHARED_DIRS:
                if _is_link_or_junction(d_path):
                    if tracked.get(rel) == "120000" and _link_stays_inside(worktree_path, d_path):
                        continue  # the repository ships this link and it stays inside the repository
                    try:
                        os.unlink(d_path)
                    except OSError:
                        shutil.rmtree(d_path, ignore_errors=True)
                    removed_links.append(str(d_path.relative_to(worktree_path)))
                    hide_tracked(rel)
                    dirs.remove(d)
                elif d.lower() in ("node_modules", ".venv", "venv"):
                    shutil.rmtree(d_path, ignore_errors=True)
                    removed_links.append(str(d_path.relative_to(worktree_path)))
                    dirs.remove(d)

        for f in files:
            if f == ".git":
                continue
            f_path = root_path / f
            rel = f_path.relative_to(worktree_path)
            rel_posix = rel.as_posix()
            if _is_link_or_junction(f_path):
                if tracked.get(rel_posix) == "120000" and _link_stays_inside(worktree_path, f_path):
                    continue  # the repository ships this link and it stays inside the repository
                try:
                    f_path.unlink()
                    removed_links.append(str(rel))
                    hide_tracked(rel_posix)
                except OSError:
                    pass
            elif is_forbidden_secret_or_db_file(rel):
                try:
                    f_path.unlink()
                    removed_forbidden_files.append(str(rel))
                    hide_tracked(rel_posix)
                except OSError:
                    pass

    return {
        "isolated": True,
        "removed_links": removed_links,
        "removed_forbidden_files": removed_forbidden_files,
        "removed_tracked_paths": removed_tracked_paths,
    }


def hide_tracked_secrets(worktree_path: Path) -> list[str]:
    """Take the tracked secret and database files out of a writer's sight again, and answer which ones went.

    The other half of :func:`restore_sanitized_tracked_paths`: the baseline, the tests and the diff review put those
    files back, and the next writer must not read them. Only what the sanitizer hides *because Git tracks it* is
    touched here; everything untracked was already judged by the sanitizer after the last writer. A path is never
    followed through a link: a directory a writer replaced with a link leads outside the worktree.
    """
    hidden: list[str] = []
    for rel, mode in _tracked_at_head(worktree_path).items():
        path = worktree_path / rel
        is_link = mode == "120000"
        if not is_link and not is_forbidden_secret_or_db_file(Path(rel)):
            continue
        try:
            if any(_is_link_or_junction(parent) for parent in _parents_inside(worktree_path, path)):
                continue
            if is_link and (not _is_link_or_junction(path) or _link_stays_inside(worktree_path, path)):
                continue
            if not is_link and not path.is_file():
                continue
            path.unlink()
        except OSError:
            continue
        hidden.append(rel)
    return hidden


def _parents_inside(root: Path, path: Path) -> list[Path]:
    """The directories between ``root`` and ``path``, both left out."""
    parents: list[Path] = []
    parent = path.parent
    while parent != root and parent != parent.parent:
        parents.append(parent)
        parent = parent.parent
    return parents


def restore_sanitized_tracked_paths(worktree_path: Path) -> list[str]:
    """Put back the tracked files and links the sanitizer hides from the agent, and answer which one went back.

    The caller runs this before the project's tests and before every commit, so a fixture a test reads is there and
    a commit can only stage what the fix changed. It restores exactly what Git tracks and the worktree is missing:
    a secret or database file (:func:`is_forbidden_secret_or_db_file`) and a tracked symlink, in the two places they
    can come from -- the sanitizer's own removal, and a fix that deleted one (the red-team check refuses a change to
    such a file, and a deletion must never reach the delivered branch either). An untracked ``.env`` the writer
    created is not restored: it stays removed, which is what the isolation is for.

    ``git status --porcelain`` is the source of truth, so a worktree where nothing was hidden costs one call and no
    write. A directory that is not a repository has no tracked paths and nothing is restored.
    """
    tracked = _tracked_at_head(worktree_path)
    if not tracked:
        return []
    try:
        status = subprocess.run(
            ["git", "-C", str(worktree_path), "status", "--porcelain=v1", "-z", "--untracked-files=no",
             "--no-renames"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if status.returncode != 0:
        return []
    missing: list[str] = []
    for entry in (status.stdout or "").split("\0"):
        # `XY <path>`: `-z` never quotes a path and `--no-renames` never adds a second one.
        if len(entry) < 4 or "D" not in entry[:2]:
            continue
        rel = entry[3:]
        if not rel:
            continue
        if tracked.get(rel) == "120000" or is_forbidden_secret_or_db_file(rel):
            missing.append(rel)
    if not missing:
        return []
    try:
        res = subprocess.run(
            ["git", "-C", str(worktree_path), "checkout", "HEAD", "--", *missing],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    return missing if res.returncode == 0 else []


def revalidate_finding_against_repo(
    repo_path: Path,
    finding: dict[str, Any],
    *,
    expected_base_commit: str | None = None,
) -> dict[str, Any]:
    """Revalidate a selected finding against current HEAD and working tree before acting.

    Never blindly copies uncommitted patches: if uncommitted changes affect a finding's
    file, pauses the finding with SKIPPED_RECONCILIATION.
    """
    if not repo_path.is_dir():
        return {
            "valid": False,
            "status": "SKIPPED_RECONCILIATION",
            "reason": f"Repository path does not exist: {repo_path}",
        }
    current_head = git_output(repo_path, "rev-parse", "HEAD")
    if not current_head:
        return {
            "valid": False,
            "status": "SKIPPED_RECONCILIATION",
            "reason": "Unable to resolve current Git HEAD.",
        }

    eff_expected_commit = expected_base_commit or str(finding.get("base_commit_sha") or "")
    if eff_expected_commit and eff_expected_commit not in ("", "UNCOMMITTED_WORKTREE"):
        if current_head != eff_expected_commit:
            return {
                "valid": False,
                "status": "SKIPPED_RECONCILIATION",
                "reason": (
                    f"Repository Git HEAD changed from expected base commit "
                    f"({eff_expected_commit[:12]} -> {current_head[:12]})."
                ),
            }

    from agi_maestro.ci_check import has_ci_config, is_ci_finding

    if is_ci_finding(finding):
        # The CI finding targets a file that does not exist yet; it is still valid while the repository has no CI.
        if has_ci_config(repo_path):
            return {
                "valid": False,
                "status": "SKIPPED_RECONCILIATION",
                "reason": "The repository has a CI configuration now; the CI finding no longer applies.",
            }
        return {
            "valid": True,
            "status": "REVALIDATED",
            "reason": "Repository still has no CI configuration.",
            "current_head": current_head,
        }

    file_path = normalize_rel_path(finding.get("file_path"))
    if file_path:
        # Check if uncommitted changes (staged, unstaged, or untracked) affect this file
        porcelain = git_output(repo_path, "status", "--porcelain=v1", "--", file_path)
        diff_head = git_output(repo_path, "diff", "HEAD", "--", file_path)
        if porcelain or diff_head:
            return {
                "valid": False,
                "status": "SKIPPED_RECONCILIATION",
                "reason": (
                    f"Uncommitted changes in working tree affect '{file_path}'. "
                    "Never blindly copying dirty patches; pausing finding for reconciliation."
                ),
            }

        target_file = (repo_path / file_path).resolve()
        try:
            target_file.relative_to(repo_path.resolve())
        except ValueError:
            return {
                "valid": False,
                "status": "SKIPPED_RECONCILIATION",
                "reason": f"Finding file_path '{file_path}' escapes repository root.",
            }

        if not target_file.is_file():
            return {
                "valid": False,
                "status": "SKIPPED_RECONCILIATION",
                "reason": f"Target file '{file_path}' no longer exists in repository.",
            }

        recorded_blob_hash = finding.get("file_blob_hash")
        current_blob_hash = compute_file_blob_hash(repo_path, file_path)
        if recorded_blob_hash and current_blob_hash and recorded_blob_hash != current_blob_hash:
            return {
                "valid": False,
                "status": "SKIPPED_RECONCILIATION",
                "reason": (
                    f"Target file '{file_path}' has changed at HEAD since audit run "
                    f"({recorded_blob_hash[:10]} != {current_blob_hash[:10]}); requires re-evaluation."
                ),
            }

        line_start = finding.get("line_start")
        line_end = finding.get("line_end")
        if line_start is not None:
            total_lines = len(target_file.read_text(encoding="utf-8", errors="replace").splitlines())
            if line_start > max(1, total_lines) or (line_end is not None and line_end > max(1, total_lines)):
                return {
                    "valid": False,
                    "status": "SKIPPED_RECONCILIATION",
                    "reason": f"Finding line range ({line_start}-{line_end}) exceeds file line count ({total_lines}).",
                }

    return {
        "valid": True,
        "status": "REVALIDATED",
        "reason": "Finding revalidated cleanly against current repository state.",
        "current_head": current_head,
    }


# Interpreter/test caches an agent's test run may leave behind: never part of a fix.
_CACHE_EXCLUDES = (":(exclude,glob)**/__pycache__/**", ":(exclude,glob)**/*.pyc", ":(exclude,glob)**/.pytest_cache/**")


def _list_worktree_files(worktree_path: Path) -> dict[str, bytes]:
    """Snapshot all non-.git files in worktree for deterministic per-finding checkpointing."""
    snapshot: dict[str, bytes] = {}
    for root_str, dirs, files in os.walk(worktree_path):
        for skip in (".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"):
            if skip in dirs:
                dirs.remove(skip)
        root_path = Path(root_str)
        for f in files:
            if f == ".git":
                continue
            full = root_path / f
            rel = full.relative_to(worktree_path).as_posix()
            if full.is_file() and not _is_link_or_junction(full):
                snapshot[rel] = full.read_bytes()
    return snapshot


def _snapshot_isolated_worktree(worktree_path: Path) -> dict[str, bytes]:
    """The worktree's post-fix snapshot for the diff policy, with the sanitizer's removals undone afterwards.

    The snapshot is taken while the tracked secret/database files and out-of-repository links are still out of the
    worktree, so it compares exactly with the finding's checkpoint, which was taken the same way. The tracked paths
    are then put back from ``HEAD`` (:func:`restore_sanitized_tracked_paths`): everything that reads the worktree
    after this point -- the red-team diff, the diff review, the project's tests and the commit -- sees the
    repository's own files, and a diff never shows the sanitizer's removal as if the fix had deleted it.
    """
    sanitize_and_verify_worktree_isolation(worktree_path)
    snapshot = _list_worktree_files(worktree_path)
    restore_sanitized_tracked_paths(worktree_path)
    return snapshot


def create_finding_checkpoint(
    worktree_path: Path,
    checkpoints_root: Path,
    exec_id: str,
    finding_id: str,
) -> dict[str, Any]:
    """Create a deterministic per-finding file snapshot checkpoint with path validation.

    The snapshot is taken with the sanitizer's removals in place, like the one after the fix
    (:func:`_snapshot_isolated_worktree`): a tracked fixture a test run had put back would otherwise look like a file
    the fix deleted.
    """
    from agi_maestro.checkpoint import validate_safe_relative_path, worktree_links

    checkpoint_id = f"CHK-{finding_id}-{uuid.uuid4().hex[:8]}"
    chk_dir = checkpoints_root / exec_id / checkpoint_id
    files_dir = chk_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)

    hide_tracked_secrets(worktree_path)
    snapshot = _list_worktree_files(worktree_path)
    manifest_files: dict[str, str] = {}
    for rel_posix, raw_bytes in snapshot.items():
        validate_safe_relative_path(rel_posix)
        dest = files_dir / rel_posix
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw_bytes)
        manifest_files[rel_posix] = hashlib.sha256(raw_bytes).hexdigest()

    head_commit = ""
    git_entry = worktree_path / ".git"
    if git_entry.exists() and not _is_link_or_junction(git_entry):
        # Only the worktree's own repository: a folder inside another one would record that repository's HEAD.
        try:
            head = _git(worktree_path, "rev-parse", "--verify", "HEAD")
            head_commit = head.stdout.strip() if head.returncode == 0 else ""
        except (OSError, subprocess.SubprocessError):
            head_commit = ""
    manifest = {
        "checkpoint_id": checkpoint_id,
        "exec_id": exec_id,
        "finding_id": finding_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        # The commit the worktree stood on: a rollback to this snapshot is only safe while HEAD is still there, or it
        # would undo, in the working tree, what was committed since (ADR 0015 §3).
        "head_commit": head_commit,
        "files": manifest_files,
        # The worktree's links are not files, so they are recorded apart: a restore puts them back instead of
        # deleting a repository's own symlink as if the failed step had created it.
        "links": worktree_links(worktree_path),
    }
    manifest_path = chk_dir / "checkpoint.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "checkpoint_id": checkpoint_id,
        "checkpoint_path": str(manifest_path),
        "file_count": len(manifest_files),
    }


def discard_execution_checkpoints(checkpoints_root: Path, exec_id: str) -> bool:
    """Remove the file snapshots of one execution that reached a final state (ADR 0015 §3).

    ``create_finding_checkpoint`` copies every tracked file of the worktree, so the snapshots of one execution are as
    large as the repository itself, and nothing can read them once the execution is over: a resume of that execution
    is refused, and its findings already carry the hash they were verified with. They are kept only while the
    execution can still be rolled back or quarantined — ``QUARANTINED`` keeps them until the quarantine limit, which
    is what lets the owner look at what the failed run did (``maintenance.prune`` sweeps the leftovers).

    The directory is resolved and must stay inside ``checkpoints_root``: a link planted there is never followed, so a
    damaged execution id can never delete anything outside the folder. A removal that fails is reported as ``False``,
    never raised: the execution's own outcome is already recorded.
    """
    root = Path(checkpoints_root)
    directory = root / str(exec_id)
    try:
        if _is_link_or_junction(directory):
            return False
        resolved_root = root.resolve()
        resolved = directory.resolve()
    except OSError:
        return False
    if resolved == resolved_root or not resolved.is_relative_to(resolved_root) or not resolved.is_dir():
        return False
    try:
        shutil.rmtree(resolved)
    except OSError:
        return False
    return True


def rollback_finding_checkpoint(worktree_path: Path, checkpoint_manifest_path: Path) -> dict[str, Any]:
    """Restore isolated worktree to the exact pre-finding checkpoint state safely via content-addressed verification."""
    from agi_maestro.checkpoint import safe_restore_checkpoint
    return safe_restore_checkpoint(worktree_path, checkpoint_manifest_path)


def compute_changed_files(before: dict[str, bytes], after: dict[str, bytes]) -> list[str]:
    changed: set[str] = set()
    for k, v in after.items():
        if k not in before or before[k] != v:
            changed.add(k)
    for k in before:
        if k not in after:
            changed.add(k)
    return sorted(changed)


def _untracked_added_lines(
    changed_files: list[str],
    *,
    before_snapshot: dict[str, bytes],
    after_snapshot: dict[str, bytes],
    diff_text: str,
) -> dict[str, str]:
    """The added lines of the changed files ``git diff HEAD`` does not show, per path (ADR 0012 §3).

    ``git diff HEAD`` holds the tracked files and the index; an untracked new file is in neither, so a new test file,
    workflow or unscoped new module passed the secret, destructive and print checks unseen. Such a file is new in its
    entirety, so its whole content is the added side: every line gets the ``+`` prefix the diff patterns anchor on. A
    binary file is skipped, exactly as a binary hunk is.
    """
    added: dict[str, str] = {}
    for rel in changed_files:
        if rel in before_snapshot or rel not in after_snapshot:
            continue
        if f"+++ b/{rel}\n" in diff_text:
            continue
        content = after_snapshot[rel]
        if b"\0" in content:
            continue
        text = content.decode("utf-8", errors="replace")
        added[rel] = "".join(f"+{line}\n" for line in text.splitlines())
    return added


def verify_red_team_diff(
    worktree_path: Path,
    *,
    before_snapshot: dict[str, bytes],
    after_snapshot: dict[str, bytes],
    finding: dict[str, Any],
    allowed_files: set[str] | None = None,
    auto_apply_policy: Mapping[str, Any] | None = None,
    repair: RepairSettings | None = None,
) -> dict[str, Any]:
    """Independent adversarial-red-team verification of per-finding worktree changes.

    ``auto_apply_policy`` is the policy snapshot of an execution the auto-apply policy authorized (None when a human
    or the chat authorized it): its ``paths_deny`` and ``max_changed_files`` are enforced here, before the commit,
    and again after delivery. ``repair`` is the ``[repair]`` table (ADR 0012 §3): the size limits and the rules that
    keep a test from passing because it no longer runs. Both default to the built-in defaults.
    """
    changed_files = compute_changed_files(before_snapshot, after_snapshot)
    if not changed_files:
        return {
            "passed": False,
            "notes": "Red-team check failed: no files were modified for this finding.",
            "changed_files": [],
        }

    # Check 1: Forbidden secret, credential, or database files
    for rel in changed_files:
        if is_forbidden_secret_or_db_file(rel):
            return {
                "passed": False,
                "notes": f"Red-team security violation: forbidden secret or database file touched: '{rel}'.",
                "changed_files": changed_files,
            }
        if _is_link_or_junction(worktree_path / rel):
            return {
                "passed": False,
                "notes": f"Red-team security violation: symlink/junction created at '{rel}'.",
                "changed_files": changed_files,
            }

    # Check 2: Scope enforcement (do not silently expand scope to unrelated production modules)
    # A finding's forbidden paths (ADR 0014 §3 E3): the pinned repro test of an E3 finding is data the fix must not
    # touch. It is a test path, which the scope rules below would otherwise allow, so it is checked first. The path
    # comes from the finding's forbidden paths (the repair loop's record) and from its pinned repro evidence, so
    # every path that verifies a fix enforces the same pin.
    forbidden_paths = {
        normalize_rel_path(p) for p in (finding.get("forbidden_paths") or []) if str(p or "").strip()
    }
    try:
        repro = json.loads(str(finding.get("repro_json") or "") or "{}")
        repro_path = str(repro.get("path") or "") if isinstance(repro, dict) else ""
    except ValueError:
        repro_path = ""
    if repro_path.strip():
        forbidden_paths.add(normalize_rel_path(repro_path))
    forbidden_paths.discard("")
    for rel in changed_files:
        if normalize_rel_path(rel) in forbidden_paths:
            return {
                "passed": False,
                "notes": (
                    f"Red-team policy violation: '{rel}' is pinned for this finding (the repro test of an E3 "
                    "finding) and the fix must not change it."
                ),
                "changed_files": changed_files,
            }
    # Check 2b: while a repro is pinned, the fix must not weaken it through the test helpers the repro imports
    # (ADR 0014 §3 E3, §3). A file that existed before the fix under a test directory may not be changed or deleted
    # -- a helper the repro imports could monkeypatch the subject under test -- and a new test file may not be one of
    # the files that decide how the tests run. Adding a new test file is still allowed.
    if repro_path.strip() or forbidden_paths:
        for rel in changed_files:
            if not _is_under_test_dir(rel):
                continue
            if rel in before_snapshot:
                return {
                    "passed": False,
                    "notes": (
                        f"Red-team policy violation: '{rel}' existed before the fix under a test directory and the "
                        "fix must not change or delete it while a repro is pinned."
                    ),
                    "changed_files": changed_files,
                }
            if _is_protected_test_helper(rel):
                return {
                    "passed": False,
                    "notes": (
                        f"Red-team policy violation: '{rel}' decides how the tests run and the fix must not add it "
                        "while a repro is pinned."
                    ),
                    "changed_files": changed_files,
                }
    target_rel = normalize_rel_path(finding.get("file_path"))
    if allowed_files is not None:
        normalized_allowed = {normalize_rel_path(p) for p in allowed_files}
    elif target_rel:
        normalized_allowed = {target_rel}
    else:
        # A finding with no file of its own (a PERF-BENCH finding) is scoped by the files its regression came from:
        # ``repair.allowed_files`` is the one function the writer's prompt reads too, so the prompt and the check
        # never disagree (ADR 0017 §3). A finding with neither a file nor a benchmark scope keeps today's path.
        from agi_maestro.repair import allowed_files as repair_allowed_files

        normalized_allowed = {
            normalize_rel_path(path)
            for path in repair_allowed_files(finding, worktree=worktree_path)
        }
    if target_rel:
        # A dependency finding is filed against a lockfile, but its fix upgrades the declaration the lockfile is
        # generated from: the same mapping ``repair.allowed_files`` uses allows exactly that companion (ADR 0014 §3).
        from agi_maestro.tool_runner import dependency_companion_files

        normalized_allowed.update(dependency_companion_files(finding, worktree=worktree_path))

    from agi_maestro.ci_check import WORKFLOWS_DIR, is_ci_finding

    ci_fix = is_ci_finding(finding)
    if normalized_allowed:
        for rel in changed_files:
            is_test_file = _is_test_path(rel)
            if ci_fix and rel.startswith(WORKFLOWS_DIR) and rel.endswith((".yml", ".yaml")):
                continue  # the CI finding may add any workflow file
            if rel not in normalized_allowed and not is_test_file:
                return {
                    "passed": False,
                    "notes": (
                        f"Red-team scope violation: modified '{rel}' which is outside approved finding target "
                        f"{sorted(normalized_allowed)}."
                    ),
                    "changed_files": changed_files,
                }

    # Check 3: Inspect unified git diff and newly added content for security, destructive-operation and
    # observability violations
    diff_res = subprocess.run(
        ["git", "-C", str(worktree_path), "diff", "HEAD"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    diff_text = diff_res.stdout or ""
    # A new file git does not track yet is absent from that diff: its whole content is added and is checked too.
    untracked_added = _untracked_added_lines(
        changed_files, before_snapshot=before_snapshot, after_snapshot=after_snapshot, diff_text=diff_text
    )
    added_text = "".join(untracked_added.values())

    for pattern in SECRET_DIFF_PATTERNS:
        if pattern.search(diff_text) or pattern.search(added_text):
            return {
                "passed": False,
                "notes": "Red-team security violation: hardcoded secret/token pattern detected in diff.",
                "changed_files": changed_files,
            }

    for pattern in DESTRUCTIVE_DIFF_PATTERNS:
        if pattern.search(diff_text) or pattern.search(added_text):
            return {
                "passed": False,
                "notes": "Red-team destructive-operation violation: destructive git or SQL operation detected in diff.",
                "changed_files": changed_files,
            }

    # Check raw print() in modified non-test Python files
    for rel in changed_files:
        is_py = rel.endswith(".py")
        is_test = _is_test_path(rel)
        if is_py and not is_test and rel in after_snapshot:
            if rel in untracked_added:
                if RAW_PRINT_PATTERN.search(untracked_added[rel]):
                    return {
                        "passed": False,
                        "notes": f"Red-team Observability violation: raw print() added in production file '{rel}'.",
                        "changed_files": changed_files,
                    }
                continue
            file_diff_res = subprocess.run(
                ["git", "-C", str(worktree_path), "diff", "HEAD", "--", rel],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            file_diff = file_diff_res.stdout or ""
            if RAW_PRINT_PATTERN.search(file_diff):
                return {
                    "passed": False,
                    "notes": f"Red-team Observability violation: raw print() added in production file '{rel}'.",
                    "changed_files": changed_files,
                }

    # Check 4: Diff policy before commit (ADR 0012 §3): size limits, the auto-apply policy of an auto-approved
    # execution, and no change that would make a test pass by no longer running.
    policy_note = _diff_policy_violation(
        changed_files,
        diff_text=diff_text,
        before_snapshot=before_snapshot,
        after_snapshot=after_snapshot,
        auto_apply_policy=auto_apply_policy,
        repair=repair or RepairSettings(),
    )
    if policy_note:
        return {
            "passed": False,
            "notes": policy_note,
            "changed_files": changed_files,
        }

    return {
        "passed": True,
        "notes": f"Red-team checks passed across {len(changed_files)} file(s).",
        "changed_files": changed_files,
    }


def _tool_recheck_failure(worktree_path: Path, finding: dict[str, Any], db_path: Path) -> str | None:
    """Why an E1 tool finding's fix is not verified, or ``None`` when the tool's recheck passed (ADR 0014 §3).

    Every path that can mark a finding ``VERIFIED`` runs this before it commits: the repair worker's own cycle, the
    chat agent's ``verify`` step and the executor's non-repair verification branch. A finding no tool found (the CI
    finding) has nothing to re-check, so it passes. A recheck that cannot run is a failure, never a pass, and the
    returned sentence names the recheck's status and reason so the caller can feed it back.
    """
    from agi_maestro.repair import TOOL_RECHECK_PASSED, _is_tool_finding, tool_recheck

    if not _is_tool_finding(finding):
        return None
    recheck = tool_recheck(worktree_path, finding, db_path=db_path)
    status = str(recheck.get("status") or "").strip()
    if status == TOOL_RECHECK_PASSED:
        return None
    reason = str(recheck.get("reason") or recheck.get("feedback") or "the tool did not verify the fix").strip()
    return f"the tool recheck did not pass ({status or 'unknown'}): {reason}"


def _benchmark_recheck_failure(worktree_path: Path, finding: dict[str, Any], db_path: Path) -> str | None:
    """Why a ``PERF-BENCH`` finding's fix is not verified, or ``None`` when measuring again accepts it (ADR 0017 §3).

    Every path that can mark a finding ``VERIFIED`` runs this before it commits: the repair worker's own cycle, the
    chat agent's ``verify`` step and the executor's non-repair verification branch. A finding no benchmark produced has
    nothing to measure, so it passes. A recheck that cannot run is a failure, never a pass, and the returned sentence
    names the recheck's status and reason so the caller can feed it back.
    """
    from agi_maestro import paths
    from agi_maestro.benchmarks.recheck import BENCH_RECHECK_PASSED, benchmark_recheck
    from agi_maestro.repair import _is_benchmark_finding

    if not _is_benchmark_finding(finding):
        return None
    recheck = benchmark_recheck(
        worktree_path, finding, db_path=db_path, home=paths.app_home()
    )
    status = str(recheck.get("status") or "").strip()
    if status == BENCH_RECHECK_PASSED:
        return None
    reason = str(
        recheck.get("reason") or recheck.get("feedback") or "the benchmark did not verify the fix"
    ).strip()
    return f"the benchmark recheck did not pass ({status or 'unknown'}): {reason}"


def _ui_recheck_failure(worktree_path: Path, finding: dict[str, Any], db_path: Path) -> str | None:
    """Why a ``UI-RUNTIME`` finding's fix is not verified, or ``None`` when the browser run accepts it (ADR 0017 §2).

    Every path that can mark a finding ``VERIFIED`` runs this before it commits: the repair worker's own cycle, the
    chat agent's ``verify`` step and the executor's non-repair verification branch. A finding no browser run produced
    has nothing to re-run, so it passes. A recheck that cannot run is a failure, never a pass, and the returned
    sentence names the recheck's status and reason so the caller can feed it back.
    """
    from agi_maestro import paths
    from agi_maestro.repair import _is_ui_runtime_finding
    from agi_maestro.runtime_context.ui_recheck import UI_RECHECK_PASSED, ui_recheck

    if not _is_ui_runtime_finding(finding):
        return None
    recheck = ui_recheck(worktree_path, finding, db_path=db_path, home=paths.app_home())
    status = str(recheck.get("status") or "").strip()
    if status == UI_RECHECK_PASSED:
        return None
    reason = str(
        recheck.get("reason") or recheck.get("feedback") or "the browser run did not verify the fix"
    ).strip()
    return f"the UI recheck did not pass ({status or 'unknown'}): {reason}"


def _repro_acceptance_failure(
    worktree_path: Path, finding: dict[str, Any], project_row: Any, *, project_key: str
) -> str | None:
    """Why a finding whose row carries a pinned repro is not verified, or ``None`` when the repro is accepted.

    Every path that can mark a finding ``VERIFIED`` runs this before it commits (ADR 0014 §3 E3, §3): the repair
    worker's own cycle, the chat agent's ``verify`` step and the executor's non-repair verification branch. The
    pinned file must still be there with its sha256, and it must run green twice in the container. A finding with no
    ``repro_json`` carrying a path and a hash has nothing to accept, so it passes.
    """
    from agi_maestro.repair import repro_acceptance, repro_runner
    from agi_maestro.review import repro_evidence_of

    repro = repro_evidence_of(finding)
    if not str(repro.get("path") or "").strip() or not str(repro.get("hash") or "").strip():
        return None
    keys = project_row.keys() if project_row is not None else ()
    runner = repro_runner(
        worktree_path,
        timeout_seconds=project_row["test_timeout_seconds"] if "test_timeout_seconds" in keys else None,
        project_key=project_key,
        test_image=project_row["test_image"] if "test_image" in keys else None,
    )
    step = repro_acceptance(worktree_path, finding, runner=runner)
    if bool(step.get("ok")):
        return None
    reason = str(step.get("reason") or "the pinned repro did not pass").strip()
    return f"the pinned repro did not pass ({step.get('outcome') or 'unknown'}): {reason}"


def _callback_e3(callback_result: Any) -> dict[str, Any] | None:
    """The E3 eligibility decision a repair callback reports, as the execution result carries it (ADR 0014 §3).

    The repair loop takes the decision once per finding and returns it on every result, so the execution's per-finding
    list says whether repro-first ran and, when it did not, why. A callback that is not the repair loop (the chat
    agent's own edits) reports nothing, and the finding carries no ``e3``.
    """
    if not isinstance(callback_result, Mapping):
        return None
    e3 = callback_result.get("e3")
    if not isinstance(e3, Mapping):
        return None
    return {"eligible": bool(e3.get("eligible")), "reason": str(e3.get("reason") or "")}


def _policy_note(rule: str, detail: str) -> str:
    """A diff-policy note: short, names the rule and the file, and never quotes file contents (the repair loop feeds
    it back to the writer)."""
    return f"Diff policy violation ({rule}): {detail}."


def _diff_policy_violation(
    changed_files: list[str],
    *,
    diff_text: str,
    before_snapshot: dict[str, bytes],
    after_snapshot: dict[str, bytes],
    auto_apply_policy: Mapping[str, Any] | None,
    repair: RepairSettings,
) -> str | None:
    """The first diff-policy violation of ADR 0012 §3, or None when the diff may be committed."""
    if len(changed_files) > repair.max_changed_files:
        return _policy_note(
            "size",
            f"{len(changed_files)} changed files exceed [repair] max_changed_files={repair.max_changed_files}",
        )
    lines = _diff_line_count(diff_text, changed_files=changed_files, after_snapshot=after_snapshot)
    if lines > repair.max_diff_lines:
        return _policy_note(
            "size", f"{lines} added+removed lines exceed [repair] max_diff_lines={repair.max_diff_lines}"
        )
    if auto_apply_policy is not None:
        from agi_maestro.apply_policy import changed_files_violations

        for violation in changed_files_violations(dict(auto_apply_policy), changed_files):
            return _policy_note("auto-apply policy", violation)
    return _test_integrity_violation(
        changed_files, before_snapshot=before_snapshot, after_snapshot=after_snapshot
    )


def _diff_paths(diff_text: str) -> set[str]:
    """The files a unified diff mentions, from its ``--- a/`` and ``+++ b/`` headers."""
    out: set[str] = set()
    for line in diff_text.splitlines():
        for prefix in ("--- a/", "+++ b/"):
            if line.startswith(prefix):
                out.add(line[len(prefix):].strip())
    return out


def _diff_line_count(diff_text: str, *, changed_files: list[str], after_snapshot: dict[str, bytes]) -> int:
    """Added plus removed lines of the unified diff, without the file headers. A file the diff does not mention
    (untracked) contributes its added lines from the snapshot; a binary file contributes none."""
    total = 0
    in_hunk = False
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            continue
        if line.startswith("@@"):
            in_hunk = True
            continue
        if in_hunk and line.startswith(("+", "-")):
            total += 1
    mentioned = _diff_paths(diff_text)
    for rel in changed_files:
        if rel in mentioned:
            continue
        raw = after_snapshot.get(rel)
        if raw is not None:
            total += _text_line_count(raw)
    return total


def _decode_text(raw: bytes | None) -> str | None:
    """A file's text, or None when it is binary (a NUL byte or content that is not UTF-8)."""
    if raw is None or b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _text_line_count(raw: bytes) -> int:
    """The lines of a text file; 0 for a binary one."""
    text = _decode_text(raw)
    return 0 if text is None else len(text.splitlines())


def _added_lines(before: bytes | None, after: bytes) -> list[str]:
    """The lines a change adds to a text file (none for a binary file)."""
    after_text = _decode_text(after)
    if after_text is None:
        return []
    before_text = _decode_text(before) or ""
    return [
        line[1:]
        for line in difflib.unified_diff(before_text.splitlines(), after_text.splitlines(), lineterm="", n=0)
        if line.startswith("+") and not line.startswith("+++")
    ]


def _is_test_runner_config(rel: str) -> bool:
    """A file that decides which tests run: pytest, tox, setup.cfg, conftest, Jest, Vitest or Mocha."""
    name = rel.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name in _TEST_RUNNER_CONFIG_NAMES or name.startswith(_TEST_RUNNER_CONFIG_PREFIXES)


def _pytest_sections(raw: bytes | None) -> list[str]:
    """The ``[tool.pytest...]`` tables of a pyproject.toml, as their stripped lines."""
    text = _decode_text(raw)
    if text is None:
        return []
    out: list[str] = []
    keep = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            keep = stripped.lstrip("[").startswith("tool.pytest")
            if keep:
                out.append(stripped)
            continue
        if keep:
            out.append(stripped)
    return out


def _package_json_test_config(raw: bytes | None) -> Any:
    """The test script and the Jest section of a package.json; its test-related lines when it does not parse."""
    text = _decode_text(raw)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return [line.strip() for line in text.splitlines() if '"test"' in line or '"jest"' in line]
    if not isinstance(data, dict):
        return None
    scripts = data.get("scripts")
    return {"test": scripts.get("test") if isinstance(scripts, dict) else None, "jest": data.get("jest")}


def _test_integrity_violation(
    changed_files: list[str], *, before_snapshot: dict[str, bytes], after_snapshot: dict[str, bytes]
) -> str | None:
    """Refuse a diff that would make a test pass by no longer running (ADR 0012 §3). Adding or changing a test is
    allowed; deleting one, adding a skip marker, or changing test collection or runner configuration is not."""
    for rel in changed_files:
        if _is_test_runner_config(rel):
            return _policy_note("test integrity", f"test runner configuration '{rel}' was changed")
    for rel in changed_files:
        if _is_test_path(rel) and rel not in after_snapshot:
            return _policy_note("test integrity", f"test file '{rel}' was deleted")
    for rel in changed_files:
        if not _is_test_path(rel) or rel not in after_snapshot:
            continue
        added = _added_lines(before_snapshot.get(rel), after_snapshot[rel])
        for marker in _SKIP_MARKERS:
            if any(marker in line for line in added):
                return _policy_note("test integrity", f"skip marker '{marker}' added in test file '{rel}'")
    for rel in changed_files:
        name = rel.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if name == "pyproject.toml":
            if _pytest_sections(before_snapshot.get(rel)) != _pytest_sections(after_snapshot.get(rel)):
                return _policy_note("test integrity", f"the [tool.pytest] section of '{rel}' was changed")
        elif name == "package.json":
            if _package_json_test_config(before_snapshot.get(rel)) != _package_json_test_config(
                after_snapshot.get(rel)
            ):
                return _policy_note(
                    "test integrity", f"the \"test\" script or \"jest\" section of '{rel}' was changed"
                )
    return None


def _run_shell_test(worktree_path: Path, command: list[str] | None, timeout: int = 120) -> tuple[bool, str]:
    if not command:
        return True, "No external test command configured; treated as pass."
    from agi_maestro.ci_check import project_test_environment

    env = project_test_environment()  # untrusted project code: no credentials from the environment
    try:
        res = subprocess.run(
            command,
            cwd=str(worktree_path),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        output = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()[-1000:]
        return res.returncode == 0, output
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def _compensate_created_worktree(
    repo_path: Path,
    worktree_path: Path,
    branch_name: str | None = None,
) -> dict[str, Any]:
    """Deterministically remove an uncommitted/orphaned Git worktree, prune metadata, and delete its branch."""
    removed_wt = False
    pruned = False
    removed_branch = False
    errors: list[str] = []

    if repo_path.is_dir():
        try:
            rm_res = subprocess.run(
                ["git", "-C", str(repo_path), "worktree", "remove", "--force", str(worktree_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            removed_wt = rm_res.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"git worktree remove failed: {exc}")

    if worktree_path.exists():
        try:
            shutil.rmtree(worktree_path, ignore_errors=True)
            removed_wt = not worktree_path.exists()
        except OSError as exc:
            errors.append(f"rmtree failed: {exc}")

    if repo_path.is_dir():
        try:
            pr_res = subprocess.run(
                ["git", "-C", str(repo_path), "worktree", "prune"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
            pruned = pr_res.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"git worktree prune failed: {exc}")

        if branch_name:
            try:
                br_res = subprocess.run(
                    ["git", "-C", str(repo_path), "branch", "-D", branch_name],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                removed_branch = br_res.returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                pass

    return {
        "compensated": not worktree_path.exists(),
        "removed_worktree": removed_wt,
        "pruned_git_worktrees": pruned,
        "removed_branch": removed_branch,
        "errors": errors,
    }


def _record_worktree_op_out_of_band(
    db_path: Path,
    *,
    op_id: str,
    exec_id: str,
    project_key: str,
    run_id: str,
    approval_id: str,
    repo_path: str,
    worktree_path: str,
    branch_name: str,
    base_commit: str,
    status: str,
    error: str | None = None,
) -> None:
    """Persist worktree operation tracking when no outer write lock is held."""
    with connect(db_path) as op_conn:
        op_conn.execute(
            """INSERT INTO execution_worktree_ops(
                op_id, exec_id, project_key, run_id, approval_id,
                repo_path, worktree_path, branch_name, base_commit, status, error
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(op_id) DO UPDATE SET
                status=excluded.status,
                error=excluded.error,
                updated_at=CURRENT_TIMESTAMP""",
            (
                op_id,
                exec_id,
                project_key,
                run_id,
                approval_id,
                repo_path,
                worktree_path,
                branch_name,
                base_commit,
                status,
                error,
            ),
        )
        op_conn.commit()


def _is_test_path(rel: str) -> bool:
    """Test file by explicit convention (``test_*.py``, ``*_test.py``, ``conftest.py`` or a ``test``/``tests``
    directory) -- not any name that merely contains "test" (``attestation.py``, ``latest.py``)."""
    parts = [x for x in rel.replace("\\", "/").lower().split("/") if x]
    if not parts:
        return False
    name = parts[-1]
    stem = name.rsplit(".", 1)[0]
    return (
        any(d in ("test", "tests") for d in parts[:-1])
        or stem.startswith("test_")
        or stem.endswith("_test")
        or name == "conftest.py"
    )


def _is_under_test_dir(rel: str) -> bool:
    """A file under a ``test``/``tests`` directory: where a repro test and the helpers it imports live."""
    parts = [x for x in rel.replace("\\", "/").lower().split("/") if x]
    return any(part in ("test", "tests") for part in parts[:-1])


def _is_protected_test_helper(rel: str) -> bool:
    """A file that decides how the tests run, even when a fix adds it: ``conftest.py``, ``__init__.py`` and the
    runner configuration (ADR 0014 §3 E3, §3)."""
    name = rel.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name in ("conftest.py", "__init__.py") or _is_test_runner_config(rel)


def reconcile_interrupted_worktree_ops(
    db_path: Path,
    *,
    project_key: str | None = None,
) -> list[dict[str, Any]]:
    """Reconcile and clean up any orphaned Git worktrees left behind by an interrupted execution startup."""
    reconciled: list[dict[str, Any]] = []
    with connect(db_path) as conn:
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='execution_worktree_ops'"
        ).fetchone()
        if not has_table:
            return reconciled
        sql = "SELECT * FROM execution_worktree_ops WHERE status IN ('PREPARING', 'WORKTREE_CREATED', 'COMPENSATION_FAILED')"
        params: list[Any] = []
        if project_key:
            sql += " AND project_key=?"
            params.append(project_key)
        rows = conn.execute(sql, params).fetchall()

        for row in rows:
            op_id = str(row["op_id"])
            exec_id = str(row["exec_id"])
            has_exec = conn.execute(
                "SELECT 1 FROM execution_runs WHERE exec_id=?",
                (exec_id,),
            ).fetchone()
            if has_exec:
                conn.execute(
                    "UPDATE execution_worktree_ops SET status='COMMITTED', updated_at=CURRENT_TIMESTAMP WHERE op_id=?",
                    (op_id,),
                )
                reconciled.append({"op_id": op_id, "exec_id": exec_id, "status": "COMMITTED"})
            else:
                comp = _compensate_created_worktree(
                    Path(row["repo_path"]),
                    Path(row["worktree_path"]),
                    row["branch_name"],
                )
                new_status = "COMPENSATED" if comp["compensated"] else "COMPENSATION_FAILED"
                err_txt = "; ".join(comp["errors"]) if comp["errors"] else row["error"]
                conn.execute(
                    "UPDATE execution_worktree_ops SET status=?, error=?, updated_at=CURRENT_TIMESTAMP WHERE op_id=?",
                    (new_status, err_txt, op_id),
                )
                reconciled.append({"op_id": op_id, "exec_id": exec_id, "status": new_status, **comp})
        conn.commit()
    return reconciled


def _validate_finding_lineage_and_eligibility(
    conn: Any,
    *,
    project_key: str,
    run_id: str,
    finding_id: str,
    require_open: bool = True,
) -> dict[str, Any]:
    """Re-verify finding eligibility, verification status, evidence status, remediation safety,
    and primary != verifier conversation independence at every execution security boundary.
    """
    run_row = conn.execute(
        "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
        (run_id, project_key),
    ).fetchone()
    if not run_row:
        raise RuntimeError(f"Audit run '{run_id}' not found for project '{project_key}'.")

    unresolved_vruns = conn.execute(
        """SELECT verification_run_id, status FROM audit_verification_runs
           WHERE audit_run_id=? AND status NOT IN ('FINALIZED', 'COMPLETED', 'ARCHIVED')""",
        (run_id,),
    ).fetchall()
    if unresolved_vruns:
        pending_desc = ", ".join(f"{r['verification_run_id']}({r['status']})" for r in unresolved_vruns)
        raise RuntimeError(
            f"Execution rejected: audit run '{run_id}' has unresolved verification run(s): {pending_desc}."
        )

    unverified_cands = conn.execute(
        """SELECT candidate_finding_id FROM candidate_findings
           WHERE run_id=? AND status='CANDIDATE'""",
        (run_id,),
    ).fetchall()
    if unverified_cands:
        cids = [str(r["candidate_finding_id"]) for r in unverified_cands]
        raise RuntimeError(
            f"Execution rejected: audit run '{run_id}' has unverified candidate finding(s): {cids}."
        )

    f_row = conn.execute(
        "SELECT * FROM findings WHERE finding_id=? AND project_key=?",
        (finding_id, project_key),
    ).fetchone()
    if not f_row:
        raise RuntimeError(f"Approved finding '{finding_id}' not found for project '{project_key}'.")
    if run_id not in (f_row["run_id"], f_row["last_seen_run_id"]):
        raise RuntimeError(
            f"Approved finding '{finding_id}' does not belong to audit run '{run_id}'."
        )
    if require_open and str(f_row["lifecycle"]) != "OPEN":
        raise RuntimeError(
            f"Approved finding '{finding_id}' is no longer OPEN (lifecycle={f_row['lifecycle']})."
        )
    if str(f_row["verification_status"] or "") not in ("VERIFIED", "CONFIRMED") or int(f_row["execution_eligible"] or 0) != 1:
        raise RuntimeError(f"Approved finding '{finding_id}' is not verified/execution-eligible.")
    if str(f_row["evidence_class"] or "E2") == "E4":
        raise RuntimeError(
            f"Approved finding '{finding_id}' is an advisory (E4) and can never be executed; "
            "DEFER, DISMISS or SKIP it."
        )
    if str(f_row["evidence_validation_status"] or "") not in ("PASSED", "VALID"):
        raise RuntimeError(f"Approved finding '{finding_id}' failed evidence validation.")

    f_keys = f_row.keys()
    rem_safe = (
        int(f_row["remediation_safe"])
        if ("remediation_safe" in f_keys and f_row["remediation_safe"] is not None)
        else 0
    )
    if rem_safe != 1:
        raise RuntimeError(f"Approved finding '{finding_id}' is marked remediation_safe=0.")

    f_vrun_id = str(
        (f_row["verification_run_id"] if "verification_run_id" in f_keys else None)
        or (f_row["verified_by_run_id"] if "verified_by_run_id" in f_keys else None)
        or ""
    ).strip()
    if not f_vrun_id:
        raise RuntimeError(f"Approved finding '{finding_id}' is missing verification_run_id lineage.")

    vrun_row = conn.execute(
        """SELECT * FROM audit_verification_runs
           WHERE verification_run_id=? AND audit_run_id=? AND status IN ('FINALIZED', 'COMPLETED')""",
        (f_vrun_id, run_id),
    ).fetchone()
    if not vrun_row:
        raise RuntimeError(
            f"Approved finding '{finding_id}' references unfinalized or mismatched verification_run_id '{f_vrun_id}'."
        )

    primary_conv = str(run_row["agent_conversation_id"] or "").strip()
    f_v_conv = str(f_row["verifier_conversation_id"] or vrun_row["verifier_conversation_id"] or "").strip()
    if not f_v_conv:
        raise RuntimeError(f"Approved finding '{finding_id}' is missing verifier_conversation_id.")
    if primary_conv and primary_conv == f_v_conv:
        raise RuntimeError(
            f"Independence violation for finding '{finding_id}': verifier_conversation_id matches primary conversation."
        )

    cand_row = conn.execute(
        """SELECT source_origin, discovered_by_conversation_id
           FROM candidate_findings
           WHERE run_id=? AND (candidate_finding_id=? OR canonical_finding_id=?)
           LIMIT 1""",
        (run_id, finding_id, finding_id),
    ).fetchone()
    if cand_row and str(cand_row["source_origin"] or "") == "VERIFIER_DISCOVERED":
        disc_conv = str(cand_row["discovered_by_conversation_id"] or "").strip()
        if disc_conv and disc_conv == f_v_conv:
            raise RuntimeError(
                f"Independence violation for verifier-discovered finding '{finding_id}': "
                "follow-up verifier conversation matches discovering conversation."
            )

    return dict(f_row)


def _needs_escalation_finding_ids(
    conn: sqlite3.Connection,
    *,
    project_key: str,
    run_id: str,
    approved: list[str],
) -> list[str]:
    """The approved findings recorded ``NEEDS_ESCALATION`` (ADR 0012 §7): ``--escalate`` re-runs only those.

    The record is the repair loop's ``finding_repair_records`` row of an execution of the same run; the approval's own
    order is kept, so the execution walks the findings the way the approval listed them.
    """
    try:
        # Only a finding that is still open and whose latest repair record in this run asks for escalation: after a
        # successful --escalate the older NEEDS_ESCALATION row stays, but the finding is no longer selected.
        rows = conn.execute(
            """SELECT r.finding_id FROM finding_repair_records r
               JOIN execution_runs e ON e.exec_id = r.exec_id
               JOIN findings f ON f.finding_id = r.finding_id
               WHERE e.project_key=? AND e.run_id=? AND r.status='NEEDS_ESCALATION' AND f.lifecycle='OPEN'
                 AND r.record_id = (
                     SELECT MAX(r2.record_id) FROM finding_repair_records r2
                     JOIN execution_runs e2 ON e2.exec_id = r2.exec_id
                     WHERE r2.finding_id = r.finding_id AND e2.project_key = e.project_key AND e2.run_id = e.run_id)""",
            (project_key, run_id),
        ).fetchall()
    except sqlite3.Error:
        return []
    recorded = {str(row["finding_id"]) for row in rows}
    return [str(fid) for fid in approved if str(fid) in recorded]


class ApprovalRefused(RuntimeError):
    """The approval an execution was enqueued for cannot start it: it is expired, revoked, consumed or unknown.

    ``start_isolated_execution`` raises it for exactly those four cases, so the ``execution`` Engine job can tell a
    refusal only a new approval clears from a failure another attempt might survive (ADR 0015 §3). It subclasses
    ``RuntimeError``, so every other caller and its message stay as they were.
    """


class AttemptSuperseded(RuntimeError):
    """The Engine job that asked for this execution no longer runs the attempt that asked (ADR 0015 §2, §4).

    ``start_isolated_execution`` raises it inside its own transaction, before the approval is consumed or a worktree
    is created, when the job row is not ``RUNNING`` at the attempt that called it: another attempt holds the job, so
    this one starts nothing. The ``execution`` job turns it into its superseded failure, which is never retried.
    """


def _job_holds_attempt(row: Any, expected_attempt: int) -> bool:
    """Whether an ``engine_jobs`` row still belongs to the attempt that is starting the execution.

    The same fence ``engine.jobs._fenced`` applies to a child's writes: the row must be ``RUNNING`` at that attempt,
    and a cancellation the user asked for is never overridden by a start (ADR 0015 §2, §4).
    """
    if row is None:
        return False
    if str(row["state"]) != "RUNNING":
        return False
    try:
        if int(row["cancel_requested"] or 0) != 0:
            return False
        return int(row["attempts"] or 0) == int(expected_attempt)
    except (TypeError, ValueError):
        return False


def start_isolated_execution(
    db_path: Path,
    *,
    project_key: str,
    approval_token: str,
    worktrees_root: Path | None = None,
    min_free_mb: int = 500,
    jsonl_path: Path | None = None,
    escalation: bool = False,
    engine_job_id: str | None = None,
    expected_attempt: int | None = None,
    _post_worktree_fault_hook: Callable[[Path], None] | None = None,
) -> dict[str, Any]:
    """Validate approval_token, audit run status, verification run status, and snapshot consistency
    atomically before consuming the token or creating an isolated Git worktree.
    If any step after `git worktree add` fails before `COMMIT`, compensates by removing and pruning
    the worktree and rolling back the database transaction so no orphan worktree or half-consumed
    token can remain.

    ``escalation`` narrows the approval's findings to the ones recorded ``NEEDS_ESCALATION`` (ADR 0012 §7): the same
    human approval applies, and only the findings the regular workers gave up on are executed again.

    ``engine_job_id`` is the Engine job that owns the execution, and it is written by the same transaction that
    consumes the approval and inserts the ``execution_runs`` row: the ownership exists with the execution or not at
    all, so no other job can ever claim it (ADR 0015 §2, §3).

    ``expected_attempt`` is the attempt of that job which is starting the execution. When both it and
    ``engine_job_id`` are given, the transaction first requires the job row to still be ``RUNNING`` at that attempt
    with no cancellation requested, and rolls back with ``AttemptSuperseded`` otherwise: a superseded attempt
    consumes no approval and creates no worktree (ADR 0015 §2, §4). A foreground caller passes neither.
    """
    assert_not_markdown_checkbox(approval_token, "approval_token")
    if not approval_token.startswith("agya_"):
        raise RuntimeError("Invalid approval_token format. Authorization must be issued via authorize_execution.")

    reconcile_interrupted_worktree_ops(db_path, project_key=project_key)

    now = datetime.now(timezone.utc)
    wt_base = worktrees_root or (db_path.parent.parent / "worktrees")

    worktree_created_info: tuple[Path, Path, str, str, str, str, str] | None = None
    # (repo_path, worktree_path, branch_name, op_id, exec_id, run_id, approval_id)

    conn = connect(db_path)
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        if engine_job_id and expected_attempt is not None:
            # The attempt that starts the execution must still hold the job: a superseded one consumes no approval
            # and creates no worktree, and the attempt that does hold it starts the execution (ADR 0015 §2, §4).
            job_row = conn.execute(
                "SELECT state, attempts, cancel_requested FROM engine_jobs WHERE job_id=?",
                (str(engine_job_id),),
            ).fetchone()
            if not _job_holds_attempt(job_row, expected_attempt):
                conn.execute("ROLLBACK")
                raise AttemptSuperseded(
                    f"this attempt was superseded: job '{engine_job_id}' is no longer RUNNING at attempt "
                    f"{expected_attempt}"
                )
        approval = conn.execute(
            "SELECT * FROM execution_approvals WHERE approval_token=? AND project_key=?",
            (approval_token, project_key),
        ).fetchone()
        if not approval:
            conn.execute("ROLLBACK")
            raise ApprovalRefused("Approval token was not found for this project.")
        if approval["status"] != "AUTHORIZED":
            conn.execute("ROLLBACK")
            raise ApprovalRefused(f"Approval token is not active (status={approval['status']}).")
        if approval["execution_id"]:
            # `approve --exec` authorizes the rest of one execution, never a new one: starting a fresh execution from
            # it would spend the user's authorization on work they did not approve (ADR 0015 §3).
            conn.execute("ROLLBACK")
            raise ApprovalRefused(
                f"Approval token authorizes the rest of execution '{approval['execution_id']}', not a new "
                f"execution; run `agimaestro approve --exec {approval['execution_id']}` to authorize that resume."
            )

        expires_dt = datetime.fromisoformat(str(approval["expires_at"]))
        if expires_dt.tzinfo is None:
            expires_dt = expires_dt.replace(tzinfo=timezone.utc)
        if now >= expires_dt:
            conn.execute(
                "UPDATE execution_approvals SET status='EXPIRED' WHERE approval_id=?",
                (approval["approval_id"],),
            )
            conn.execute("COMMIT")
            raise ApprovalRefused("Approval token has expired; please re-authorize execution.")

        project = conn.execute(
            "SELECT * FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()
        if not project:
            conn.execute("ROLLBACK")
            raise RuntimeError(f"Project '{project_key}' not found.")

        run_id = str(approval["run_id"])
        run_row = conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
            (run_id, project_key),
        ).fetchone()
        if not run_row:
            conn.execute("ROLLBACK")
            raise RuntimeError(f"Audit run '{run_id}' not found for project '{project_key}'.")
        if str(run_row["status"]) not in ("READY_FOR_REVIEW", "PARTIAL"):
            conn.execute("ROLLBACK")
            raise StaleState(
                f"Execution rejected: audit run '{run_id}' is in status '{run_row['status']}', "
                "expected 'READY_FOR_REVIEW' or 'PARTIAL'."
            )

        vrun_row = conn.execute(
            """SELECT * FROM audit_verification_runs
               WHERE audit_run_id=? AND status IN ('FINALIZED', 'COMPLETED')
               ORDER BY completed_at DESC, created_at DESC, rowid DESC LIMIT 1""",
            (run_id,),
        ).fetchone()
        if not vrun_row:
            conn.execute("ROLLBACK")
            raise RuntimeError(
                f"Execution rejected: audit run '{run_id}' does not have a completed second-pass verification run."
            )

        approved_finding_ids: list[str] = json.loads(str(approval["approved_finding_ids"]))
        if not approved_finding_ids:
            conn.execute("ROLLBACK")
            raise RuntimeError("Execution rejected: approval token contains no approved findings.")
        if escalation:
            approved_finding_ids = _needs_escalation_finding_ids(
                conn, project_key=project_key, run_id=run_id, approved=approved_finding_ids
            )
            if not approved_finding_ids:
                conn.execute("ROLLBACK")
                raise RuntimeError(
                    "Execution rejected: no approved finding of this run is recorded NEEDS_ESCALATION; "
                    "run the regular execution first."
                )

        for fid in approved_finding_ids:
            _validate_finding_lineage_and_eligibility(
                conn,
                project_key=project_key,
                run_id=run_id,
                finding_id=fid,
                require_open=True,
            )

        repo_path = Path(project["repo_path"])
        if not repo_path.is_dir() or not (repo_path / ".git").exists():
            conn.execute("ROLLBACK")
            moved = detect_moved_repositories(db_path, project_key=project_key, jsonl_path=jsonl_path)
            if moved and moved[0]["health_status"] == "MOVED_OR_MISSING":
                raise RuntimeError(f"Cannot execute: repository moved or missing ({moved[0]['reason']}).")
            raise RuntimeError(f"Cannot execute: repository path invalid ({repo_path}).")

        # Re-validate snapshot consistency BEFORE consuming token or creating worktree
        consistency = verify_snapshot_consistency(conn, repo_path=repo_path, run_id=run_id)
        live_head = git_output(repo_path, "rev-parse", "HEAD")
        expected_commit = str(approval["base_commit"] or "")
        head_mismatch = bool(expected_commit and live_head and live_head != expected_commit)

        if not consistency["consistent"] or head_mismatch:
            stale_reason = str(
                consistency.get("reason")
                if not consistency["consistent"]
                else f"Git HEAD changed from {expected_commit} to {live_head}."
            )
            transition_audit_run_status(
                conn,
                run_id,
                "VERIFICATION_STALE",
                reason=f"Execution blocked due to stale repository snapshot: {stale_reason}",
                actor="executor",
                jsonl_path=jsonl_path,
            )
            conn.execute(
                """UPDATE audit_verification_runs
                   SET status='STALE', error_code='STALE_SNAPSHOT', error_message=?
                   WHERE audit_run_id=? AND status IN ('FINALIZED', 'COMPLETED', 'RUNNING', 'PENDING', 'DISPATCHING')""",
                (stale_reason, run_id),
            )
            record_event(
                conn,
                "EXECUTION_BLOCKED_STALE_SNAPSHOT",
                project_key=project_key,
                run_id=run_id,
                level="ERROR",
                details={
                    "approval_id": approval["approval_id"],
                    "code": consistency.get("code") or "STALE_GIT_HEAD_CHANGED",
                    "reason": stale_reason,
                },
                jsonl_path=jsonl_path,
            )
            conn.execute("COMMIT")
            raise StaleState(f"Execution blocked due to stale repository snapshot: {stale_reason}")

        check_disk_space(wt_base, min_free_mb=min_free_mb)

        base_commit = str(approval["base_commit"] or live_head)
        if not base_commit:
            conn.execute("ROLLBACK")
            raise RuntimeError("Unable to determine base_commit for isolated worktree.")

        exec_id = "EXEC-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        op_id = f"WTOP-{exec_id}"
        worktree_path = (wt_base / project_key / exec_id).resolve()
        worktree_path.parent.mkdir(parents=True, exist_ok=True)
        branch_name = f"audit-isolated/{exec_id.lower()}"

        res = subprocess.run(
            ["git", "-C", str(repo_path), "worktree", "add", "--detach", str(worktree_path), base_commit],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        if res.returncode != 0:
            conn.execute("ROLLBACK")
            raise RuntimeError(f"Failed to create isolated git worktree: {(res.stderr or res.stdout).strip()}")

        worktree_created_info = (
            repo_path,
            worktree_path,
            branch_name,
            op_id,
            exec_id,
            run_id,
            str(approval["approval_id"]),
        )

        isolation_info = sanitize_and_verify_worktree_isolation(worktree_path)

        if _post_worktree_fault_hook is not None:
            _post_worktree_fault_hook(worktree_path)

        upd = conn.execute(
            "UPDATE execution_approvals SET status='CONSUMED' WHERE approval_id=? AND status='AUTHORIZED'",
            (approval["approval_id"],),
        )
        if upd.rowcount != 1:
            raise RuntimeError("Approval token is no longer active (concurrently consumed).")

        conn.execute(
            """INSERT INTO execution_worktree_ops(
                op_id, exec_id, project_key, run_id, approval_id,
                repo_path, worktree_path, branch_name, base_commit, status
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMMITTED')""",
            (
                op_id,
                exec_id,
                project_key,
                run_id,
                approval["approval_id"],
                str(repo_path),
                str(worktree_path),
                branch_name,
                base_commit,
            ),
        )

        conn.execute(
            """INSERT INTO execution_runs(
                exec_id, project_key, run_id, approval_id, status,
                worktree_path, branch_name, base_commit, working_tree_hash, max_retries, engine_job_id
            ) VALUES(?, ?, ?, ?, 'RUNNING', ?, ?, ?, ?, ?, ?)""",
            (
                exec_id,
                project_key,
                run_id,
                approval["approval_id"],
                str(worktree_path),
                branch_name,
                base_commit,
                approval["working_tree_hash"],
                int(project["max_retries"] or 2),
                str(engine_job_id) if engine_job_id else None,
            ),
        )
        for fid in approved_finding_ids:
            f_exec_id = f"FEXEC-{exec_id}-{fid}"
            conn.execute(
                """INSERT INTO finding_executions(
                    finding_exec_id, exec_id, finding_id, status, repair_attempts
                ) VALUES(?, ?, ?, 'PENDING', 0)""",
                (f_exec_id, exec_id, fid),
            )
        record_event(
            conn,
            "EXECUTION_STARTED",
            project_key=project_key,
            run_id=run_id,
            details={
                "exec_id": exec_id,
                "worktree_path": str(worktree_path),
                "base_commit": base_commit,
                "approved_finding_ids": approved_finding_ids,
                "isolation": isolation_info,
            },
            jsonl_path=jsonl_path,
        )
        conn.execute("COMMIT")
        worktree_created_info = None
    except Exception as exc:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        if worktree_created_info is not None:
            c_repo, c_wt, c_br, c_op_id, c_exec_id, c_run_id, c_app_id = worktree_created_info
            comp = _compensate_created_worktree(c_repo, c_wt, c_br)
            try:
                _record_worktree_op_out_of_band(
                    db_path,
                    op_id=c_op_id,
                    exec_id=c_exec_id,
                    project_key=project_key,
                    run_id=c_run_id,
                    approval_id=c_app_id,
                    repo_path=str(c_repo),
                    worktree_path=str(c_wt),
                    branch_name=c_br,
                    base_commit=str(approval["base_commit"] if approval else ""),
                    status="COMPENSATED" if comp["compensated"] else "COMPENSATION_FAILED",
                    error=str(exc),
                )
            except Exception:
                pass
        raise
    finally:
        conn.close()

    return {
        "exec_id": exec_id,
        "project_key": project_key,
        "run_id": run_id,
        "worktree_path": str(worktree_path),
        "base_commit": base_commit,
        "approved_finding_ids": approved_finding_ids,
        "isolation": isolation_info,
    }


RemediationCallback = Callable[[Path, dict[str, Any], int], "dict[str, Any] | None"]
TestCallback = Callable[[Path, dict[str, Any], int], tuple[bool, str]]
RedTeamCallback = Callable[[Path, dict[str, Any], list[str], int], tuple[bool, str]]


def start_approved_execution(
    db_path: Path,
    app_home: Path,
    project_key: str,
    *,
    run_id: str | None = None,
    approval_token: str | None = None,
    approval_id: str | None = None,
    auto_approve: bool = False,
    jsonl_path: Path | None = None,
    trigger: str = "cli",
    ensure: Any = None,
) -> dict[str, Any]:
    """``agimaestro execute-approved --background``: resolve the approval, then enqueue one ``execution`` job.

    The approval is resolved by ``mcp_server.resolve_execution_approval``, the one function the MCP tool
    ``agimaestro_start_execution`` and the terminal share, with ``require_authorized``: nothing consumes the approval
    until the job's first attempt, so a consumed, revoked or expired one is refused here instead of failing the job
    later (ADR 0015 §3). The answer is the job's document and the authorization's mode and id — never the approval
    token, which is the user's authorization and stays in the database.

    ``trigger`` records where the request came from: ``cli`` for the terminal, ``gui`` for the GUI's
    ``execution.start`` family (ADR 0019 §2).
    """
    from agi_maestro.engine import execution as execution_kind
    from agi_maestro.mcp_server import resolve_execution_approval

    db = Path(db_path)
    home = Path(app_home)
    token, authorization = resolve_execution_approval(
        db,
        home,
        project_key,
        approval_token=approval_token,
        approval_id=approval_id,
        auto_approve=auto_approve,
        run_id=run_id,
        jsonl_path=jsonl_path,
        require_authorized=True,
    )
    with connect(db) as conn:
        approval_row = conn.execute(
            "SELECT approval_id, run_id FROM execution_approvals WHERE approval_token=? AND project_key=?",
            (token, project_key),
        ).fetchone()
    if approval_row is None:
        raise RuntimeError("The approval could not be read back; nothing was enqueued.")
    result = execution_kind.enqueue_execution_job(
        db,
        home,
        project_key=project_key,
        run_id=str(approval_row["run_id"]),
        approval_id=str(approval_row["approval_id"]),
        trigger=str(trigger),
        ensure=ensure,
    )
    return {**result, "approval": authorization}


def execute_approved_findings(
    db_path: Path,
    *,
    project_key: str,
    approval_token: str,
    remediation_fn: RemediationCallback | None = None,
    remediation_factory: Callable[[dict[str, Any]], RemediationCallback | None] | None = None,
    happy_test_fn: TestCallback | None = None,
    adversarial_test_fn: TestCallback | None = None,
    red_team_fn: RedTeamCallback | None = None,
    integration_test_fn: Callable[[Path], tuple[bool, str]] | None = None,
    happy_test_cmd: list[str] | None = None,
    adversarial_test_cmd: list[str] | None = None,
    integration_test_cmd: list[str] | None = None,
    worktrees_root: Path | None = None,
    checkpoints_root: Path | None = None,
    quarantine_root: Path | None = None,
    reports_root: Path | None = None,
    min_free_mb: int = 500,
    jsonl_path: Path | None = None,
    escalation: bool = False,
    engine_job_id: str | None = None,
    expected_attempt: int | None = None,
    on_started: Callable[[dict[str, Any]], None] | None = None,
    on_progress: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Execute approved findings one at a time in an isolated Git worktree with checkpoints,
    dual-path tests, independent red-team verification, max 2 repair attempts, and integration tests.

    ``remediation_fn`` edits the worktree for one finding. It may return ``None`` (the executor then runs its own
    tests and red-team check, as before) or a mapping with a ``status``: ``VERIFIED`` means the callback ran its own
    loop, committed the fix and recorded it (the repair worker of ADR 0012 §1), so the executor takes its verdict
    instead of re-checking a worktree that is already committed; ``ROLLED_BACK`` (or ``FAILED``,
    ``SKIPPED_RECONCILIATION``) means it gave up on the finding, so the executor stops retrying it.

    ``remediation_factory`` builds that callback from the started execution (``exec_id``, ``run_id``,
    ``worktree_path``): the execution only exists once ``start_isolated_execution`` has run, so a caller that needs
    those values (``cli.py execute-approved`` with the repair worker) passes a factory instead of a callback.

    ``escalation`` re-runs only the findings recorded ``NEEDS_ESCALATION``, with an escalation dispatch (ADR 0012 §7):
    the same approval token and the same human approval apply, and the factory it is given builds the escalation
    worker.

    ``on_started`` is called with the started session as soon as the execution exists, before any finding is
    attempted: the ``execution`` Engine job records the ``exec_id`` there, so a later attempt resumes this execution
    instead of starting another one (ADR 0015 §3). ``on_progress`` is called with a short step name at every finding
    boundary and at every repair attempt of a finding, which is what the job's heartbeat is measured from; it returns
    ``False`` when the attempt it reports for was superseded, and the execution's own heartbeat is then left alone.

    ``engine_job_id`` is the Engine job that owns the execution, recorded by the transaction that consumes the
    approval: the job owns the execution from the moment it exists, never from a later write (ADR 0015 §2, §3).
    ``expected_attempt`` is that job's attempt, and the start transaction refuses to consume the approval or create
    the worktree when the job no longer runs it (``AttemptSuperseded``).

    The verified fixes are delivered exactly as the chat path delivers them (ADR 0012 §8): one local review branch,
    the control plane's own test run, the worktree removed and, for a project that asks for it, the queued delivery.
    The result carries the same ``review`` dict the MCP path returns.
    """
    repair = repair_settings()  # a malformed [repair] table must fail before any worktree exists
    session = start_isolated_execution(
        db_path,
        project_key=project_key,
        approval_token=approval_token,
        worktrees_root=worktrees_root,
        min_free_mb=min_free_mb,
        jsonl_path=jsonl_path,
        escalation=escalation,
        engine_job_id=engine_job_id,
        expected_attempt=expected_attempt,
    )
    if on_started is not None:
        on_started(session)
    return _run_approved_findings(
        db_path,
        session=session,
        project_key=project_key,
        remediation_fn=remediation_fn,
        remediation_factory=remediation_factory,
        happy_test_fn=happy_test_fn,
        adversarial_test_fn=adversarial_test_fn,
        red_team_fn=red_team_fn,
        integration_test_fn=integration_test_fn,
        happy_test_cmd=happy_test_cmd,
        adversarial_test_cmd=adversarial_test_cmd,
        integration_test_cmd=integration_test_cmd,
        checkpoints_root=checkpoints_root,
        quarantine_root=quarantine_root,
        reports_root=reports_root,
        jsonl_path=jsonl_path,
        on_progress=on_progress,
    )


def _run_approved_findings(
    db_path: Path,
    *,
    session: dict[str, Any],
    project_key: str,
    remediation_fn: RemediationCallback | None = None,
    remediation_factory: Callable[[dict[str, Any]], RemediationCallback | None] | None = None,
    happy_test_fn: TestCallback | None = None,
    adversarial_test_fn: TestCallback | None = None,
    red_team_fn: RedTeamCallback | None = None,
    integration_test_fn: Callable[[Path], tuple[bool, str]] | None = None,
    happy_test_cmd: list[str] | None = None,
    adversarial_test_cmd: list[str] | None = None,
    integration_test_cmd: list[str] | None = None,
    checkpoints_root: Path | None = None,
    quarantine_root: Path | None = None,
    reports_root: Path | None = None,
    jsonl_path: Path | None = None,
    on_progress: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """The finding loop both execution paths share: a fresh start and a resume (ADR 0015 §3).

    ``session`` is what ``start_isolated_execution`` returned, or what ``_resume_session`` rebuilt from an execution
    that was interrupted. Its ``approved_finding_ids`` are the findings still to do, and its ``already_*`` lists are
    what an earlier attempt of the same execution already decided, so the final status and the review branch cover
    the whole execution and not only this attempt.
    """
    exec_id = session["exec_id"]
    run_id = session["run_id"]
    worktree_path = Path(session["worktree_path"])
    repair = repair_settings()  # the diff policy's limits, read by the red-team check of every attempt below
    chk_root = checkpoints_root or (db_path.parent.parent / "checkpoints")

    def beat(step: str) -> None:
        """Report the step to the caller's heartbeat, then refresh the execution's own (ADR 0015 §3).

        The caller's ``on_progress`` is the job's own heartbeat, and it returns ``False`` when its fenced write was
        refused: the attempt no longer owns the job, so the execution's heartbeat is left to the attempt that does.
        A callback that raises is not a reason to stop the work either: a heartbeat is best effort.
        """
        if on_progress is not None:
            try:
                superseded = on_progress(step) is False
            except Exception:  # noqa: BLE001 - a heartbeat never fails the work it reports
                superseded = False
            if superseded:
                return
        _touch_execution_heartbeat(db_path, exec_id)

    if remediation_fn is None and remediation_factory is not None:
        remediation_fn = remediation_factory(session)
    # A repair worker runs every attempt of a finding inside one call, so the per-attempt heartbeat below fires once
    # for it: the worker refreshes the same two heartbeats itself, at each repair cycle and each repro attempt. A
    # worker that already has a callback of its own keeps it: the two are chained, never replaced.
    if remediation_fn is not None and hasattr(remediation_fn, "on_progress"):
        existing = getattr(remediation_fn, "on_progress", None)
        if existing is None:
            remediation_fn.on_progress = beat
        else:

            def chained(step: str, _existing: Any = existing) -> None:
                """The worker's own callback first, then this execution's heartbeat (ADR 0015 §3).

                The worker's callback is isolated: a heartbeat of its own that raises is best effort, and it never
                stops this execution's heartbeat from being refreshed.
                """
                try:
                    _existing(step)
                except Exception:  # noqa: BLE001 - a heartbeat never fails the work it reports
                    pass
                beat(step)

            remediation_fn.on_progress = chained

    with connect(db_path) as conn:
        project = conn.execute(
            "SELECT * FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()
        repo_path = Path(project["repo_path"])
        exec_row = conn.execute(
            "SELECT * FROM execution_runs WHERE exec_id=?",
            (exec_id,),
        ).fetchone()
    auto_apply_policy = _auto_apply_policy(db_path, str(exec_row["approval_id"]))

    per_finding_results: list[dict[str, Any]] = []
    verified_finding_ids: list[str] = list(session.get("already_verified") or [])
    rolled_back_ids: list[str] = list(session.get("already_rolled_back") or [])
    skipped_reconciliation_ids: list[str] = list(session.get("already_skipped") or [])

    for finding_id in session["approved_finding_ids"]:
        beat(f"finding:{finding_id}")
        with connect(db_path) as conn:
            run_row = conn.execute(
                "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
                (run_id, project_key),
            ).fetchone()
            if not run_row or str(run_row["status"]) not in ("READY_FOR_REVIEW", "PARTIAL"):
                raise StaleState(
                    f"Execution rejected: audit run '{run_id}' is in status "
                    f"'{run_row['status'] if run_row else 'MISSING'}'."
                )
            finding = _validate_finding_lineage_and_eligibility(
                conn,
                project_key=project_key,
                run_id=run_id,
                finding_id=finding_id,
                require_open=True,
            )
            live_head = git_output(repo_path, "rev-parse", "HEAD")
            expected_commit = str(session["base_commit"] or "")
            if expected_commit and live_head != expected_commit:
                stale_reason = f"Git HEAD changed from {expected_commit} to {live_head}."
                if str(run_row["status"]) != "VERIFICATION_STALE":
                    transition_audit_run_status(
                        conn,
                        run_id,
                        "VERIFICATION_STALE",
                        reason=f"Execution blocked due to stale repository snapshot: {stale_reason}",
                        actor="executor",
                        jsonl_path=jsonl_path,
                    )
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='STALE', error_code='STALE_SNAPSHOT', error_message=?
                       WHERE audit_run_id=? AND status IN ('FINALIZED', 'COMPLETED', 'RUNNING', 'PENDING', 'DISPATCHING')""",
                    (stale_reason, run_id),
                )
                conn.commit()
                raise StaleState(f"Execution blocked due to stale repository snapshot: {stale_reason}")

        # Step 1: Revalidate against current main repo (never copy dirty uncommitted patches)
        reval = revalidate_finding_against_repo(
            repo_path,
            finding,
            expected_base_commit=session["base_commit"],
        )
        if not reval["valid"]:
            skipped_reconciliation_ids.append(finding_id)
            with connect(db_path) as conn:
                conn.execute(
                    """UPDATE finding_executions
                       SET status='SKIPPED_RECONCILIATION', finished_at=CURRENT_TIMESTAMP, error=?,
                           repro_pending_json=NULL, repro_base_checkpoint=NULL
                       WHERE exec_id=? AND finding_id=?""",
                    (reval["reason"], exec_id, finding_id),
                )
                record_event(
                    conn,
                    "FINDING_SKIPPED_RECONCILIATION",
                    project_key=project_key,
                    run_id=run_id,
                    level="WARNING",
                    details={
                        "exec_id": exec_id,
                        "finding_id": finding_id,
                        "reason": reval["reason"],
                    },
                    jsonl_path=jsonl_path,
                )
                conn.commit()
            per_finding_results.append({
                "finding_id": finding_id,
                "status": "SKIPPED_RECONCILIATION",
                "reason": reval["reason"],
                "repair_attempts": 0,
            })
            continue

        with connect(db_path) as conn:
            consistency = verify_snapshot_consistency(conn, repo_path=repo_path, run_id=run_id)
            if not consistency["consistent"]:
                stale_reason = str(consistency.get("reason") or "Snapshot consistency check failed.")
                run_row = conn.execute(
                    "SELECT status FROM audit_runs WHERE run_id=?",
                    (run_id,),
                ).fetchone()
                if run_row and str(run_row["status"]) != "VERIFICATION_STALE":
                    transition_audit_run_status(
                        conn,
                        run_id,
                        "VERIFICATION_STALE",
                        reason=f"Execution blocked due to stale repository snapshot: {stale_reason}",
                        actor="executor",
                        jsonl_path=jsonl_path,
                    )
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='STALE', error_code='STALE_SNAPSHOT', error_message=?
                       WHERE audit_run_id=? AND status IN ('FINALIZED', 'COMPLETED', 'RUNNING', 'PENDING', 'DISPATCHING')""",
                    (stale_reason, run_id),
                )
                conn.commit()
                raise StaleState(f"Execution blocked due to stale repository snapshot: {stale_reason}")

        # Step 2: Create pre-finding checkpoint inside isolated worktree
        chk = create_finding_checkpoint(worktree_path, chk_root, exec_id, finding_id)
        before_snapshot = _list_worktree_files(worktree_path)

        with connect(db_path) as conn:
            conn.execute(
                """UPDATE finding_executions
                   SET status='IN_PROGRESS', checkpoint_id=?, checkpoint_path=?
                   WHERE exec_id=? AND finding_id=?""",
                (chk["checkpoint_id"], chk["checkpoint_path"], exec_id, finding_id),
            )
            conn.commit()

        # Step 3: Execute with bounded repair loop (initial attempt 0 + max 2 repair attempts = 3 tries)
        repair_attempts = 0
        verified = False
        last_error = ""
        happy_ok = False
        adv_ok = False
        rt_ok = False
        rt_notes = ""
        changed_files: list[str] = []
        callback_repair_attempts: int | None = None

        from agi_maestro import budget, quota_reserve

        for attempt in range(0, 3):  # attempt 0 (initial), 1 (repair 1), 2 (repair 2)
            repair_attempts = attempt
            callback_result: Any = None
            # A repair attempt can run for a long time (the repair worker has its own loop), so it is a finding
            # boundary of its own: the execution's heartbeat and the job's step are refreshed here too, which is what
            # the 24-hour resume window is measured from (ADR 0015 §3).
            beat(f"finding:{finding_id}:attempt:{attempt}")
            try:
                if remediation_fn is not None:
                    callback_result = remediation_fn(worktree_path, finding, attempt)
            except budget.BudgetExhausted:
                rollback_finding_checkpoint(worktree_path, Path(chk["checkpoint_path"]))
                raise
            except quota_reserve.ReservePark:
                # A reserve skip is a park, not a failed dispatch (ADR 0016 §2): no candidate ran, so there is
                # nothing to roll back, and the job waits for the window instead of giving the finding up.
                raise
            except Exception as exc:
                last_error = f"Remediation callback error on attempt {attempt}: {exc}"
                continue

            # A remediation callback that runs its own loop (the repair worker, ADR 0012 §1) decides the finding
            # itself: it commits a fix, or gives up after rolling the worktree back. Its verdict is final, so the
            # executor neither re-checks a worktree it already committed nor retries a finding it gave up on.
            if isinstance(callback_result, Mapping):
                callback_status = str(callback_result.get("status") or "").strip().upper()
                if callback_status == "VERIFIED":
                    verified = True
                    last_error = ""
                    changed_files = [str(path) for path in (callback_result.get("changed_files") or [])]
                    rt_notes = str(callback_result.get("notes") or "")
                    callback_repair_attempts = int(callback_result.get("repair_attempts") or 0)
                    break
                if callback_status in ("ROLLED_BACK", "SKIPPED_RECONCILIATION", "FAILED", "NEEDS_ESCALATION"):
                    last_error = str(callback_result.get("error") or callback_status)
                    callback_repair_attempts = int(callback_result.get("repair_attempts") or 0)
                    break

            # Ensure worktree isolation wasn't violated
            after_snapshot = _snapshot_isolated_worktree(worktree_path)

            # Targeted happy-path test
            if happy_test_fn is not None:
                happy_ok, happy_msg = happy_test_fn(worktree_path, finding, attempt)
            else:
                happy_ok, happy_msg = _run_shell_test(worktree_path, happy_test_cmd)

            # Targeted adversarial test
            if adversarial_test_fn is not None:
                adv_ok, adv_msg = adversarial_test_fn(worktree_path, finding, attempt)
            else:
                adv_ok, adv_msg = _run_shell_test(worktree_path, adversarial_test_cmd)

            # Independent adversarial-red-team verification
            rt_check = verify_red_team_diff(
                worktree_path,
                before_snapshot=before_snapshot,
                after_snapshot=after_snapshot,
                finding=finding,
                auto_apply_policy=auto_apply_policy,
                repair=repair,
            )
            rt_ok = bool(rt_check["passed"])
            rt_notes = str(rt_check["notes"])
            changed_files = list(rt_check["changed_files"])

            if rt_ok and red_team_fn is not None:
                custom_rt_ok, custom_rt_notes = red_team_fn(worktree_path, finding, changed_files, attempt)
                rt_ok = rt_ok and custom_rt_ok
                if custom_rt_notes:
                    rt_notes = f"{rt_notes} | {custom_rt_notes}"

            if happy_ok and adv_ok and rt_ok:
                # An E1 finding a tool found is verified only when the tool's recheck passes on the fixed worktree
                # (ADR 0014 §3): the same deterministic check that found it decides its fix, on every path that can
                # mark it VERIFIED. A PERF-BENCH finding is verified only when measuring again accepts the fix
                # (ADR 0017 §3), and a UI-RUNTIME finding only when a fresh browser run of its pages and flows no
                # longer produces the hit (ADR 0017 §2). An E3 finding whose row carries a pinned repro is verified
                # only when that repro still matches its hash and runs green twice in the container. A failed check is
                # a failed attempt like a failed test, and nothing is committed.
                tool_error = _tool_recheck_failure(worktree_path, finding, db_path)
                benchmark_error = _benchmark_recheck_failure(worktree_path, finding, db_path)
                ui_error = _ui_recheck_failure(worktree_path, finding, db_path)
                repro_error = _repro_acceptance_failure(
                    worktree_path, finding, project, project_key=project_key
                )
                if (
                    tool_error is None
                    and benchmark_error is None
                    and ui_error is None
                    and repro_error is None
                ):
                    verified = True
                    last_error = ""
                    break
                last_error = tool_error or benchmark_error or ui_error or repro_error or ""
                if remediation_fn is None:
                    break
                continue

            reasons: list[str] = []
            if not happy_ok:
                reasons.append(f"happy_test failed ({happy_msg})")
            if not adv_ok:
                reasons.append(f"adversarial_test failed ({adv_msg})")
            if not rt_ok:
                reasons.append(f"red_team failed ({rt_notes})")
            last_error = "; ".join(reasons)

            # If remediation_fn is None, retrying won't change state
            if remediation_fn is None:
                break

        if verified:
            verified_finding_ids.append(finding_id)
            # A callback that ran its own loop reports how many attempts it used; the column is bounded to 2.
            recorded_attempts = (
                repair_attempts if callback_repair_attempts is None else min(2, max(0, callback_repair_attempts))
            )
            with connect(db_path) as conn:
                conn.execute(
                    """UPDATE finding_executions
                       SET status='VERIFIED', repair_attempts=?, happy_test_passed=1,
                           adversarial_test_passed=1, red_team_passed=1, red_team_notes=?,
                           diff_summary=?, finished_at=CURRENT_TIMESTAMP, error=NULL, repro_pending_json=NULL, repro_base_checkpoint=NULL
                       WHERE exec_id=? AND finding_id=?""",
                    (
                        recorded_attempts,
                        rt_notes,
                        json.dumps({"changed_files": changed_files}),
                        exec_id,
                        finding_id,
                    ),
                )
                record_event(
                    conn,
                    "FINDING_EXECUTION_VERIFIED",
                    project_key=project_key,
                    run_id=run_id,
                    details={
                        "exec_id": exec_id,
                        "finding_id": finding_id,
                        "repair_attempts": recorded_attempts,
                        "changed_files": changed_files,
                    },
                    jsonl_path=jsonl_path,
                )
                conn.commit()
            reported_verified: dict[str, Any] = {
                "finding_id": finding_id,
                "status": "VERIFIED",
                "repair_attempts": recorded_attempts,
                "changed_files": changed_files,
            }
            # A callback that ran its own loop names the model that wrote the fix, and whether it was the advisor's
            # backend (ADR 0012 §7): the report keeps both, so an escalated fix is named as one.
            if isinstance(callback_result, Mapping):
                if "final_writer" in callback_result:
                    reported_verified["final_writer"] = callback_result.get("final_writer")
                if "escalated" in callback_result:
                    reported_verified["escalated"] = bool(callback_result.get("escalated"))
            e3 = _callback_e3(callback_result)
            if e3 is not None:
                reported_verified["e3"] = e3
            per_finding_results.append(reported_verified)
        else:
            # Roll back isolated worktree to pre-finding checkpoint!
            rollback_finding_checkpoint(worktree_path, Path(chk["checkpoint_path"]))
            # The checkpoint predates the repro phase (a resume redoes that phase), so no repro is left behind.
            rolled_back_ids.append(finding_id)
            # A callback that ran its own loop reports how many attempts it used; the column is bounded to 2.
            recorded_attempts = (
                repair_attempts if callback_repair_attempts is None else min(2, max(0, callback_repair_attempts))
            )
            with connect(db_path) as conn:
                conn.execute(
                    """UPDATE finding_executions
                       SET status='ROLLED_BACK', repair_attempts=?, happy_test_passed=?,
                           adversarial_test_passed=?, red_team_passed=?, red_team_notes=?,
                           finished_at=CURRENT_TIMESTAMP, error=?, repro_pending_json=NULL, repro_base_checkpoint=NULL
                       WHERE exec_id=? AND finding_id=?""",
                    (
                        recorded_attempts,
                        1 if happy_ok else 0,
                        1 if adv_ok else 0,
                        1 if rt_ok else 0,
                        rt_notes,
                        last_error,
                        exec_id,
                        finding_id,
                    ),
                )
                record_event(
                    conn,
                    "FINDING_EXECUTION_ROLLED_BACK",
                    project_key=project_key,
                    run_id=run_id,
                    level="WARNING",
                    details={
                        "exec_id": exec_id,
                        "finding_id": finding_id,
                        "repair_attempts": recorded_attempts,
                        "checkpoint_id": chk["checkpoint_id"],
                        "error": last_error,
                    },
                    jsonl_path=jsonl_path,
                )
                conn.commit()
            # A callback that ran its own loop may have left the finding for the user instead of giving up on it
            # (``NEEDS_ESCALATION``, ADR 0012 §7): the worktree is rolled back either way, and the report says which.
            callback_status = (
                str(callback_result.get("status") or "").strip().upper()
                if isinstance(callback_result, Mapping) else ""
            )
            reported: dict[str, Any] = {
                "finding_id": finding_id,
                "status": callback_status if callback_status == "NEEDS_ESCALATION" else "ROLLED_BACK",
                "repair_attempts": recorded_attempts,
                "error": last_error,
            }
            if callback_status == "NEEDS_ESCALATION" and isinstance(callback_result, Mapping):
                reported["escalation_command"] = str(callback_result.get("escalation_command") or "")
            e3 = _callback_e3(callback_result)
            if e3 is not None:
                reported["e3"] = e3
            per_finding_results.append(reported)

    # Step 4: Broader integration test across the isolated worktree
    integration_passed = True
    integration_msg = "Integration verification passed."
    if verified_finding_ids:
        if integration_test_fn is not None:
            integration_passed, integration_msg = integration_test_fn(worktree_path)
        elif integration_test_cmd is not None:
            integration_passed, integration_msg = _run_shell_test(worktree_path, integration_test_cmd)

    if verified_finding_ids and not integration_passed:
        q_info = quarantine_worktree(
            db_path,
            project_key=project_key,
            exec_id=exec_id,
            worktree_path=worktree_path,
            reason=f"Integration test suite failed: {integration_msg}",
            quarantine_root=quarantine_root,
            jsonl_path=jsonl_path,
        )
        return {
            "exec_id": exec_id,
            "project_key": project_key,
            "run_id": run_id,
            "status": "QUARANTINED",
            "worktree_path": str(worktree_path),
            "verified_finding_ids": [],
            "rolled_back_finding_ids": rolled_back_ids,
            "skipped_reconciliation_ids": skipped_reconciliation_ids,
            "quarantine": q_info,
            "findings": per_finding_results,
        }

    # Determine final execution status
    if verified_finding_ids and not rolled_back_ids and not skipped_reconciliation_ids:
        final_status = "COMPLETED"
        audit_run_status = "COMPLETED"
    elif verified_finding_ids:
        final_status = "PARTIAL"
        audit_run_status = "PARTIAL"
    elif skipped_reconciliation_ids and not rolled_back_ids:
        final_status = "PARTIAL"
        audit_run_status = "READY_FOR_REVIEW"
    else:
        final_status = "ROLLED_BACK"
        audit_run_status = "READY_FOR_REVIEW"

    # The same finalization the chat path runs (ADR 0012 §8): the stale-snapshot checks, the per-finding
    # revalidation, the review branch, the auto-approval limits, the control-plane tests, the worktree removal and
    # the delivery are not duplicated here.
    review = _finalize_execution(
        db_path,
        project_key=project_key,
        exec_id=exec_id,
        run_id=run_id,
        repo_path=repo_path,
        worktree_path=worktree_path,
        base_commit=str(session["base_commit"] or ""),
        verified_ids=verified_finding_ids,
        rolled_back_ids=rolled_back_ids,
        skipped_ids=skipped_reconciliation_ids,
        final_status=final_status,
        audit_status=audit_run_status,
        exec_row=exec_row,
        project_row=project,
        jsonl_path=jsonl_path,
        reports_root=reports_root,
    )
    # The execution is over and its findings are recorded: its file snapshots have nothing left to serve.
    discard_execution_checkpoints(chk_root, exec_id)

    return {
        "exec_id": exec_id,
        "project_key": project_key,
        "run_id": run_id,
        "status": final_status,
        "worktree_path": str(worktree_path),
        "verified_finding_ids": verified_finding_ids,
        "rolled_back_finding_ids": rolled_back_ids,
        "skipped_reconciliation_ids": skipped_reconciliation_ids,
        "findings": per_finding_results,
        "review": review,
    }


class WorktreeUnavailable(RuntimeError):
    """The execution's worktree is gone or damaged, so the execution cannot be resumed (ADR 0015 §3).

    A resume never recreates the worktree: the verified findings are committed in it, and a fresh worktree would
    silently drop them. The ``execution`` job turns this into ``NEEDS_ATTENTION`` with the reason.
    """


def _touch_execution_heartbeat(db_path: Path, exec_id: str) -> None:
    """Record that the execution is still making progress, so the stale passes see it as alive.

    The headless path never went through MCP's ``_touch_execution``, so an execution that ran for hours looked idle
    to ``recover_stale_runs``. A write that fails is not a reason to stop an execution.
    """
    try:
        with connect(db_path) as conn:
            conn.execute(
                "UPDATE execution_runs SET heartbeat_at=CURRENT_TIMESTAMP "
                "WHERE exec_id=? AND status IN ('PREFLIGHT','RUNNING','VERIFYING')",
                (exec_id,),
            )
            conn.commit()
    except sqlite3.Error:
        return


def _worktree_problem(worktree_path: Path, base_commit: str) -> str | None:
    """Why the execution's worktree cannot be resumed, or ``None`` when it is intact (ADR 0015 §3).

    The worktree must still be the linked worktree the execution created, and its ``HEAD`` must still be the
    execution's base commit or a descendant of it: the verified findings are committed there one by one, so a
    ``HEAD`` that is not on that line means the worktree was replaced or checked out elsewhere.
    """
    if not worktree_path.is_dir():
        return f"its worktree '{worktree_path}' no longer exists"
    if not (worktree_path / ".git").is_file():
        return f"its worktree '{worktree_path}' is not a linked worktree any more"
    head = _git(worktree_path, "rev-parse", "--verify", "HEAD")
    if head.returncode != 0:
        return (
            f"its worktree '{worktree_path}' cannot be read: "
            f"{(head.stderr or head.stdout).strip()[:200]}"
        )
    if base_commit:
        ancestor = _git(worktree_path, "merge-base", "--is-ancestor", base_commit, "HEAD")
        if ancestor.returncode != 0:
            return (
                f"its worktree '{worktree_path}' is not on the execution's branch: HEAD "
                f"{head.stdout.strip()[:12]} is not a descendant of the base commit {base_commit[:12]}"
            )
    return None


def _committed_finding_sha(worktree_path: Path, base_commit: str, finding_id: str) -> str | None:
    """The commit an interrupted attempt already made for a finding, or ``None`` (ADR 0015 §3).

    A process that died between ``_commit_finding`` and the row's update leaves the fix committed and the finding
    ``IN_PROGRESS``. Rolling it back would restore the pre-fix files and commit the same fix a second time, so the
    resume takes that commit as the finding's verdict instead. The subject is the one ``_commit_finding`` writes.
    """
    if not base_commit:
        return None
    log = _git(worktree_path, "log", "--format=%H %s", f"{base_commit}..HEAD")
    if log.returncode != 0:
        return None
    prefix = f"audit({finding_id}):"
    for line in log.stdout.splitlines():
        sha, _, subject = line.partition(" ")
        if subject.startswith(prefix):
            return sha
    return None


def _missing_finding_commits(worktree_path: Path, f_rows: list[Any]) -> list[str]:
    """The verified findings whose commit is no longer in the worktree's history (ADR 0015 §3).

    A worktree reset to the base commit still passes ``_worktree_problem`` (its ``HEAD`` is the base commit), but the
    fixes the execution already committed are gone: resuming would redo them and the review branch would lose them.
    """
    missing: list[str] = []
    for row in f_rows:
        if str(row["status"]) != "VERIFIED":
            continue
        sha = str(row["commit_sha"] or "").strip()
        if not sha:
            continue
        ancestor = _git(worktree_path, "merge-base", "--is-ancestor", sha, "HEAD")
        if ancestor.returncode != 0:
            missing.append(f"{row['finding_id']} ({sha[:12]})")
    return missing


def _pending_repro(row: Any) -> tuple[dict[str, Any] | None, bool]:
    """The repro a finding's row pinned before its fix was committed, and whether the record was unreadable.

    ``finding_executions.repro_pending_json`` is written by the repro phase and cleared once the finding is ``E3``
    (ADR 0015 §3). A record that cannot be parsed, or that does not carry the non-empty ``path`` and ``hash`` the
    phase pins, is not evidence: the caller clears it and says so in its event.
    """
    raw = str(row["repro_pending_json"] or "") if "repro_pending_json" in row.keys() else ""
    if not raw:
        return None, False
    try:
        loaded = json.loads(raw)
    except (TypeError, ValueError):
        return None, True
    if not isinstance(loaded, dict):
        return None, True
    path = loaded.get("path")
    pinned = loaded.get("hash")
    if not isinstance(path, str) or not path.strip() or not isinstance(pinned, str) or not pinned.strip():
        return None, True
    return loaded, False


def _guarded_finding_rollback(
    db_path: Path,
    *,
    exec_id: str,
    finding_id: str,
    worktree_path: Path,
    checkpoint: Path,
    what: str,
) -> None:
    """Roll the execution's worktree back to one of a finding's checkpoints, or raise ``WorktreeUnavailable``.

    The resume's rollback of an interrupted finding (ADR 0015 §3). It overwrites the working tree with the snapshot,
    so every one of these must hold first:

    - the worktree is the execution's own (``execution_runs.worktree_path``, neither of them a link or junction), and
      still an intact linked worktree on the execution's branch (``_worktree_problem``);
    - the checkpoint is a regular file that belongs to this execution and finding;
    - the worktree's ``HEAD`` is the commit the checkpoint was taken on: after a commit made since, the snapshot would
      undo that commit's changes in the working tree, and the next ``git add -A`` would commit the revert.

    ``what`` names the checkpoint in the error.
    """
    from agi_maestro.checkpoint import is_link_or_reparse_point

    def refuse(reason: str) -> WorktreeUnavailable:
        return WorktreeUnavailable(
            f"Cannot resume execution '{exec_id}': finding '{finding_id}' cannot be rolled back to {what}: {reason}."
        )

    try:
        with connect(db_path) as conn:
            exec_row = conn.execute(
                "SELECT worktree_path, base_commit FROM execution_runs WHERE exec_id=?",
                (exec_id,),
            ).fetchone()
    except sqlite3.Error as exc:
        raise refuse(f"the execution cannot be read ({type(exc).__name__})") from exc
    recorded = Path(str(exec_row["worktree_path"] or "")) if exec_row is not None else None
    if recorded is None or not str(recorded) or recorded == Path("."):
        raise refuse("the execution records no worktree")
    try:
        if (
            is_link_or_reparse_point(recorded)
            or is_link_or_reparse_point(worktree_path)
            or is_link_or_reparse_point(worktree_path / ".git")
        ):
            raise refuse("the worktree or its .git is a link")
        if recorded.resolve() != worktree_path.resolve() or not worktree_path.is_dir():
            raise refuse("the worktree is not the one the execution recorded")
    except OSError as exc:
        raise refuse(f"the worktree cannot be read ({type(exc).__name__})") from exc
    try:
        problem = _worktree_problem(worktree_path, str(exec_row["base_commit"] or ""))
        head_now = _git(worktree_path, "rev-parse", "--verify", "HEAD")
    except (OSError, subprocess.SubprocessError) as exc:
        raise refuse(f"git could not read the worktree ({type(exc).__name__})") from exc
    if problem is not None:
        raise refuse(problem)
    try:
        if is_link_or_reparse_point(checkpoint) or not checkpoint.is_file():
            raise refuse("the checkpoint is missing or is a link")
        manifest = json.loads(checkpoint.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise refuse(f"the checkpoint cannot be read ({type(exc).__name__})") from exc
    if (
        not isinstance(manifest, dict)
        or str(manifest.get("exec_id") or "") != exec_id
        or str(manifest.get("finding_id") or "") != finding_id
    ):
        raise refuse("the checkpoint belongs to another execution or finding")
    head_then = str(manifest.get("head_commit") or "").strip()
    if not head_then or head_now.returncode != 0 or head_now.stdout.strip() != head_then:
        raise refuse("the worktree's HEAD is not the commit the checkpoint was taken on, so the rollback would undo "
                     "committed work")
    try:
        rollback_finding_checkpoint(worktree_path, checkpoint)
    except (RuntimeError, OSError, ValueError) as exc:
        # A checkpoint whose content fails its integrity check, or a restore the file system refuses, is the user's
        # to look at: the job waits instead of retrying the same rollback until it fails for good.
        raise refuse(f"the rollback failed ({type(exc).__name__}: {exc})") from exc


def _delivery_pending(conn: Any, exec_row: Any) -> bool:
    """Whether a finalized execution still owes its delivery, so a resume must finish that stage (ADR 0015 §3).

    ``_finalize_execution`` records the execution's final status and its review branch inside the transaction, and
    then runs the control-plane tests, removes the worktree and queues the delivery outside it, because a test suite
    can take minutes. A crash in that window leaves a ``COMPLETED``/``PARTIAL`` execution with a review branch and no
    delivery, which nothing resumed and no manual command would take. The stage is done when the test run is recorded,
    the worktree is gone and (in a delivery mode) the delivery is queued; a ``local`` delivery has nothing to queue.
    """
    if not str(exec_row["review_branch"] or "").strip():
        return False
    if str(exec_row["delivery_json"] or "").strip():
        return False
    keys = exec_row.keys()
    tests_recorded = bool(str(exec_row["tests_json"] or "").strip()) if "tests_json" in keys else False
    worktree = str(exec_row["worktree_path"] or "")
    try:
        worktree_there = bool(worktree) and Path(worktree).is_dir()
    except OSError:
        worktree_there = True
    if not tests_recorded or worktree_there:
        return True
    project = conn.execute(
        "SELECT delivery_mode FROM projects WHERE project_key=?", (exec_row["project_key"],)
    ).fetchone()
    mode = str(project["delivery_mode"] or "local") if project is not None and "delivery_mode" in project.keys() else ""
    return mode in ("pull_request", "auto_merge")


def _resume_session(
    db_path: Path,
    *,
    exec_id: str,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Rebuild the session of an interrupted execution, rolling its current finding back (ADR 0015 §3).

    - the execution must still be active (``PREFLIGHT``, ``RUNNING`` or ``VERIFYING``);
    - its worktree must still be there and on the execution's branch, or ``WorktreeUnavailable`` is raised;
    - every finding already ``VERIFIED`` must still have its commit in the worktree's history, or
      ``WorktreeUnavailable`` is raised: a worktree reset to the base commit would silently drop those fixes;
    - the finding that was ``IN_PROGRESS`` is rolled back to its checkpoint and set back to ``PENDING``, so the loop
      does it again from the same state. A finding whose fix was already committed (the process died between the
      commit and the row's update) is taken as ``VERIFIED`` instead: rolling it back would commit the same fix twice,
      and the repro the phase pinned before the commit becomes its E3 evidence;
    - a finding that was ``IN_PROGRESS`` with no checkpoint left and uncommitted edits in the worktree cannot be
      rolled back, so ``WorktreeUnavailable`` is raised instead of resuming on top of half-applied edits; a worktree
      whose ``git status`` cannot be read is refused the same way, because its edits cannot be ruled out;
    - the findings already ``VERIFIED`` stay committed in the worktree and are reported as verified, so the review
      branch and the final status cover the whole execution;
    - the remaining ``PENDING`` findings are the ones the loop runs, in the order the execution created them.

    One row is resumed although it is no longer active: an execution ``_finalize_execution`` already committed as
    ``COMPLETED``/``PARTIAL`` whose delivery never finished (the process died during the control-plane tests, before
    the worktree was removed, or before the delivery was queued). Its findings are settled and its review branch
    exists, so there is nothing to roll back and no worktree to require: the session says ``delivery_pending`` and
    ``resume_isolated_execution`` finishes the delivery stage only (standalone delivery).

    The approval is not consulted: it was consumed when the execution started, and the resume is authorized by the
    execution's own record (ADR 0015 §3).
    """
    from agi_maestro.repair import persist_e3_evidence

    with connect(db_path) as conn:
        exec_row = conn.execute(
            "SELECT * FROM execution_runs WHERE exec_id=?",
            (exec_id,),
        ).fetchone()
        if not exec_row:
            raise RuntimeError(f"Execution run '{exec_id}' not found.")
        status = str(exec_row["status"])
        delivery_pending = status in ("COMPLETED", "PARTIAL") and _delivery_pending(conn, exec_row)
        if status not in ("PREFLIGHT", "RUNNING", "VERIFYING") and not delivery_pending:
            raise RuntimeError(
                f"Cannot resume execution '{exec_id}': it is {status}, not PREFLIGHT, RUNNING or VERIFYING."
            )
        project_key = str(exec_row["project_key"])
        run_id = str(exec_row["run_id"])
        base_commit = str(exec_row["base_commit"] or "")
        worktree_raw = str(exec_row["worktree_path"] or "")
        f_rows = conn.execute(
            "SELECT * FROM finding_executions WHERE exec_id=? ORDER BY rowid ASC",
            (exec_id,),
        ).fetchall()

    if delivery_pending:
        # Nothing is rolled back and no worktree is required: the finalize transaction already settled every finding
        # and created the review branch. Only the delivery stage is left (see `_finish_delivery_after_crash`).
        return {
            "exec_id": exec_id,
            "project_key": project_key,
            "run_id": run_id,
            "worktree_path": worktree_raw,
            "base_commit": base_commit,
            "approved_finding_ids": [],
            "already_verified": [str(r["finding_id"]) for r in f_rows if str(r["status"]) == "VERIFIED"],
            "already_rolled_back": [str(r["finding_id"]) for r in f_rows if str(r["status"]) == "ROLLED_BACK"],
            "already_skipped": [
                str(r["finding_id"]) for r in f_rows if str(r["status"]) == "SKIPPED_RECONCILIATION"
            ],
            "delivery_pending": True,
            "final_status": status,
            "resumed": True,
        }

    if not worktree_raw:
        raise WorktreeUnavailable(f"Cannot resume execution '{exec_id}': it recorded no worktree.")
    worktree_path = Path(worktree_raw)
    problem = _worktree_problem(worktree_path, base_commit)
    if problem is not None:
        raise WorktreeUnavailable(f"Cannot resume execution '{exec_id}': {problem}.")
    missing = _missing_finding_commits(worktree_path, f_rows)
    if missing:
        raise WorktreeUnavailable(
            f"Cannot resume execution '{exec_id}': its worktree '{worktree_path}' no longer contains the commit of "
            f"the finding(s) it already verified: {', '.join(missing)}."
        )
    # The tracked fixtures the sanitizer hides are this execution's own doing, not an interrupted edit: they go back
    # before any cleanliness check below, so a resume of a repository that ships such a file is not refused.
    restore_sanitized_tracked_paths(worktree_path)

    already_verified = [str(r["finding_id"]) for r in f_rows if str(r["status"]) == "VERIFIED"]
    already_rolled_back = [str(r["finding_id"]) for r in f_rows if str(r["status"]) == "ROLLED_BACK"]
    already_skipped = [str(r["finding_id"]) for r in f_rows if str(r["status"]) == "SKIPPED_RECONCILIATION"]
    in_progress = [r for r in f_rows if str(r["status"]) == "IN_PROGRESS"]
    pending = [str(r["finding_id"]) for r in f_rows if str(r["status"]) in ("PENDING", "REVALIDATED")]

    for row in in_progress:
        finding_id = str(row["finding_id"])
        committed = _committed_finding_sha(worktree_path, base_commit, finding_id)
        if committed is not None:
            # The fix was committed and the process died before the row said so: the commit is the verdict, and
            # rolling it back would commit the same fix twice. The repro the phase pinned before the commit is the
            # finding's E3 evidence now, recorded exactly as `_persist_e3` records it after a commit (ADR 0014 §3 E3).
            pinned, unreadable = _pending_repro(row)
            with connect(db_path) as conn:
                conn.execute(
                    """UPDATE finding_executions
                       SET status='VERIFIED', commit_sha=?, finished_at=CURRENT_TIMESTAMP, error=NULL,
                           repro_pending_json=NULL, repro_base_checkpoint=NULL
                       WHERE exec_id=? AND finding_id=?""",
                    (committed, exec_id, finding_id),
                )
                if pinned is not None:
                    persist_e3_evidence(conn, finding_id, pinned)
                details: dict[str, Any] = {
                    "exec_id": exec_id,
                    "finding_id": finding_id,
                    "commit": committed,
                    "rolled_back": False,
                    "reason": "the fix was already committed",
                }
                if pinned is not None:
                    details["e3"] = True
                if unreadable:
                    details["repro_pending_unreadable"] = True
                record_event(
                    conn,
                    "EXECUTION_FINDING_RESUMED",
                    project_key=project_key,
                    run_id=run_id,
                    level="INFO",
                    details=details,
                    jsonl_path=jsonl_path,
                )
                conn.commit()
            already_verified.append(finding_id)
            continue
        checkpoint = str(row["checkpoint_path"] or "")
        restored_from: str | None = None
        pinned_repro = bool(str(row["repro_pending_json"] or "").strip())
        if pinned_repro:
            # The interrupted attempt had pinned a repro. A resume does not keep it: the finding goes back to its
            # checkpoint from before the repro and the repro phase runs again, so the loop never snapshots a test no
            # one verified and a give-up never has a repro to clean up (ADR 0015 §3).
            base = str(row["repro_base_checkpoint"] or "").strip()
            if not base:
                raise WorktreeUnavailable(
                    f"Cannot resume execution '{exec_id}': finding '{finding_id}' pinned a repro but no checkpoint "
                    "from before it was recorded, so the repro cannot be rolled back."
                )
            _guarded_finding_rollback(
                db_path,
                exec_id=exec_id,
                finding_id=finding_id,
                worktree_path=worktree_path,
                checkpoint=Path(base),
                what="its checkpoint from before the repro",
            )
            restored_from = base
        elif checkpoint and Path(checkpoint).is_file():
            _guarded_finding_rollback(
                db_path,
                exec_id=exec_id,
                finding_id=finding_id,
                worktree_path=worktree_path,
                checkpoint=Path(checkpoint),
                what="its checkpoint",
            )
            restored_from = checkpoint
        else:
            # No checkpoint to restore: the interrupted attempt's edits are still in the worktree, and resuming on
            # top of them would commit a half-applied fix. A clean worktree has nothing to roll back.
            dirty = _git(worktree_path, "status", "--porcelain")
            if dirty.returncode != 0:
                # Fail closed: a worktree whose state cannot be read may hold half-applied edits, and resuming on top
                # of them would commit them (ADR 0015 §3).
                raise WorktreeUnavailable(
                    f"Cannot resume execution '{exec_id}': the interrupted finding '{finding_id}' has no checkpoint "
                    f"left and `git status` in '{worktree_path}' failed "
                    f"({(dirty.stderr or dirty.stdout).strip()[:200]}), so its edits cannot be ruled out."
                )
            if dirty.stdout.strip():
                raise WorktreeUnavailable(
                    f"Cannot resume execution '{exec_id}': the interrupted finding '{finding_id}' has no checkpoint "
                    f"left and its edits in '{worktree_path}' cannot be rolled back; the worktree has uncommitted "
                    "changes."
                )
        with connect(db_path) as conn:
            conn.execute(
                """UPDATE finding_executions
                   SET status='PENDING', checkpoint_id=NULL, checkpoint_path=NULL, repair_attempts=0,
                       happy_test_passed=NULL, adversarial_test_passed=NULL, red_team_passed=NULL,
                       red_team_notes=NULL, diff_summary=NULL, started_at=CURRENT_TIMESTAMP,
                       finished_at=NULL, error=NULL, repro_pending_json=NULL, repro_base_checkpoint=NULL
                   WHERE exec_id=? AND finding_id=?""",
                (exec_id, finding_id),
            )
            record_event(
                conn,
                "EXECUTION_FINDING_RESUMED",
                project_key=project_key,
                run_id=run_id,
                level="INFO",
                details={
                    "exec_id": exec_id,
                    "finding_id": finding_id,
                    "checkpoint_path": restored_from,
                    "rolled_back": restored_from is not None,
                    "repro_redone": pinned_repro,
                },
                jsonl_path=jsonl_path,
            )
            conn.commit()
        pending.append(finding_id)

    # The order the execution created its findings in is the approval's order: a resume never reorders or widens it.
    order = {str(r["finding_id"]): index for index, r in enumerate(f_rows)}
    pending.sort(key=lambda fid: order.get(fid, len(order)))

    return {
        "exec_id": exec_id,
        "project_key": project_key,
        "run_id": run_id,
        "worktree_path": str(worktree_path),
        "base_commit": base_commit,
        "approved_finding_ids": pending,
        "already_verified": already_verified,
        "already_rolled_back": already_rolled_back,
        "already_skipped": already_skipped,
        "resumed": True,
    }


def resume_isolated_execution(
    db_path: Path,
    *,
    exec_id: str,
    remediation_fn: RemediationCallback | None = None,
    remediation_factory: Callable[[dict[str, Any]], RemediationCallback | None] | None = None,
    happy_test_fn: TestCallback | None = None,
    adversarial_test_fn: TestCallback | None = None,
    red_team_fn: RedTeamCallback | None = None,
    integration_test_fn: Callable[[Path], tuple[bool, str]] | None = None,
    happy_test_cmd: list[str] | None = None,
    adversarial_test_cmd: list[str] | None = None,
    integration_test_cmd: list[str] | None = None,
    checkpoints_root: Path | None = None,
    quarantine_root: Path | None = None,
    reports_root: Path | None = None,
    jsonl_path: Path | None = None,
    on_progress: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Resume an execution that an interruption left active, reusing its row and its worktree (ADR 0015 §3).

    The finding that was in progress is rolled back to its checkpoint and done again; the findings already committed
    stay committed; the loop continues with the remaining ``PENDING`` findings and finalizes exactly as a fresh
    execution does. No approval is consumed and none is needed: the caller (the ``execution`` Engine job) is what
    decides that the resume is authorized, from the execution's own record and the 24-hour window.

    ``WorktreeUnavailable`` is raised when the worktree is gone or damaged: the resume never recreates it.

    An execution that crashed during its delivery stage (its finalize transaction already recorded ``COMPLETED``/
    ``PARTIAL`` and its review branch) is finished by :func:`_finish_delivery_after_crash` instead: its findings are
    settled, so there is nothing to run and nothing to roll back, only the tests, the worktree removal and the queued
    delivery (standalone delivery).
    """
    repair = repair_settings()  # a malformed [repair] table must fail before anything is touched
    session = _resume_session(db_path, exec_id=exec_id, jsonl_path=jsonl_path)
    if session.get("delivery_pending"):
        return _finish_delivery_after_crash(
            db_path, session=session, jsonl_path=jsonl_path, reports_root=reports_root,
            checkpoints_root=checkpoints_root,
        )
    return _run_approved_findings(
        db_path,
        session=session,
        project_key=str(session["project_key"]),
        remediation_fn=remediation_fn,
        remediation_factory=remediation_factory,
        happy_test_fn=happy_test_fn,
        adversarial_test_fn=adversarial_test_fn,
        red_team_fn=red_team_fn,
        integration_test_fn=integration_test_fn,
        happy_test_cmd=happy_test_cmd,
        adversarial_test_cmd=adversarial_test_cmd,
        integration_test_cmd=integration_test_cmd,
        checkpoints_root=checkpoints_root,
        quarantine_root=quarantine_root,
        reports_root=reports_root,
        jsonl_path=jsonl_path,
        on_progress=on_progress,
    )


def update_finding_execution_step(
    db_path: Path,
    *,
    project_key: str,
    exec_id: str,
    finding_id: str,
    action: str,
    happy_test_passed: bool | None = None,
    adversarial_test_passed: bool | None = None,
    red_team_passed: bool | None = None,
    notes: str | None = None,
    checkpoints_root: Path | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Step-level controller for MCP-driven per-finding execution, checkpointing, and rollback."""
    chk_root = checkpoints_root or (db_path.parent.parent / "checkpoints")
    with connect(db_path) as conn:
        exec_row = conn.execute(
            "SELECT * FROM execution_runs WHERE exec_id=? AND project_key=?",
            (exec_id, project_key),
        ).fetchone()
        if not exec_row:
            raise RuntimeError(f"Execution run '{exec_id}' not found for project '{project_key}'.")
        if exec_row["status"] not in ("RUNNING", "VERIFYING"):
            raise RuntimeError(f"Execution run '{exec_id}' is not active (status={exec_row['status']}).")
        f_exec = conn.execute(
            "SELECT * FROM finding_executions WHERE exec_id=? AND finding_id=?",
            (exec_id, finding_id),
        ).fetchone()
        if not f_exec:
            raise RuntimeError(f"Finding '{finding_id}' is not part of approved execution '{exec_id}'.")
        finding_row = conn.execute(
            "SELECT * FROM findings WHERE finding_id=? AND project_key=?",
            (finding_id, project_key),
        ).fetchone()
        if not finding_row:
            raise RuntimeError(f"Approved finding '{finding_id}' not found for project '{project_key}'.")
        project_row = conn.execute(
            "SELECT * FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()

    worktree_path = Path(exec_row["worktree_path"])
    repo_path = Path(project_row["repo_path"])
    finding = dict(finding_row)
    run_id = str(exec_row["run_id"])
    if action in ("begin", "verify") and "commit_sha" in f_exec.keys() and f_exec["commit_sha"]:
        raise RuntimeError(
            f"Finding '{finding_id}' is already verified and committed ({str(f_exec['commit_sha'])[:12]}); "
            "continue with the next finding or finalize."
        )
    with connect(db_path) as conn:
        pinned_row = conn.execute(
            """SELECT finding_id FROM finding_executions
               WHERE exec_id=? AND TRIM(COALESCE(repro_pending_json, '')) != ''
               ORDER BY rowid ASC LIMIT 1""",
            (exec_id,),
        ).fetchone()
    if pinned_row is not None:
        # A headless attempt pinned a repro and was interrupted: the shared worktree holds that repro, so a step on
        # any finding of this execution would start from, roll back to or commit a test no one verified. Only the
        # resume rolls it back to before the repro (ADR 0015 §3).
        raise RuntimeError(
            f"Finding '{pinned_row['finding_id']}' of execution '{exec_id}' was interrupted after a headless repro; "
            f"resume the execution (`agimaestro jobs resume` or `agimaestro approve --exec {exec_id}`) instead of "
            "stepping it here."
        )

    if action in ("begin", "verify"):
        with connect(db_path) as conn:
            run_row = conn.execute(
                "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
                (run_id, project_key),
            ).fetchone()
            if not run_row or str(run_row["status"]) not in ("READY_FOR_REVIEW", "PARTIAL"):
                raise StaleState(
                    f"Execution step rejected: audit run '{run_id}' is in status "
                    f"'{run_row['status'] if run_row else 'MISSING'}'."
                )
            finding = _validate_finding_lineage_and_eligibility(
                conn,
                project_key=project_key,
                run_id=run_id,
                finding_id=finding_id,
                require_open=True,
            )
            consistency = verify_snapshot_consistency(conn, repo_path=repo_path, run_id=run_id)
            live_head = git_output(repo_path, "rev-parse", "HEAD")
            expected_commit = str(exec_row["base_commit"] or "")
            head_mismatch = bool(expected_commit and live_head != expected_commit)
            if not consistency["consistent"] or head_mismatch:
                stale_reason = str(
                    consistency.get("reason")
                    if not consistency["consistent"]
                    else f"Git HEAD changed from {expected_commit} to {live_head}."
                )
                if str(run_row["status"]) != "VERIFICATION_STALE":
                    transition_audit_run_status(
                        conn,
                        run_id,
                        "VERIFICATION_STALE",
                        reason=f"Execution step blocked due to stale repository snapshot: {stale_reason}",
                        actor="executor",
                        jsonl_path=jsonl_path,
                    )
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='STALE', error_code='STALE_SNAPSHOT', error_message=?
                       WHERE audit_run_id=? AND status IN ('FINALIZED', 'COMPLETED', 'RUNNING', 'PENDING', 'DISPATCHING')""",
                    (stale_reason, run_id),
                )
                conn.commit()
                raise StaleState(f"Execution step blocked due to stale repository snapshot: {stale_reason}")

    if action == "begin":
        reval = revalidate_finding_against_repo(
            repo_path,
            finding,
            expected_base_commit=str(exec_row["base_commit"]),
        )
        if not reval["valid"]:
            with connect(db_path) as conn:
                conn.execute(
                    """UPDATE finding_executions
                       SET status='SKIPPED_RECONCILIATION', finished_at=CURRENT_TIMESTAMP, error=?,
                           repro_pending_json=NULL, repro_base_checkpoint=NULL
                       WHERE exec_id=? AND finding_id=?""",
                    (reval["reason"], exec_id, finding_id),
                )
                conn.commit()
            return {
                "exec_id": exec_id,
                "finding_id": finding_id,
                "status": "SKIPPED_RECONCILIATION",
                "reason": reval["reason"],
            }

        chk = create_finding_checkpoint(worktree_path, chk_root, exec_id, finding_id)
        with connect(db_path) as conn:
            conn.execute(
                """UPDATE finding_executions
                   SET status='IN_PROGRESS', checkpoint_id=?, checkpoint_path=?
                   WHERE exec_id=? AND finding_id=?""",
                (chk["checkpoint_id"], chk["checkpoint_path"], exec_id, finding_id),
            )
            conn.commit()
        return {
            "exec_id": exec_id,
            "finding_id": finding_id,
            "status": "IN_PROGRESS",
            "checkpoint_id": chk["checkpoint_id"],
            "checkpoint_path": chk["checkpoint_path"],
        }

    if action == "verify":
        if not f_exec["checkpoint_path"]:
            raise RuntimeError(f"Finding '{finding_id}' must call 'begin' to create a checkpoint before 'verify'.")
        repair = repair_settings()
        auto_apply_policy = _auto_apply_policy(db_path, str(exec_row["approval_id"]))
        chk_manifest = Path(f_exec["checkpoint_path"])
        files_dir = chk_manifest.parent / "files"
        manifest_data = json.loads(chk_manifest.read_text(encoding="utf-8"))
        before_snapshot = {
            rel: (files_dir / rel).read_bytes()
            for rel in manifest_data.get("files", {})
            if (files_dir / rel).is_file()
        }
        after_snapshot = _snapshot_isolated_worktree(worktree_path)
        rt_check = verify_red_team_diff(
            worktree_path,
            before_snapshot=before_snapshot,
            after_snapshot=after_snapshot,
            finding=finding,
            auto_apply_policy=auto_apply_policy,
            repair=repair,
        )
        effective_rt = bool(rt_check["passed"]) and (True if red_team_passed is None else bool(red_team_passed))
        effective_happy = bool(happy_test_passed)
        effective_adv = bool(adversarial_test_passed)
        current_repairs = int(f_exec["repair_attempts"] or 0)
        # An E1 finding a tool found is verified only when the tool's recheck passes on the fixed worktree (ADR 0014
        # §3): the chat agent's verify step is one of the paths that can mark a finding VERIFIED, so it runs the same
        # deterministic check the repair loop runs. A PERF-BENCH finding is verified only when measuring again accepts
        # the fix (ADR 0017 §3), and a UI-RUNTIME finding only when a fresh browser run of its pages and flows no
        # longer produces the hit (ADR 0017 §2). An E3 finding whose row carries a pinned repro is verified only
        # when that repro still matches its hash and runs green twice in the container. A failed check is a failed
        # verification, and nothing is committed.
        tool_error = (
            _tool_recheck_failure(worktree_path, finding, db_path)
            if effective_happy and effective_adv and effective_rt
            else None
        )
        benchmark_error = (
            _benchmark_recheck_failure(worktree_path, finding, db_path)
            if effective_happy and effective_adv and effective_rt and tool_error is None
            else None
        )
        ui_error = (
            _ui_recheck_failure(worktree_path, finding, db_path)
            if effective_happy and effective_adv and effective_rt and tool_error is None
            and benchmark_error is None
            else None
        )
        repro_error = (
            _repro_acceptance_failure(worktree_path, finding, project_row, project_key=project_key)
            if effective_happy and effective_adv and effective_rt and tool_error is None
            and benchmark_error is None and ui_error is None
            else None
        )
        failure_error = tool_error or benchmark_error or ui_error or repro_error or notes or rt_check["notes"]

        if (
            effective_happy
            and effective_adv
            and effective_rt
            and tool_error is None
            and benchmark_error is None
            and ui_error is None
            and repro_error is None
        ):
            # One commit per verified finding, so the review branch can be read and reverted finding by finding.
            commit_sha = _commit_finding(worktree_path, repo_path, finding)
            with connect(db_path) as conn:
                conn.execute(
                    """UPDATE finding_executions
                       SET status='VERIFIED', happy_test_passed=1, adversarial_test_passed=1,
                           red_team_passed=1, red_team_notes=?, diff_summary=?, finished_at=CURRENT_TIMESTAMP, error=NULL,
                           commit_sha=?, repro_pending_json=NULL, repro_base_checkpoint=NULL
                       WHERE exec_id=? AND finding_id=?""",
                    (
                        notes or rt_check["notes"],
                        json.dumps({"changed_files": rt_check["changed_files"]}),
                        commit_sha,
                        exec_id,
                        finding_id,
                    ),
                )
                conn.commit()
            return {
                "exec_id": exec_id,
                "finding_id": finding_id,
                "status": "VERIFIED",
                "repair_attempts": current_repairs,
                "changed_files": rt_check["changed_files"],
                "commit": commit_sha,
            }

        # Verification failed: check bounded repair limit (max 2 repair attempts)
        if current_repairs < 2:
            next_repairs = current_repairs + 1
            with connect(db_path) as conn:
                conn.execute(
                    """UPDATE finding_executions
                       SET repair_attempts=?, happy_test_passed=?, adversarial_test_passed=?,
                           red_team_passed=?, red_team_notes=?, error=?
                       WHERE exec_id=? AND finding_id=?""",
                    (
                        next_repairs,
                        1 if effective_happy else 0,
                        1 if effective_adv else 0,
                        1 if effective_rt else 0,
                        rt_check["notes"],
                        failure_error,
                        exec_id,
                        finding_id,
                    ),
                )
                conn.commit()
            return {
                "exec_id": exec_id,
                "finding_id": finding_id,
                "status": "IN_PROGRESS",
                "repair_attempts": next_repairs,
                "remaining_repairs": 2 - next_repairs,
                "error": failure_error,
            }

        # Max 2 repair attempts exhausted -> automatic rollback to checkpoint
        rollback_finding_checkpoint(worktree_path, chk_manifest)
        with connect(db_path) as conn:
            conn.execute(
                """UPDATE finding_executions
                   SET status='ROLLED_BACK', happy_test_passed=?, adversarial_test_passed=?,
                       red_team_passed=?, red_team_notes=?, finished_at=CURRENT_TIMESTAMP, error=?,
                       repro_pending_json=NULL, repro_base_checkpoint=NULL
                   WHERE exec_id=? AND finding_id=?""",
                (
                    1 if effective_happy else 0,
                    1 if effective_adv else 0,
                    1 if effective_rt else 0,
                    rt_check["notes"],
                    f"Max 2 repair attempts exhausted: {failure_error}",
                    exec_id,
                    finding_id,
                ),
            )
            conn.commit()
        return {
            "exec_id": exec_id,
            "finding_id": finding_id,
            "status": "ROLLED_BACK",
            "repair_attempts": current_repairs,
            "error": f"Max 2 repair attempts exhausted: {failure_error}",
        }

    if action == "rollback":
        if "commit_sha" in f_exec.keys() and f_exec["commit_sha"]:
            raise RuntimeError(
                f"Finding '{finding_id}' is already verified and committed ({str(f_exec['commit_sha'])[:12]}) in the "
                "worktree; it cannot be rolled back any more. Finalize and drop it from the review branch "
                "(git revert) if it should not be merged."
            )
        if f_exec["checkpoint_path"]:
            rollback_finding_checkpoint(worktree_path, Path(f_exec["checkpoint_path"]))
        with connect(db_path) as conn:
            conn.execute(
                """UPDATE finding_executions
                   SET status='ROLLED_BACK', finished_at=CURRENT_TIMESTAMP, error=?, repro_pending_json=NULL, repro_base_checkpoint=NULL
                   WHERE exec_id=? AND finding_id=?""",
                (notes or "Explicitly rolled back to checkpoint", exec_id, finding_id),
            )
            conn.commit()
        return {
            "exec_id": exec_id,
            "finding_id": finding_id,
            "status": "ROLLED_BACK",
        }

    raise RuntimeError(f"Unsupported finding execution action: {action}")


def _finalize_execution(
    db_path: Path,
    *,
    project_key: str,
    exec_id: str,
    run_id: str,
    repo_path: Path,
    worktree_path: Path,
    base_commit: str,
    verified_ids: list[str],
    rolled_back_ids: list[str],
    skipped_ids: list[str],
    final_status: str,
    audit_status: str,
    exec_row: Any,
    project_row: Any,
    jsonl_path: Path | None,
    reports_root: Path | None,
    data_dir: Path | None = None,
) -> dict[str, Any] | None:
    """The one finalization both execution paths share (ADR 0012 §8, §10).

    Records the outcome, resolves the verified findings, delivers their local review branch and, for a project that
    asks for it, queues the delivery. The caller has already run its own integration test (and quarantined a
    failure) and passes the statuses its own rule computed. Returns the review dict, or None when no finding was
    verified: no branch is created then.
    """
    with connect(db_path) as conn:
        run_row = conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
            (run_id, project_key),
        ).fetchone()
        if not run_row or str(run_row["status"]) not in ("READY_FOR_REVIEW", "PARTIAL"):
            raise StaleState(
                f"Execution finalization rejected: audit run '{run_id}' is in status "
                f"'{run_row['status'] if run_row else 'MISSING'}'."
            )
        consistency = verify_snapshot_consistency(conn, repo_path=repo_path, run_id=run_id)
        live_head = git_output(repo_path, "rev-parse", "HEAD")
        expected_commit = str(base_commit or "")
        head_mismatch = bool(expected_commit and live_head != expected_commit)
        if (not skipped_ids and not consistency["consistent"]) or head_mismatch:
            stale_reason = str(
                consistency.get("reason")
                if not consistency["consistent"]
                else f"Git HEAD changed from {expected_commit} to {live_head}."
            )
            if str(run_row["status"]) != "VERIFICATION_STALE":
                transition_audit_run_status(
                    conn,
                    run_id,
                    "VERIFICATION_STALE",
                    reason=f"Execution finalization blocked due to stale repository snapshot: {stale_reason}",
                    actor="executor",
                    jsonl_path=jsonl_path,
                )
            conn.execute(
                """UPDATE audit_verification_runs
                   SET status='STALE', error_code='STALE_SNAPSHOT', error_message=?
                   WHERE audit_run_id=? AND status IN ('FINALIZED', 'COMPLETED', 'RUNNING', 'PENDING', 'DISPATCHING')""",
                (stale_reason, run_id),
            )
            conn.commit()
            raise StaleState(f"Execution finalization blocked due to stale repository snapshot: {stale_reason}")

        for fid in verified_ids:
            f_validated = _validate_finding_lineage_and_eligibility(
                conn,
                project_key=project_key,
                run_id=run_id,
                finding_id=fid,
                require_open=True,
            )
            reval = revalidate_finding_against_repo(
                repo_path,
                f_validated,
                expected_base_commit=expected_commit,
            )
            if not reval["valid"]:
                raise RuntimeError(
                    f"Execution finalization blocked: verified finding '{fid}' failed repository revalidation ({reval['reason']})."
                )
            f_curr = conn.execute("SELECT lifecycle, evidence_hash, file_blob_hash FROM findings WHERE finding_id=?", (fid,)).fetchone()
            prev_lc = f_curr["lifecycle"] if f_curr else "OPEN"
            conn.execute(
                "UPDATE findings SET lifecycle='RESOLVED', updated_at=CURRENT_TIMESTAMP WHERE finding_id=?",
                (fid,),
            )
            conn.execute(
                """INSERT INTO finding_history(
                    finding_id, project_key, run_id, from_lifecycle, to_lifecycle,
                    actor, reason, evidence_hash, file_blob_hash
                ) VALUES(?, ?, ?, ?, 'RESOLVED', 'executor', ?, ?, ?)""",
                (
                    fid,
                    project_key,
                    run_id,
                    prev_lc,
                    f"VERIFIED_IN_ISOLATED_WORKTREE ({exec_id})",
                    f_curr["evidence_hash"] if f_curr else None,
                    f_curr["file_blob_hash"] if f_curr else None,
                ),
            )
        conn.execute(
            "UPDATE execution_runs SET status=?, integration_test_passed=1, finished_at=CURRENT_TIMESTAMP WHERE exec_id=?",
            (final_status, exec_id),
        )
        if audit_status == "COMPLETED":
            # Findings of this report that nobody decided yet must stay decidable: keep the run reviewable.
            undecided = conn.execute(
                """SELECT COUNT(*) FROM findings
                   WHERE project_key=? AND (run_id=? OR last_seen_run_id=?) AND lifecycle='OPEN'""",
                (project_key, run_id, run_id),
            ).fetchone()[0]
            if undecided:
                audit_status = "PARTIAL"
        conn.execute(
            "UPDATE audit_runs SET status=? WHERE run_id=?",
            (audit_status, run_id),
        )
        record_event(
            conn,
            "EXECUTION_FINALIZED",
            project_key=project_key,
            run_id=run_id,
            details={
                "exec_id": exec_id,
                "status": final_status,
                "verified_finding_ids": verified_ids,
                "rolled_back_finding_ids": rolled_back_ids,
                "skipped_reconciliation_ids": skipped_ids,
            },
            jsonl_path=jsonl_path,
        )
        # Git delivery is the last step before the DB commit; if anything after the branch was created fails,
        # the branch is undone so a retry starts from the same state.
        review: dict[str, Any] | None = None
        try:
            review = _deliver_review_branch_in_transaction(
                conn,
                project_key=project_key,
                run_id=run_id,
                exec_id=exec_id,
                repo_path=repo_path,
                worktree_path=worktree_path,
                base_commit=base_commit,
                verified_ids=verified_ids,
                exec_row=exec_row,
                reports_root=reports_root or (Path(db_path).parent.parent / "reports"),
                jsonl_path=jsonl_path,
            )
            conn.commit()
        except BaseException:
            if review and review.get("branch"):
                _undo_review_branch(repo_path, worktree_path, review["branch"])
            raise

    if review and review.get("branch"):
        _finish_review_delivery(
            db_path,
            project_key=project_key,
            run_id=run_id,
            exec_id=exec_id,
            repo_path=repo_path,
            worktree_path=worktree_path,
            project_row=project_row,
            review=review,
            final_status=final_status,
            jsonl_path=jsonl_path,
            exec_row=exec_row,
            data_dir=data_dir,
        )
    return review


def _deliver_review_branch_in_transaction(
    conn: Any,
    *,
    project_key: str,
    run_id: str,
    exec_id: str,
    repo_path: Path,
    worktree_path: Path,
    base_commit: str,
    verified_ids: list[str],
    exec_row: Any,
    reports_root: Path,
    jsonl_path: Path | None,
) -> dict[str, Any] | None:
    """Create the local review branch of the verified findings and record it, inside the caller's transaction.

    Nothing is created when no finding was verified. When anything after the branch was created fails (an
    auto-approval limit, a database error), the branch is undone here before the error propagates, so a retry starts
    from the same state; the caller undoes it when its own commit fails.
    """
    if not verified_ids:
        return None
    review = deliver_review_branch(
        repo_path=repo_path,
        worktree_path=worktree_path,
        run_id=run_id,
        exec_id=exec_id,
        base_commit=base_commit,
        finding_ids=verified_ids,
        reports_root=reports_root,
    )
    try:
        conn.execute(
            "UPDATE execution_runs SET review_branch=?, review_commit=? WHERE exec_id=?",
            (review["branch"], review.get("commit"), exec_id),
        )
        _check_auto_approval_limits(conn, exec_row, review, project_key, run_id, exec_id, jsonl_path)
        conn.execute(
            """UPDATE finding_history SET reason=?
               WHERE finding_id IN ({}) AND run_id=? AND to_lifecycle='RESOLVED'
                 AND reason=?""".format(",".join("?" for _ in verified_ids)),
            (
                f"FIX_ON_REVIEW_BRANCH {review['branch']} ({exec_id})",
                *verified_ids,
                run_id,
                f"VERIFIED_IN_ISOLATED_WORKTREE ({exec_id})",
            ),
        )
    except BaseException:
        _undo_review_branch(repo_path, worktree_path, review["branch"])
        raise
    return review


def _is_linked_worktree(path: Path) -> bool:
    """Whether ``path`` is a linked worktree that exists: its ``.git`` is a file, not a repository's own directory.

    A resumed delivery may find an execution whose worktree is already gone or was never recorded. Its tests and its
    clean-up must then touch nothing, and above all never the user's own checkout.
    """
    try:
        return path.is_absolute() and (path / ".git").is_file()
    except OSError:
        return False


def _finish_review_delivery(
    db_path: Path,
    *,
    project_key: str,
    run_id: str,
    exec_id: str,
    repo_path: Path,
    worktree_path: Path,
    project_row: Any,
    review: dict[str, Any],
    final_status: str,
    jsonl_path: Path | None,
    trigger: str = "cli",
    ensure: Any = None,
    exec_row: Any = None,
    data_dir: Path | None = None,
) -> None:
    """Run the project's tests on the delivered branch, drop the worktree and queue the delivery.

    Outside the DB transaction: a test suite can take minutes. The branch is delivered either way; a failing test
    run is flagged in ``review["tests"]`` and blocks the merge. ``trigger`` and ``ensure`` go to ``queue_delivery``:
    the surface the request came from, and what a queued delivery calls instead of starting an Engine. ``exec_row``
    is the execution's row: a run it already recorded (``tests_json``) is what the delivery reports, so a resume that
    finds the tests done finishes the stage instead of running them a second time on a worktree that may be gone.
    ``data_dir`` is the program's data directory the delivery writes its log into: ``AGI_MAESTRO_DB`` may point
    outside it, so its parent's parent is not the data directory (ADR 0004).
    """
    stored_tests = _stored_tests(exec_row) if exec_row is not None else {}
    if stored_tests:
        review["tests"] = stored_tests
    elif not _is_linked_worktree(worktree_path):
        # The tests never ran and there is no worktree left to run them in. That is a failed run, never "nothing is
        # configured": an automatic merge must not go through on tests nobody ran.
        review["tests"] = {
            "status": "ERROR",
            "source": "",
            "command": None,
            "error": "the execution's worktree is gone, so the project's tests could not run on the review branch",
        }
        _record_tests_result(db_path, exec_id, review["tests"])
    else:
        review["tests"] = _run_control_plane_tests(
            db_path, project_row, repo_path, worktree_path, project_key=project_key, run_id=run_id,
            exec_id=exec_id, jsonl_path=jsonl_path,
        )
    if review["tests"]["status"] in ("FAILED", "TIMEOUT", "ERROR"):
        note = (
            f"The project's tests did not pass on the review branch ({review['tests']['status']}); "
            "check tests.output_tail before merging."
        )
        review["warning"] = f"{review['warning']} {note}" if review.get("warning") else note
    # Only now that the DB records the branch: the isolated worktree is no longer needed.
    from agi_maestro.recovery import _remove_git_worktree

    if _is_linked_worktree(worktree_path):
        _remove_git_worktree(worktree_path)
    keys = project_row.keys()
    delivery_mode = str(project_row["delivery_mode"] or "local") if "delivery_mode" in keys else "local"
    if delivery_mode in ("pull_request", "auto_merge"):
        # Opt-in: the control plane (never the agent) pushes and opens a PR; auto_merge also merges when every
        # gate passes. The agent must not push or merge, so the manual push/merge commands are withdrawn.
        from agi_maestro import paths
        from agi_maestro.auto_delivery import queue_delivery

        review["delivery"] = queue_delivery(
            Path(db_path),
            Path(data_dir) if data_dir is not None else paths.app_home(),
            project_key=project_key, run_id=run_id,
            exec_id=exec_id, review=review, final_status=final_status, jsonl_path=jsonl_path,
            mode=delivery_mode, trigger=trigger, ensure=ensure,
        )
        review["review_commands"] = [cmd for cmd in review.get("review_commands") or []
                                     if not cmd.startswith(("git push", "git merge", "git branch -D"))]


def _branch_changed_files(repo_path: Path, base_commit: str, commit: str) -> list[str]:
    """The files a delivered review branch changes, read from the branch itself (a resumed delivery kept no list)."""
    if not commit:
        return []
    ref = f"{base_commit}..{commit}" if base_commit else f"{commit}~1..{commit}"
    diff = _git(repo_path, "diff", "--name-only", ref)
    if diff.returncode != 0:
        return []
    return [line.strip() for line in (diff.stdout or "").splitlines() if line.strip()]


def _finish_delivery_after_crash(
    db_path: Path,
    *,
    session: dict[str, Any],
    jsonl_path: Path | None = None,
    reports_root: Path | None = None,
    checkpoints_root: Path | None = None,
    data_dir: Path | None = None,
    trigger: str = "cli",
    ensure: Any = None,
) -> dict[str, Any]:
    """Finish the delivery stage of an execution whose finalize was interrupted (ADR 0015 §3).

    ``_finalize_execution`` records the execution's status and its review branch inside its transaction, and only then
    runs the control-plane tests (minutes), removes the worktree and queues the delivery -- outside it, deliberately.
    A crash or a reboot in that window leaves an execution that is ``COMPLETED`` with a review branch, no recorded test
    run and no delivery: every resume used to refuse it, ``--deliver-exec`` refused because the branch already existed,
    and ``deliver --exec`` refused because nothing was queued, so the fix sat in a branch nobody would ever be told
    about. The resume finishes that stage here.

    What the finalize had in memory is rebuilt from what it recorded: the changed files from the branch itself, the
    test run from ``tests_json`` when it was already recorded (never run twice, and never "passed" when nothing was
    recorded), the auto-approval limits from the approval's own policy, and the delivery from the project's mode. The
    same :func:`_finish_review_delivery` runs, so the outcome is the one the interrupted finalize would have produced.
    """
    exec_id = str(session["exec_id"])
    project_key = str(session["project_key"])
    run_id = str(session["run_id"])
    with connect(db_path) as conn:
        exec_row = conn.execute("SELECT * FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()
        project_row = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
        if exec_row is None or project_row is None:
            raise RuntimeError(
                f"Cannot finish the delivery of execution '{exec_id}': its row or its project is gone."
            )
        f_rows = conn.execute("SELECT * FROM finding_executions WHERE exec_id=?", (exec_id,)).fetchall()
        verified_ids = [str(r["finding_id"]) for r in f_rows if str(r["status"]) == "VERIFIED"]
        repo_path = Path(project_row["repo_path"])
        branch = str(exec_row["review_branch"] or "")
        commit = str(exec_row["review_commit"] or "")
        base_commit = str(exec_row["base_commit"] or "")
        review: dict[str, Any] = {
            "branch": branch,
            "commit": commit,
            "base_commit": base_commit,
            "files_changed": _branch_changed_files(repo_path, base_commit, commit),
            "commits": [],
            "patch_path": None,
            "finding_ids": verified_ids,
            "merged": False,
            "pushed": False,
            "review_commands": [
                f"cd \"{repo_path}\"",
                f"git log --oneline {base_commit[:12]}..{branch}",
                f"git diff {base_commit[:12]}..{branch}",
                f"git branch -D {branch}  # discard",
            ],
            "delivery_resumed": True,
        }
        # The same limits the interrupted finalize checked, from the same approval and the same findings: a policy
        # violation is refused here too, and a warning the delivery must carry is rebuilt, not lost.
        _check_auto_approval_limits(conn, exec_row, review, project_key, run_id, exec_id, jsonl_path)
        conn.commit()
        exec_row = conn.execute("SELECT * FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()

    worktree_raw = str(exec_row["worktree_path"] or "")
    # An execution without a recorded worktree gets a path that is no worktree: never the user's own checkout.
    worktree_path = Path(worktree_raw) if worktree_raw else Path("")
    _finish_review_delivery(
        db_path,
        project_key=project_key,
        run_id=run_id,
        exec_id=exec_id,
        repo_path=repo_path,
        worktree_path=worktree_path,
        project_row=project_row,
        review=review,
        final_status=str(exec_row["status"]),
        jsonl_path=jsonl_path,
        trigger=trigger,
        ensure=ensure,
        exec_row=exec_row,
        data_dir=data_dir,
    )
    # The delivery stage was the last thing the checkpoints could serve: with it over, the full-repo snapshots go,
    # exactly as a finalize that was never interrupted discards them.
    discard_execution_checkpoints(checkpoints_root or (db_path.parent.parent / "checkpoints"), exec_id)
    try:
        with connect(db_path) as conn:
            record_event(
                conn,
                "EXECUTION_DELIVERY_RESUMED",
                project_key=project_key,
                run_id=run_id,
                level="INFO",
                details={
                    "exec_id": exec_id,
                    "branch": branch,
                    "tests": str((review.get("tests") or {}).get("status") or ""),
                    "delivery": str((review.get("delivery") or {}).get("status") or ""),
                },
                jsonl_path=jsonl_path,
            )
            conn.commit()
    except sqlite3.Error:
        pass  # the delivery is queued either way
    return {
        "exec_id": exec_id,
        "project_key": project_key,
        "run_id": run_id,
        "status": str(exec_row["status"]),
        "worktree_path": worktree_raw,
        "verified_finding_ids": verified_ids,
        "rolled_back_finding_ids": [
            str(r["finding_id"]) for r in f_rows if str(r["status"]) == "ROLLED_BACK"
        ],
        "skipped_reconciliation_ids": [
            str(r["finding_id"]) for r in f_rows if str(r["status"]) == "SKIPPED_RECONCILIATION"
        ],
        "findings": [],
        "review": review,
        "delivery_resumed": True,
    }


def finalize_isolated_execution(
    db_path: Path,
    *,
    project_key: str,
    exec_id: str,
    integration_test_passed: bool,
    notes: str | None = None,
    quarantine_root: Path | None = None,
    jsonl_path: Path | None = None,
    reports_root: Path | None = None,
    checkpoints_root: Path | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Finalize an MCP-driven isolated worktree execution after integration verification.

    Verified fixes are delivered as a commit on a new LOCAL review branch plus a patch file; the user's working
    tree and current branch are never touched, nothing is merged or pushed. ``checkpoints_root`` is the data
    directory's ``checkpoints/``; its snapshots are removed once the execution is finalized."""
    chk_root = checkpoints_root or (db_path.parent.parent / "checkpoints")
    with connect(db_path) as conn:
        exec_row = conn.execute(
            "SELECT * FROM execution_runs WHERE exec_id=? AND project_key=?",
            (exec_id, project_key),
        ).fetchone()
        if not exec_row:
            raise RuntimeError(f"Execution run '{exec_id}' not found for project '{project_key}'.")
        if str(exec_row["status"]) not in ("RUNNING", "VERIFYING"):
            raise RuntimeError(
                f"Cannot finalize execution '{exec_id}': execution run is not active (status={exec_row['status']})."
            )
        project_row = conn.execute(
            "SELECT * FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()
        f_rows = conn.execute(
            "SELECT * FROM finding_executions WHERE exec_id=?",
            (exec_id,),
        ).fetchall()

    worktree_path = Path(exec_row["worktree_path"])
    repo_path = Path(project_row["repo_path"])
    run_id = str(exec_row["run_id"])
    verified_ids = [str(r["finding_id"]) for r in f_rows if r["status"] == "VERIFIED"]
    rolled_back_ids = [str(r["finding_id"]) for r in f_rows if r["status"] == "ROLLED_BACK"]
    skipped_ids = [str(r["finding_id"]) for r in f_rows if r["status"] == "SKIPPED_RECONCILIATION"]
    pending_ids = [str(r["finding_id"]) for r in f_rows if r["status"] in ("PENDING", "IN_PROGRESS", "REVALIDATED")]

    if pending_ids:
        raise RuntimeError(f"Cannot finalize execution '{exec_id}': findings still pending/in-progress: {pending_ids}")

    if not integration_test_passed:
        q_info = quarantine_worktree(
            db_path,
            project_key=project_key,
            exec_id=exec_id,
            worktree_path=worktree_path,
            reason=notes or "Integration verification failed.",
            quarantine_root=quarantine_root,
            jsonl_path=jsonl_path,
        )
        return {
            "exec_id": exec_id,
            "project_key": project_key,
            "run_id": run_id,
            "status": "QUARANTINED",
            "quarantine": q_info,
        }

    final_status = "COMPLETED" if (verified_ids and not rolled_back_ids and not skipped_ids) else ("PARTIAL" if verified_ids else "ROLLED_BACK")
    audit_status = "COMPLETED" if final_status == "COMPLETED" else ("PARTIAL" if final_status == "PARTIAL" else "READY_FOR_REVIEW")

    review = _finalize_execution(
        db_path,
        project_key=project_key,
        exec_id=exec_id,
        run_id=run_id,
        repo_path=repo_path,
        worktree_path=worktree_path,
        base_commit=str(exec_row["base_commit"] or ""),
        verified_ids=verified_ids,
        rolled_back_ids=rolled_back_ids,
        skipped_ids=skipped_ids,
        final_status=final_status,
        audit_status=audit_status,
        exec_row=exec_row,
        project_row=project_row,
        jsonl_path=jsonl_path,
        reports_root=reports_root,
        data_dir=data_dir,
    )
    discard_execution_checkpoints(chk_root, exec_id)

    return {
        "exec_id": exec_id,
        "project_key": project_key,
        "run_id": run_id,
        "status": final_status,
        "verified_finding_ids": verified_ids,
        "rolled_back_finding_ids": rolled_back_ids,
        "skipped_reconciliation_ids": skipped_ids,
        "review": review,
    }


def _stored_tests(exec_row: Any) -> dict[str, Any]:
    """The test run an execution recorded (``tests_json``), or ``{}`` when it recorded none."""
    raw = exec_row["tests_json"] if "tests_json" in exec_row.keys() else None
    if not raw:
        return {}
    try:
        parsed = json.loads(str(raw))
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _record_tests_result(db_path: Path, exec_id: str, result: dict[str, Any]) -> None:
    """Record a test run in ``execution_runs.tests_json``, so a later resume reads it instead of owing the stage again.

    ``_delivery_pending`` decides from this column whether a finalized execution still owes its delivery: a run that
    only ever existed in memory makes every resume repeat the delivery stage, and on a ``local`` project nothing else
    would ever record it.
    """
    try:
        with connect(db_path) as conn:
            conn.execute(
                "UPDATE execution_runs SET tests_json=? WHERE exec_id=?",
                (json.dumps(result, ensure_ascii=False), exec_id),
            )
            conn.commit()
    except sqlite3.Error:
        pass  # the result is still returned to the caller


def delivery_preflight(db_path: Path, *, project_key: str, exec_id: str) -> dict[str, Any]:
    """Everything a delivery of a finalized execution refuses, checked before anything changes (ADR 0012 §10).

    ``deliver_finalized_execution`` and the GUI's ``delivery.start`` preview both call this one function, so a
    delivery the terminal refuses is refused at the preview with the terminal's own message, and nothing is written,
    created or pushed. It reads the database and the worktree, and changes neither.
    """
    from agi_maestro.engine import jobs

    with connect(db_path) as conn:
        exec_row = conn.execute(
            "SELECT * FROM execution_runs WHERE exec_id=? AND project_key=?",
            (exec_id, project_key),
        ).fetchone()
        if not exec_row:
            raise RuntimeError(f"Execution run '{exec_id}' not found for project '{project_key}'.")
        status = str(exec_row["status"])
        if status not in ("COMPLETED", "PARTIAL"):
            raise RuntimeError(
                f"Cannot deliver execution '{exec_id}': it is {status}, not COMPLETED or PARTIAL."
            )
        if exec_row["review_branch"]:
            raise RuntimeError(
                f"Cannot deliver execution '{exec_id}': it already has the review branch "
                f"'{exec_row['review_branch']}'."
            )
        # A delivery job that still holds the execution would push and merge the same branch a second time.
        placeholders = ",".join("?" for _ in jobs.ACTIVE_STATES)
        active = conn.execute(
            f"SELECT job_id, state FROM engine_jobs WHERE dedupe_key=? AND state IN ({placeholders}) "
            "ORDER BY rowid DESC LIMIT 1",
            (f"delivery:{exec_id}", *jobs.ACTIVE_STATES),
        ).fetchone()
        if active is not None:
            raise RuntimeError(
                f"Cannot deliver execution '{exec_id}': delivery job {active['job_id']} is {active['state']}; "
                f"watch it with `agimaestro jobs show {active['job_id']}`."
            )
        project_row = conn.execute(
            "SELECT * FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()
        if not project_row:
            raise RuntimeError(f"Project '{project_key}' not found.")
        f_rows = conn.execute(
            "SELECT * FROM finding_executions WHERE exec_id=?",
            (exec_id,),
        ).fetchall()

    repo_path = Path(project_row["repo_path"])
    run_id = str(exec_row["run_id"])
    base_commit = str(exec_row["base_commit"] or "")
    verified_ids = [str(r["finding_id"]) for r in f_rows if r["status"] == "VERIFIED"]
    rolled_back_ids = [str(r["finding_id"]) for r in f_rows if r["status"] == "ROLLED_BACK"]
    skipped_ids = [str(r["finding_id"]) for r in f_rows if r["status"] == "SKIPPED_RECONCILIATION"]

    if not verified_ids:
        raise RuntimeError(f"Cannot deliver execution '{exec_id}': it recorded no VERIFIED finding.")
    worktree_raw = str(exec_row["worktree_path"] or "")
    if not worktree_raw:
        raise RuntimeError(f"Cannot deliver execution '{exec_id}': it recorded no worktree.")
    worktree_path = Path(worktree_raw)
    if not worktree_path.is_dir():
        raise RuntimeError(
            f"Cannot deliver execution '{exec_id}': its worktree '{worktree_path}' no longer exists."
        )
    if _is_linked_worktree(worktree_path):
        # The tracked fixtures the sanitizer hides are the execution's own doing, so they go back before the
        # worktree is judged clean. Never on the user's own checkout, which this command must not write to at all.
        restore_sanitized_tracked_paths(worktree_path)
    wt_status = _git(worktree_path, "status", "--porcelain")
    if wt_status.returncode != 0:
        raise RuntimeError(
            f"Cannot deliver execution '{exec_id}': cannot read the status of its worktree '{worktree_path}': "
            f"{(wt_status.stderr or wt_status.stdout).strip()[:300]}"
        )
    if wt_status.stdout.strip():
        raise RuntimeError(
            f"Cannot deliver execution '{exec_id}': its worktree '{worktree_path}' is not clean."
        )
    if not base_commit or _git(worktree_path, "rev-list", "--count", f"{base_commit}..HEAD").stdout.strip() in ("", "0"):
        raise RuntimeError(
            f"Cannot deliver execution '{exec_id}': its worktree has no commit on top of "
            f"{base_commit or 'its base commit'}."
        )
    live_head = git_output(repo_path, "rev-parse", "HEAD")
    if live_head != base_commit:
        raise RuntimeError(
            f"Cannot deliver execution '{exec_id}': the repository's HEAD is {live_head}, not the execution's "
            f"base commit {base_commit}."
        )
    findings: list[dict[str, Any]] = []
    with connect(db_path) as conn:
        for fid in verified_ids:
            finding = conn.execute(
                "SELECT finding_id, title, file_path, line_start, severity, lifecycle FROM findings "
                "WHERE finding_id=?",
                (fid,),
            ).fetchone()
            if not finding or str(finding["lifecycle"]) != "RESOLVED":
                raise RuntimeError(
                    f"Cannot deliver execution '{exec_id}': verified finding '{fid}' is "
                    f"'{finding['lifecycle'] if finding else 'MISSING'}', not RESOLVED."
                )
            recorded = conn.execute(
                """SELECT COUNT(*) FROM finding_history
                   WHERE finding_id=? AND run_id=? AND to_lifecycle='RESOLVED' AND reason=?""",
                (fid, run_id, f"VERIFIED_IN_ISOLATED_WORKTREE ({exec_id})"),
            ).fetchone()[0]
            if not recorded:
                raise RuntimeError(
                    f"Cannot deliver execution '{exec_id}': verified finding '{fid}' has no finding_history row "
                    f"recording VERIFIED_IN_ISOLATED_WORKTREE ({exec_id})."
                )
            findings.append(dict(finding))

    keys = project_row.keys()
    delivery_mode = str(project_row["delivery_mode"] or "local") if "delivery_mode" in keys else "local"
    return {
        "exec_id": exec_id,
        "project_key": project_key,
        "run_id": run_id,
        "status": status,
        "base_commit": base_commit,
        "repo_path": repo_path,
        "worktree_path": worktree_path,
        # The branch the delivery creates, and the commit it carries: the worktree's HEAD, which is what the review
        # branch is cut from.
        "branch": _review_branch_name(run_id, exec_id),
        "commit": _git(worktree_path, "rev-parse", "HEAD").stdout.strip(),
        "verified_finding_ids": verified_ids,
        "rolled_back_finding_ids": rolled_back_ids,
        "skipped_reconciliation_ids": skipped_ids,
        "findings": findings,
        "tests": _stored_tests(exec_row),
        "delivery_mode": delivery_mode,
        # The rows the terminal path hands on; the GUI's preview reads the plain fields above only.
        "exec_row": exec_row,
        "project_row": project_row,
    }


def deliver_finalized_execution(
    db_path: Path,
    *,
    project_key: str,
    exec_id: str,
    jsonl_path: Path | None = None,
    reports_root: Path | None = None,
    data_dir: Path | None = None,
    trigger: str = "cli",
    ensure: Any = None,
) -> dict[str, Any]:
    """Deliver the review branch of an execution that was finalized without one (ADR 0012 §10).

    ``agimaestro execute-approved --deliver-exec``: an execution run by a version whose headless path stopped after
    the database updates left its verified fixes committed in a worktree that still exists, with no review branch.
    The human approval of that execution already covers these exact fixes, so this needs no new approval and never
    re-runs the repair loop: it only delivers. Every precondition is checked before anything changes, so a refusal
    leaves the database, the repository and the worktree exactly as they were.

    ``delivery_preflight`` is that check, and the GUI's ``delivery.start`` preview calls the same function, so the two
    surfaces refuse the same deliveries with the same messages. ``trigger`` is recorded in the delivery state
    (``cli`` here, ``gui`` from the GUI's decision), and ``ensure`` is what a queued delivery calls instead of
    starting an Engine (the API runs inside one, so it passes its own no-op).
    """
    plan = delivery_preflight(db_path, project_key=project_key, exec_id=exec_id)
    repo_path = plan["repo_path"]
    worktree_path = plan["worktree_path"]
    run_id = plan["run_id"]
    base_commit = plan["base_commit"]
    verified_ids = plan["verified_finding_ids"]
    exec_row = plan["exec_row"]
    project_row = plan["project_row"]
    status = plan["status"]

    review: dict[str, Any] | None = None
    with connect(db_path) as conn:
        try:
            review = _deliver_review_branch_in_transaction(
                conn,
                project_key=project_key,
                run_id=run_id,
                exec_id=exec_id,
                repo_path=repo_path,
                worktree_path=worktree_path,
                base_commit=base_commit,
                verified_ids=verified_ids,
                exec_row=exec_row,
                reports_root=reports_root or (Path(db_path).parent.parent / "reports"),
                jsonl_path=jsonl_path,
            )
            conn.commit()
        except BaseException:
            if review and review.get("branch"):
                _undo_review_branch(repo_path, worktree_path, review["branch"])
            raise

    if review and review.get("branch"):
        _finish_review_delivery(
            db_path,
            project_key=project_key,
            run_id=run_id,
            exec_id=exec_id,
            repo_path=repo_path,
            worktree_path=worktree_path,
            project_row=project_row,
            review=review,
            final_status=status,
            jsonl_path=jsonl_path,
            trigger=trigger,
            ensure=ensure,
            data_dir=data_dir,
        )

    return {
        "exec_id": exec_id,
        "project_key": project_key,
        "run_id": run_id,
        "status": status,
        "verified_finding_ids": verified_ids,
        "rolled_back_finding_ids": plan["rolled_back_finding_ids"],
        "skipped_reconciliation_ids": plan["skipped_reconciliation_ids"],
        "review": review,
    }


def _git(cwd: Path, *args: str, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout,
    )


def _run_control_plane_tests(
    db_path: Path,
    project_row: Any,
    repo_path: Path,
    worktree_path: Path,
    *,
    project_key: str,
    run_id: str,
    exec_id: str,
    jsonl_path: Path | None,
) -> dict[str, Any]:
    from agi_maestro.ci_check import detect_test_command, run_project_tests, worktree_holds_repro

    # The tests run in the complete worktree: the sanitizer's removals of tracked fixtures are put back first, so a
    # suite that reads them behaves as it does in the user's own checkout.
    restore_sanitized_tracked_paths(worktree_path)
    keys = project_row.keys()
    configured = project_row["test_command"] if "test_command" in keys else None
    timeout = project_row["test_timeout_seconds"] if "test_timeout_seconds" in keys else None
    isolation = str(project_row["test_isolation"] or "auto") if "test_isolation" in keys else "auto"
    test_image = project_row["test_image"] if "test_image" in keys else None
    # Detect from the worktree (the fix may have added the first tests); the venv is looked up in repo_path.
    command, source = detect_test_command(worktree_path, configured, venv_root=repo_path)
    # A delivered worktree that holds an E3 repro test runs its tests in the container only (ADR 0014 §3 E3, §2b):
    # a container that cannot run is an ERROR result, which the delivery treats as a failed run, never a pass.
    result = run_project_tests(worktree_path, command, source=source, timeout_seconds=timeout,
                               isolation=isolation, project_key=project_key, test_image=test_image,
                               require_container=worktree_holds_repro(worktree_path))
    try:
        with connect(db_path) as conn:
            conn.execute("UPDATE execution_runs SET tests_json=? WHERE exec_id=?",
                         (json.dumps(result, ensure_ascii=False), exec_id))
            record_event(
                conn,
                "EXECUTION_TESTS_" + str(result["status"]),
                project_key=project_key,
                run_id=run_id,
                level="INFO" if result["status"] in ("PASSED", "NOT_CONFIGURED") else "WARNING",
                details={"exec_id": exec_id, **{k: v for k, v in result.items() if k != "output_tail"}},
                jsonl_path=jsonl_path,
            )
            conn.commit()
    except sqlite3.Error:
        pass  # the result is still returned to the caller
    return result


def _commit_identity(repo_path: Path) -> list[str]:
    """Fallback identity only for whatever the repository does not configure; never sign (a headless signing
    prompt would hang). Review commits are local artefacts, not releases."""
    identity: list[str] = ["-c", "commit.gpgsign=false"]
    if not _git(repo_path, "config", "user.name").stdout.strip():
        identity += ["-c", "user.name=AGI Maestro"]
    if not _git(repo_path, "config", "user.email").stdout.strip():
        identity += ["-c", "user.email=agimaestro@localhost"]
    return identity


def _commit_finding(worktree_path: Path, repo_path: Path, finding: dict[str, Any]) -> str:
    """Commit the current worktree changes as the verified fix of one finding (detached HEAD in the worktree).

    Commit hooks are skipped for these intermediate commits; the review branch is checked by the control plane's
    own test run (and the repository's CI on a pull request). The tracked files the sanitizer hides from the agent are
    restored from ``HEAD`` first, so ``git add -A`` stages what the fix changed and never the sanitizer's own
    removals; they are hidden again once the commit exists, because the next writer must not read them either.
    """
    restore_sanitized_tracked_paths(worktree_path)
    add = _git(worktree_path, "add", "-A", "--", ".", *_CACHE_EXCLUDES)
    if add.returncode != 0:
        raise RuntimeError(f"git add failed in the worktree: {(add.stderr or add.stdout).strip()[:300]}")
    if not _git(worktree_path, "status", "--porcelain").stdout.strip():
        raise RuntimeError(f"Finding '{finding['finding_id']}' left no change to commit in the worktree.")
    title = re.sub(r"\s+", " ", str(finding.get("title") or "")).strip()[:72]
    message = (
        f"audit({finding['finding_id']}): {title}\n\n"
        f"Severity: {finding.get('severity')} | Category: {finding.get('category')} | File: {finding.get('file_path')}\n"
        "Verified in AGI Maestro's isolated worktree; not merged or pushed by AGI Maestro."
    )
    res = subprocess.run(
        ["git", "-C", str(worktree_path), *_commit_identity(repo_path), "commit", "-q", "--no-verify", "-m", message],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )
    if res.returncode != 0:
        raise RuntimeError(f"Committing finding '{finding['finding_id']}' failed: {(res.stderr or res.stdout).strip()[:300]}")
    sha = _git(worktree_path, "rev-parse", "HEAD").stdout.strip()
    # The next writer of this execution must not read the tracked secret/database files either (see the docstring).
    sanitize_and_verify_worktree_isolation(worktree_path)
    return sha


def _safe_slug(value: str) -> str:
    """Ref- and path-safe slug: [A-Za-z0-9._-], no '..', no leading/trailing '.' or '-'."""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value)
    slug = re.sub(r"\.{2,}", "-", slug).strip("-.")
    return slug or "run"


def _review_branch_name(run_id: str, exec_id: str) -> str:
    return f"audit-fix/{_safe_slug(run_id).lower()}-{_safe_slug(exec_id.rsplit('-', 1)[-1]).lower()}"


def _auto_apply_policy(db_path: Path, approval_id: str) -> dict[str, Any] | None:
    """The auto-apply policy snapshot of an execution, or None when a human or the chat authorized it. The snapshot
    is what the diff policy enforces before the commit (ADR 0012 §3)."""
    from agi_maestro.apply_policy import approval_policy_snapshot

    with connect(db_path) as conn:
        snapshot = approval_policy_snapshot(conn, str(approval_id))
        conn.commit()  # the schema upgrade apply_policy.ensure_schema may have made
    return dict(snapshot["policy"]) if snapshot else None


def _review_independence_levels(conn: Any, exec_id: str, finding_ids: list[str]) -> dict[str, str]:
    """The diff review's independence per finding of the execution (ADR 0012 §6).

    ``finding_repair_records.review_independence`` is ``FAMILY`` or ``LINE`` for a fix the repair loop reviewed, and
    NULL for a finding the chat agent fixed or one no review was dispatched for. A database that predates the
    review columns has no levels at all, which is the same as no review.
    """
    try:
        rows = conn.execute(
            "SELECT finding_id, review_independence FROM finding_repair_records WHERE exec_id=?",
            (exec_id,),
        ).fetchall()
    except sqlite3.Error:
        return {}
    wanted = {str(fid) for fid in finding_ids}
    return {
        str(row["finding_id"]): str(row["review_independence"] or "")
        for row in rows
        if not wanted or str(row["finding_id"]) in wanted
    }


def _check_auto_approval_limits(
    conn: Any,
    exec_row: Any,
    review: dict[str, Any],
    project_key: str,
    run_id: str,
    exec_id: str,
    jsonl_path: Path | None,
) -> None:
    """For a policy auto-approved execution, compare what the fix actually changed with the policy limits.

    The branch is still delivered (nothing is merged), but a violation is flagged prominently for review. One
    violation is not a warning: a fix whose cross-family diff review reached only ``LINE`` independence is a
    single-model fix, so the auto-apply policy refuses to deliver it unless ``allow_single_model_verification`` is
    set (ADR 0012 §6). The caller undoes the review branch, and a human can approve in a terminal instead.
    """
    from agi_maestro.apply_policy import (
        approval_policy_snapshot,
        changed_files_violations,
        review_independence_violations,
    )

    snap = approval_policy_snapshot(conn, str(exec_row["approval_id"]))
    if snap is None:
        by = conn.execute("SELECT authorized_by FROM execution_approvals WHERE approval_id=?",
                          (str(exec_row["approval_id"]),)).fetchone()
        review["approval"] = "chat" if by and str(by[0] or "").startswith("chat") else "human_terminal"
        return
    violations = changed_files_violations(snap["policy"], list(review.get("files_changed") or []))
    review["approval"] = "auto_policy"
    review["policy_source"] = snap.get("source")
    review["policy_violations"] = violations
    levels = _review_independence_levels(conn, exec_id, list(review.get("finding_ids") or []))
    review["review_independence"] = levels
    single_model = review_independence_violations(snap["policy"], levels)
    if single_model:
        review["single_model_review"] = single_model
        raise PermissionError(
            "Auto-approved delivery refused: " + "; ".join(single_model)
            + f". A human can approve in a terminal: agimaestro authorize-execution --project {project_key} "
            f"--run-id {run_id}"
        )
    if violations:
        review["warning"] = (
            "Auto-approved fix went beyond the auto-approval policy: " + "; ".join(violations)
            + ". Review the branch carefully before merging."
        )
        record_event(
            conn,
            "AUTO_APPLY_POLICY_EXCEEDED",
            project_key=project_key,
            run_id=run_id,
            level="WARNING",
            details={"exec_id": exec_id, "branch": review.get("branch"), "violations": violations},
            jsonl_path=jsonl_path,
        )


def _undo_review_branch(repo_path: Path, worktree_path: Path, branch: str) -> None:
    """Best-effort undo of a review branch created by deliver_review_branch: the worktree keeps the changes
    (uncommitted) and the branch ref is deleted, so finalization can simply be retried."""
    if _git(worktree_path, "symbolic-ref", "-q", "--short", "HEAD").stdout.strip() == branch:
        has_commit = _git(worktree_path, "rev-parse", "--verify", "-q", "HEAD").returncode == 0
        if has_commit and _git(worktree_path, "log", "-1", "--format=%s").stdout.startswith(
            _REVIEW_COMMIT_SUBJECT_PREFIXES
        ):
            _git(worktree_path, "reset", "-q", "--mixed", "HEAD~1")
        _git(worktree_path, "switch", "-q", "--detach")
    _git(repo_path, "branch", "-D", branch)


def deliver_review_branch(
    *,
    repo_path: Path,
    worktree_path: Path,
    run_id: str,
    exec_id: str,
    base_commit: str,
    finding_ids: list[str],
    reports_root: Path,
) -> dict[str, Any]:
    """Commit the verified changes of an isolated worktree to a new local branch and write a patch file.

    The branch lives in the user's repository (linked worktrees share refs) but the user's working tree and
    checked-out branch are untouched. Nothing is merged or pushed: reviewing, merging or opening a PR is the
    user's decision. The isolated worktree is removed afterwards; the branch keeps the result."""
    status = _git(worktree_path, "status", "--porcelain")
    if status.returncode != 0:
        raise RuntimeError(f"Cannot read worktree status: {(status.stderr or status.stdout).strip()}")
    # Verified findings are committed one by one in the worktree; what is left uncommitted is delivered on top.
    committed = bool(base_commit) and _git(worktree_path, "rev-list", "--count", f"{base_commit}..HEAD").stdout.strip() not in ("", "0")
    if not status.stdout.strip() and not committed:
        raise RuntimeError(
            "Verified findings produced no changes in the isolated worktree; nothing to deliver. "
            "Roll the findings back or apply the fix before finalizing."
        )

    branch = _review_branch_name(run_id, exec_id)
    if _git(repo_path, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}").returncode == 0:
        raise RuntimeError(f"Review branch '{branch}' already exists; refusing to overwrite it.")
    sw = _git(worktree_path, "switch", "-c", branch)
    if sw.returncode != 0:
        raise RuntimeError(f"Cannot create review branch '{branch}': {(sw.stderr or sw.stdout).strip()}")
    try:
        return _commit_review_branch(
            repo_path=repo_path, worktree_path=worktree_path, branch=branch, run_id=run_id, exec_id=exec_id,
            base_commit=base_commit, finding_ids=finding_ids, reports_root=reports_root,
        )
    except BaseException:
        _undo_review_branch(repo_path, worktree_path, branch)
        raise


def _commit_review_branch(
    *,
    repo_path: Path,
    worktree_path: Path,
    branch: str,
    run_id: str,
    exec_id: str,
    base_commit: str,
    finding_ids: list[str],
    reports_root: Path,
) -> dict[str, Any]:
    # The sanitizer's own removals of tracked files are put back first, so the delivered commit stages what the fix
    # changed and never the deletion of a file the repository tracks.
    restore_sanitized_tracked_paths(worktree_path)
    add = _git(worktree_path, "add", "-A", "--", ".", *_CACHE_EXCLUDES)
    if add.returncode != 0:
        raise RuntimeError(f"git add failed: {(add.stderr or add.stdout).strip()}")
    per_finding = bool(base_commit) and _git(worktree_path, "rev-list", "--count", f"{base_commit}..HEAD").stdout.strip() not in ("", "0")
    if _git(worktree_path, "status", "--porcelain").stdout.strip():
        # Changes made after the last verified finding (integration fixes), or everything when the findings were
        # not committed one by one (executions started before per-finding commits existed).
        subject = (
            f"AGI Maestro fix for {run_id}: remaining integration changes" if per_finding
            else f"AGI Maestro fix for {run_id}: {', '.join(finding_ids)}"
        )
        message = (
            f"{subject}\n\n"
            f"Verified in isolated worktree {exec_id} (base {base_commit[:12]}).\n"
            "Review before merging; this commit was not merged or pushed by AGI Maestro."
        )
        commit = subprocess.run(
            ["git", "-C", str(worktree_path), *_commit_identity(repo_path), "commit", "-q", "-m", message],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        if commit.returncode != 0:
            raise RuntimeError(
                f"Committing the review branch failed (repository hooks or configuration?): "
                f"{(commit.stderr or commit.stdout).strip()[:500]}. The worktree is kept at {worktree_path}."
            )
    sha = _git(worktree_path, "rev-parse", "HEAD").stdout.strip()
    base_ref = base_commit or f"{sha}~1"
    files = [ln for ln in _git(worktree_path, "diff", "--name-only", base_ref, sha).stdout.splitlines() if ln]
    commits = [
        {"commit": ln.split(" ", 1)[0], "subject": ln.split(" ", 1)[1] if " " in ln else ""}
        for ln in _git(worktree_path, "log", "--reverse", "--format=%h %s", f"{base_ref}..{sha}").stdout.splitlines()
        if ln.strip()
    ]

    # The patch file is a convenience copy; the branch is the deliverable, so a patch write problem is reported
    # instead of failing the delivery.
    patch_path: Path | None = None
    patch_error: str | None = None
    # The patch is captured as bytes: a file whose content is not UTF-8 (a latin-1 source, a binary fixture) must
    # reach `git apply` verbatim, so the stream is never decoded and re-encoded on the way to the file.
    fp = subprocess.run(
        ["git", "-C", str(worktree_path), "format-patch", "--stdout", f"{base_ref}..{sha}"],
        capture_output=True, timeout=120,
    )
    if fp.returncode == 0:
        try:
            patch_dir = reports_root / _safe_slug(run_id)
            if not patch_dir.resolve().is_relative_to(reports_root.resolve()):
                raise OSError(f"patch directory escapes the reports folder: {patch_dir}")
            patch_dir.mkdir(parents=True, exist_ok=True)
            patch_path = patch_dir / f"{_safe_slug(exec_id)}.patch"
            patch_path.write_bytes(fp.stdout or b"")  # keep the patch's own bytes and line endings
        except OSError as exc:
            patch_path, patch_error = None, f"{type(exc).__name__}: {exc}"
    else:
        patch_error = (fp.stderr or fp.stdout or b"").decode("utf-8", errors="replace").strip()[:300]

    base = base_ref
    return {
        "branch": branch,
        "commit": sha,
        "base_commit": base_commit,
        "files_changed": files,
        "commits": commits,
        "patch_path": str(patch_path) if patch_path is not None and patch_path.exists() else None,
        "patch_error": patch_error,
        "finding_ids": finding_ids,
        "merged": False,
        "pushed": False,
        "review_commands": [
            f"cd \"{repo_path}\"",
            f"git log --oneline {base[:12]}..{branch}",
            f"git diff {base[:12]}..{branch}",
            f"git push -u origin {branch}  # then open a PR: gh pr create --head {branch} --fill",
            f"git merge --no-ff --no-edit {branch}  # or merge locally instead of a PR",
            f"git branch -D {branch}  # discard",
        ],
    }
