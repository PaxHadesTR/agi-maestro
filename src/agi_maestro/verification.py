from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import re
import signal
import sqlite3
import subprocess
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from agi_maestro import osplatform, paths
from agi_maestro.prompts import VERIFIER_PROTOCOL, protocol_hash
from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AttestationLevel,
    AttestedModel,
    DispatchStatus,
    IndependenceLevel,
    independence,
)

CONVERSATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{4,128}$")
FORBIDDEN_CONVERSATION_LITERALS = {
    "error",
    "failed",
    "failure",
    "null",
    "none",
    "undefined",
    "unknown",
    "pending",
    "true",
    "false",
}


def is_valid_conversation_id(value: str | None) -> bool:
    if not value or not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not cleaned or cleaned.lower() in FORBIDDEN_CONVERSATION_LITERALS:
        return False
    return bool(CONVERSATION_ID_PATTERN.match(cleaned))

# The actions `agimaestro recover-verification` offers, and the ones the GUI's `verification.recover` family takes
# (ADR 0019 §2.1): one list, so the command's parser and the GUI cannot drift apart.
RECOVERY_ACTIONS: tuple[str, ...] = (
    "attach-conversation",
    "requeue",
    "archive-unverifiable",
    "archive-run",
)

ALLOWED_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
ALLOWED_CONFIDENCES = ("CONFIRMED", "LIKELY", "SPECULATIVE")
# Every verdict a verifier may return (ADR 0014 §3). Which of them a candidate may take depends on its evidence
# class: ``allowed_verdicts_for`` is the one rule, and the strict schemas offer the whole set because a schema is
# per item, not per class.
ALLOWED_VERDICTS = (
    "CONFIRMED",
    "PARTIALLY_CONFIRMED",
    "REJECTED",
    "UNVERIFIABLE",
    "ADVISORY",
    "PLAUSIBLE",
    "NOT_PLAUSIBLE",
)
# The verdicts of an E4 candidate: a plausibility review, never a confirmation (ADR 0014 §3).
ADVISORY_VERDICTS = ("PLAUSIBLE", "NOT_PLAUSIBLE")
# The verdicts that produce an E4 finding: ``PLAUSIBLE`` came in as an advisory, ``ADVISORY`` came in as a candidate
# the code alone does not prove.
ADVISORY_FINDING_VERDICTS = ("PLAUSIBLE", "ADVISORY")
# The verdicts that may cite no location at all: an advisory (a repository-wide observation) and ``NOT_PLAUSIBLE``,
# which is a rejection with no finding and therefore never an evidence failure (ADR 0014 §3).
LOCATION_OPTIONAL_VERDICTS = ("PLAUSIBLE", "ADVISORY", "NOT_PLAUSIBLE")
# The candidate statuses an advisory verdict leaves behind. They are decisions, even when the noise cap dropped the
# finding (``canonical_finding_id`` NULL), so a follow-up round never re-selects them or fails on them.
ADVISORY_RESOLVED_STATUSES = ("ADVISORY", "PLAUSIBLE", "NOT_PLAUSIBLE")
# The lifecycles in which an advisory is no longer open: the same set `advisories.list_open_advisories` reports.
# A suppressed advisory is the learning rule's, exactly as a dismissed one is the user's (ADR 0016 §5), so it is
# closed here too: it takes no slot of the run's noise cap and no issue export lists it.
CLOSED_ADVISORY_LIFECYCLES = (
    "DISMISSED",
    "DEFERRED",
    "SKIPPED",
    "RESOLVED",
    "ARCHIVED",
    "REJECTED",
    "SUPPRESSED",
)
# The verdicts of an E2 candidate, before the check's own E4 allowance is added.
CODE_EVIDENCED_VERDICTS = ("CONFIRMED", "PARTIALLY_CONFIRMED", "REJECTED", "UNVERIFIABLE")
# How an advisory's origin reads in the report and in the export (ADR 0014 §3).
ADVISORY_ORIGIN_LABELS = {
    "advisory": "came in as an advisory",
    "candidate": "came in as a candidate, not proven",
}
ALLOWED_VERIFICATION_STATUSES = (
    "CANDIDATE",
    "VERIFIED",
    "PARTIALLY_VERIFIED",
    "REJECTED",
    "UNVERIFIABLE",
    "LEGACY_UNVERIFIED",
    "STALE",
)
ALLOWED_AUDIT_RUN_STATUSES = (
    "IDLE",
    "PREFLIGHT",
    "PRIMARY_AUDIT_RUNNING",
    "DISPATCHED",
    "ANALYZING",
    "VERIFICATION_PENDING",
    "VERIFICATION_DISPATCHING",
    "VERIFICATION_RUNNING",
    "EVIDENCE_VALIDATION",
    "READY_FOR_REVIEW",
    "PENDING_APPROVAL",
    "VERIFICATION_FAILED",
    "VERIFICATION_BLOCKED",
    "VERIFICATION_STALE",
    "VERIFICATION_UNCERTAIN",
    "RECOVERABLE",
    "FAILED",
    "STALE",
    "COMPLETED",
    "PARTIAL",
    "ARCHIVED",
)
ALLOWED_QUEUE_STATUSES = (
    "QUEUED",
    "CLAIMED",
    "DISPATCHING",
    "RUNNING",
    "COMPLETED",
    "RETRYABLE_FAILURE",
    "BLOCKED_CONFIGURATION",
    "DISPATCH_UNCERTAIN",
    "FAILED",
)
ALLOWED_EVIDENCE_STATUSES = (
    "PENDING",
    "PASSED",
    "VALID",
    "FAILED",
    "INVALID",
    "UNVERIFIABLE",
    "STALE",
    "FABRICATED_REFERENCE",
    "UNCHECKED",
)

# Explicit state machine transition table enforced by Python control plane
ALLOWED_AUDIT_STATE_TRANSITIONS: dict[str, set[str]] = {
    "IDLE": {"PREFLIGHT", "ARCHIVED"},
    "PREFLIGHT": {
        "PRIMARY_AUDIT_RUNNING",
        "DISPATCHED",
        "VERIFICATION_PENDING",
        "FAILED",
        "STALE",
        "RECOVERABLE",
        "ARCHIVED",
    },
    "PRIMARY_AUDIT_RUNNING": {
        "VERIFICATION_PENDING",
        "FAILED",
        "STALE",
        "RECOVERABLE",
        "ARCHIVED",
    },
    "DISPATCHED": {
        "PRIMARY_AUDIT_RUNNING",
        "ANALYZING",
        "VERIFICATION_PENDING",
        "FAILED",
        "STALE",
        "RECOVERABLE",
        "ARCHIVED",
    },
    "ANALYZING": {
        "VERIFICATION_PENDING",
        "FAILED",
        "STALE",
        "RECOVERABLE",
        "ARCHIVED",
    },
    "VERIFICATION_PENDING": {
        "VERIFICATION_PENDING",
        "VERIFICATION_DISPATCHING",
        "VERIFICATION_RUNNING",
        "VERIFICATION_BLOCKED",
        "VERIFICATION_STALE",
        "VERIFICATION_FAILED",
        "VERIFICATION_UNCERTAIN",
        "RECOVERABLE",
        "FAILED",
        "STALE",
        "ARCHIVED",
    },
    "VERIFICATION_DISPATCHING": {
        "VERIFICATION_RUNNING",
        "VERIFICATION_UNCERTAIN",
        "VERIFICATION_BLOCKED",
        "VERIFICATION_FAILED",
        "VERIFICATION_STALE",
        "VERIFICATION_PENDING",
        "RECOVERABLE",
        "FAILED",
        "STALE",
        "ARCHIVED",
    },
    "VERIFICATION_RUNNING": {
        "VERIFICATION_RUNNING",
        "EVIDENCE_VALIDATION",
        "VERIFICATION_FAILED",
        "VERIFICATION_STALE",
        "VERIFICATION_BLOCKED",
        "VERIFICATION_UNCERTAIN",
        "RECOVERABLE",
        "FAILED",
        "STALE",
        "ARCHIVED",
    },
    "EVIDENCE_VALIDATION": {
        "READY_FOR_REVIEW",
        "VERIFICATION_PENDING",
        "VERIFICATION_FAILED",
        "VERIFICATION_STALE",
        "VERIFICATION_BLOCKED",
        "RECOVERABLE",
        "FAILED",
        "STALE",
        "ARCHIVED",
    },
    "READY_FOR_REVIEW": {
        "READY_FOR_REVIEW",
        "COMPLETED",
        "PARTIAL",
        "VERIFICATION_STALE",
        "STALE",
        "ARCHIVED",
    },
    "PENDING_APPROVAL": {
        "READY_FOR_REVIEW",
        "COMPLETED",
        "PARTIAL",
        "VERIFICATION_STALE",
        "STALE",
        "ARCHIVED",
    },
    "PARTIAL": {
        "PARTIAL",
        "COMPLETED",
        "READY_FOR_REVIEW",
        "VERIFICATION_STALE",
        "STALE",
        "ARCHIVED",
    },
    "VERIFICATION_FAILED": {
        "VERIFICATION_FAILED",
        "RECOVERABLE",
        "VERIFICATION_PENDING",
        "VERIFICATION_RUNNING",
        "FAILED",
        "ARCHIVED",
    },
    "VERIFICATION_BLOCKED": {
        "VERIFICATION_BLOCKED",
        "RECOVERABLE",
        "VERIFICATION_PENDING",
        "VERIFICATION_DISPATCHING",
        "VERIFICATION_RUNNING",
        "FAILED",
        "ARCHIVED",
    },
    "VERIFICATION_STALE": {
        "VERIFICATION_STALE",
        "RECOVERABLE",
        "FAILED",
        "ARCHIVED",
    },
    "VERIFICATION_UNCERTAIN": {
        "VERIFICATION_UNCERTAIN",
        "VERIFICATION_RUNNING",
        "RECOVERABLE",
        "VERIFICATION_PENDING",
        "FAILED",
        "ARCHIVED",
    },
    "RECOVERABLE": {
        "RECOVERABLE",
        "VERIFICATION_PENDING",
        "VERIFICATION_DISPATCHING",
        "VERIFICATION_RUNNING",
        "PREFLIGHT",
        "FAILED",
        "ARCHIVED",
    },
    "STALE": {
        "STALE",
        "RECOVERABLE",
        "VERIFICATION_PENDING",
        "FAILED",
        "ARCHIVED",
    },
    "FAILED": {
        "FAILED",
        "RECOVERABLE",
        "ARCHIVED",
    },
    "COMPLETED": {
        "COMPLETED",
        "READY_FOR_REVIEW",  # only a run completed by review (save_decisions reopens it to revise decisions)
        "ARCHIVED",
    },
    "ARCHIVED": {
        "ARCHIVED",
    },
}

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
DANGEROUS_REMEDIATION_PATTERNS = [
    re.compile(r"\b(git\s+push\s+--force|git\s+reset\s+--hard|DROP\s+TABLE|DROP\s+DATABASE|rm\s+-rf\s+/)\b", re.IGNORECASE),
    re.compile(r"\b(disable\s+auth|bypass\s+authentication|skip\s+permission|chmod\s+777)\b", re.IGNORECASE),
]
UNSAFE_REVIEW_MARKERS = [
    re.compile(r"\b(UNSAFE_REMEDIATION|REJECT_REMEDIATION|INTRODUCES_REGRESSION|DANGEROUS_REMEDIATION)\b", re.IGNORECASE),
]
SYMBOL_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:<>-]{0,255}$")


SNAPSHOT_SKIP_DIRS = (".git", ".agimaestro", ".antigravity-audit", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv",
                      ".worktrees")
FORBIDDEN_EVIDENCE_DIRS = {".git", ".agimaestro", ".antigravity-audit"}


def is_forbidden_evidence_path(rel_path: str | Path) -> bool:
    p = Path(str(rel_path).replace("\\", "/"))
    if p.parts and p.parts[0].lower() in FORBIDDEN_EVIDENCE_DIRS:
        return True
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


_SNAPSHOT_UNREADABLE_PATHS_FOR_TEST: set[str] = set()
_SNAPSHOT_CHUNK_HOOK_FOR_TEST: Any | None = None


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        if osplatform.is_junction(path):
            return True
    except OSError:
        return True
    return False


def _is_link_or_junction_within_repo(repo_root: Path, target: Path) -> bool:
    if _is_link_or_junction(target):
        return True
    try:
        resolved_root = repo_root.resolve()
        curr = target.parent
        while True:
            if _is_link_or_junction(curr):
                return True
            if curr == resolved_root or curr.parent == curr:
                break
            curr = curr.parent
    except OSError:
        return True
    return False


def canonical_repo_path_key(rel_path: str | None, *, case_insensitive: bool | None = None) -> str:
    norm = normalize_path_str(rel_path)
    use_ci = osplatform.case_insensitive_paths() if case_insensitive is None else bool(case_insensitive)
    return norm.lower() if use_ci else norm


def resolve_repo_file_for_reading(repo_path: Path, rel_path: str) -> Path | None:
    norm = normalize_path_str(rel_path)
    if not norm:
        return None
    if norm.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", norm):
        return None
    parts = Path(norm).parts
    if not parts or ".." in parts:
        return None
    if is_forbidden_evidence_path(norm):
        return None
    try:
        resolved_repo = repo_path.resolve()
        unr_candidate = resolved_repo / norm
        if _is_link_or_junction_within_repo(resolved_repo, unr_candidate):
            return None
        target = unr_candidate.resolve()
        target.relative_to(resolved_repo)
        if _is_link_or_junction_within_repo(resolved_repo, target):
            return None
        if not target.is_file():
            return None
        return target
    except (OSError, ValueError):
        return None


def stream_file_sha256(
    path: Path,
    *,
    chunk_size: int = 1024 * 1024,
    _on_chunk_hook: Any | None = None,
) -> str:
    """Stream SHA-256 of any repository file without arbitrary size cutoffs and detect mid-hash modifications."""
    hook = _on_chunk_hook if _on_chunk_hook is not None else _SNAPSHOT_CHUNK_HOOK_FOR_TEST
    st1 = path.stat()
    digest = hashlib.sha256()
    bytes_read = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(max(4096, int(chunk_size)))
            if not chunk:
                break
            digest.update(chunk)
            bytes_read += len(chunk)
            if hook is not None:
                hook(path, bytes_read)
    st2 = path.stat()
    if (
        bytes_read != st1.st_size
        or st1.st_size != st2.st_size
        or st1.st_mtime_ns != st2.st_mtime_ns
    ):
        raise RuntimeError(f"File '{path}' changed while streaming SHA-256 hash.")
    return digest.hexdigest()


def assert_valid_audit_transition(current_status: str, target_status: str) -> None:
    if target_status not in ALLOWED_AUDIT_RUN_STATUSES:
        raise RuntimeError(f"Invalid target audit status: '{target_status}'")
    allowed = ALLOWED_AUDIT_STATE_TRANSITIONS.get(current_status, set())
    if target_status not in allowed:
        raise RuntimeError(
            f"Illegal audit state transition: '{current_status}' -> '{target_status}'. "
            "Primary audits must pass second-pass verification and deterministic evidence validation before review."
        )


def transition_audit_run_status(
    conn: sqlite3.Connection,
    run_id: str,
    target_status: str,
    *,
    error: str | None = None,
    reason: str | None = None,
    report_path: str | None = None,
    finished: bool = False,
    actor: str | None = None,
    jsonl_path: Path | None = None,
) -> str:
    row = conn.execute("SELECT status FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
    if not row:
        raise RuntimeError(f"Audit run '{run_id}' does not exist.")
    current_status = str(row["status"])
    assert_valid_audit_transition(current_status, target_status)

    effective_error = error if error is not None else reason
    fields = ["status = ?", "heartbeat_at = CURRENT_TIMESTAMP"]
    params: list[Any] = [target_status]
    if effective_error is not None:
        fields.append("error = ?")
        params.append(effective_error)
    if report_path is not None:
        fields.append("report_path = ?")
        params.append(report_path)
    if finished:
        fields.append("finished_at = CURRENT_TIMESTAMP")
    params.append(run_id)
    conn.execute(f"UPDATE audit_runs SET {', '.join(fields)} WHERE run_id = ?", params)
    return current_status


def compute_excerpt_sha256(text: str) -> str:
    normalized = "\n".join(" ".join(line.split()) for line in text.strip().splitlines() if line.strip())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _git_head(repo_path: Path) -> str:
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return res.stdout.strip() if res.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def compute_clean_working_tree_hash(repo_path: Path) -> str:
    """Compute working tree snapshot hash excluding `.agimaestro` / `.antigravity-audit` and secret/DB files."""
    if not repo_path.is_dir():
        return ""
    head = _git_head(repo_path)
    digest = hashlib.sha256()
    skipped_dirs = {".git", ".agimaestro", ".antigravity-audit", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv", ".worktrees"}
    resolved_repo = repo_path.resolve()
    unreadable_test = {canonical_repo_path_key(p) for p in _SNAPSHOT_UNREADABLE_PATHS_FOR_TEST if p}
    if head:
        diff = subprocess.run(
            ["git", "-C", str(repo_path), "diff", "--binary", "HEAD", "--", ".", ":(exclude).agimaestro", ":(exclude).antigravity-audit"],
            capture_output=True,
            timeout=25,
        )
        if diff.returncode == 0:
            digest.update(diff.stdout)
        untracked = subprocess.run(
            ["git", "-C", str(repo_path), "ls-files", "--others", "--exclude-standard", "-z"],
            capture_output=True,
            timeout=25,
        )
        if untracked.returncode == 0:
            for raw_name in sorted(untracked.stdout.split(b"\0")):
                if not raw_name:
                    continue
                rel_str = raw_name.decode("utf-8", errors="replace").replace("\\", "/")
                if any(part in skipped_dirs for part in Path(rel_str).parts):
                    continue
                if is_forbidden_evidence_path(rel_str):
                    continue
                unr = resolved_repo / rel_str
                if _is_link_or_junction_within_repo(resolved_repo, unr):
                    continue
                try:
                    candidate = unr.resolve()
                    candidate.relative_to(resolved_repo)
                    if candidate.is_file() and not _is_link_or_junction_within_repo(resolved_repo, candidate):
                        digest.update(rel_str.encode("utf-8"))
                        if (
                            canonical_repo_path_key(rel_str) in unreadable_test
                            or canonical_repo_path_key(str(candidate)) in unreadable_test
                        ):
                            digest.update(b"__UNREADABLE__")
                        else:
                            f_hex = stream_file_sha256(candidate)
                            digest.update(bytes.fromhex(f_hex))
                except (OSError, ValueError, RuntimeError):
                    digest.update(rel_str.encode("utf-8"))
                    digest.update(b"__UNREADABLE__")
        return digest.hexdigest()

    # Fallback deterministic directory tree hash when repo_path has no git commit (e.g. unit test fixtures)
    for root_str, dirs, files in os.walk(resolved_repo):
        for skip_dir in skipped_dirs:
            if skip_dir in dirs:
                dirs.remove(skip_dir)
        dirs[:] = [d for d in dirs if not _is_link_or_junction(Path(root_str) / d)]
        dirs.sort()
        root_p = Path(root_str)
        for fname in sorted(files):
            full = root_p / fname
            if _is_link_or_junction_within_repo(resolved_repo, full):
                continue
            try:
                rel = full.relative_to(resolved_repo).as_posix()
            except ValueError:
                continue
            if is_forbidden_evidence_path(rel):
                continue
            try:
                if full.is_file():
                    digest.update(rel.encode("utf-8"))
                    if (
                        canonical_repo_path_key(rel) in unreadable_test
                        or canonical_repo_path_key(str(full.resolve())) in unreadable_test
                    ):
                        digest.update(b"__UNREADABLE__")
                    else:
                        f_hex = stream_file_sha256(full)
                        digest.update(bytes.fromhex(f_hex))
            except (OSError, RuntimeError):
                digest.update(rel.encode("utf-8"))
                digest.update(b"__UNREADABLE__")
    return digest.hexdigest()


def collect_repo_file_hashes_with_status(
    repo_path: Path,
    candidate_paths: list[str | None] | None = None,
    *,
    _unreadable_paths_for_test: set[str] | None = None,
    _on_chunk_hook: Any | None = None,
) -> dict[str, Any]:
    """Collect streamed SHA-256 hashes of all safe source files in repo_path without size cutoffs.

    Marks `snapshot_complete=False` (fail-closed) if any repository file cannot be read or is modified mid-hash.
    """
    file_hashes: dict[str, str] = {}
    unreadable_files: list[str] = []
    if not repo_path.is_dir():
        # A repository that is gone (moved or deleted during the audit) has no hashes to compare: the snapshot is
        # incomplete, never "complete and empty", so nothing is verified against a state that cannot be read.
        return {
            "file_hashes": file_hashes,
            "snapshot_complete": False,
            "unreadable_files": [],
            "incomplete_reason": f"Repository directory is missing: {repo_path}",
        }
    resolved_repo = repo_path.resolve()
    unreadable_test = {
        canonical_repo_path_key(p)
        for p in ((_unreadable_paths_for_test or set()) | _SNAPSHOT_UNREADABLE_PATHS_FOR_TEST)
        if p
    }
    skip_dirs = (
        ".git",
        ".agimaestro",
        ".antigravity-audit",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
        ".venv",
        "venv",
        ".worktrees",
    )

    for root_str, dirs, files in os.walk(resolved_repo):
        for skip_dir in skip_dirs:
            if skip_dir in dirs:
                dirs.remove(skip_dir)
        dirs[:] = [d for d in dirs if not _is_link_or_junction(Path(root_str) / d)]
        dirs.sort()
        root_p = Path(root_str)
        for fname in sorted(files):
            full = root_p / fname
            if _is_link_or_junction_within_repo(resolved_repo, full):
                continue
            try:
                rel = full.relative_to(resolved_repo).as_posix()
            except ValueError:
                continue
            if is_forbidden_evidence_path(rel):
                continue
            if (
                canonical_repo_path_key(rel) in unreadable_test
                or canonical_repo_path_key(str(full.resolve())) in unreadable_test
            ):
                unreadable_files.append(rel)
                continue
            try:
                if full.is_file():
                    file_hashes[rel] = stream_file_sha256(full, _on_chunk_hook=_on_chunk_hook)
            except (OSError, RuntimeError):
                unreadable_files.append(rel)

    if candidate_paths:
        existing_canonical = {canonical_repo_path_key(k): k for k in file_hashes}
        for raw_rel in candidate_paths:
            if not raw_rel:
                continue
            norm = normalize_path_str(raw_rel)
            if not norm or ".." in Path(norm).parts or Path(norm).is_absolute():
                continue
            if is_forbidden_evidence_path(norm):
                continue
            if any(part.lower() in SNAPSHOT_SKIP_DIRS for part in Path(norm).parts[:-1]):
                continue  # the snapshot walk never hashes these directories
            ckey = canonical_repo_path_key(norm)
            if ckey in unreadable_test:
                unreadable_files.append(norm)
                continue
            if norm in file_hashes or ckey in existing_canonical:
                continue
            try:
                unr_target = resolved_repo / norm
                if _is_link_or_junction_within_repo(resolved_repo, unr_target):
                    continue
                target = unr_target.resolve()
                target.relative_to(resolved_repo)
                if target.is_file() and not _is_link_or_junction_within_repo(resolved_repo, target):
                    file_hashes[norm] = stream_file_sha256(target, _on_chunk_hook=_on_chunk_hook)
                    existing_canonical[ckey] = norm
            except (OSError, ValueError, RuntimeError):
                if (resolved_repo / norm).exists():
                    unreadable_files.append(norm)

    unreadable_sorted = sorted(set(unreadable_files))
    return {
        "file_hashes": file_hashes,
        "snapshot_complete": len(unreadable_sorted) == 0,
        "unreadable_files": unreadable_sorted,
        "incomplete_reason": (
            f"Unreadable or mid-hash modified repository file(s): {', '.join(unreadable_sorted)}"
            if unreadable_sorted
            else None
        ),
    }


def create_or_get_audit_snapshot(
    conn: sqlite3.Connection,
    *,
    project_key: str,
    run_id: str,
    repo_path: Path,
    candidate_paths: list[str | None] | None = None,
) -> dict[str, Any]:
    existing = conn.execute(
        "SELECT * FROM audit_snapshots WHERE run_id=?",
        (run_id,),
    ).fetchone()
    if existing:
        ex_keys = existing.keys()
        snap_complete = (
            bool(int(existing["snapshot_complete"]))
            if ("snapshot_complete" in ex_keys and existing["snapshot_complete"] is not None)
            else True
        )
        inc_reason = existing["incomplete_reason"] if "incomplete_reason" in ex_keys else None
        return {
            "snapshot_id": str(existing["snapshot_id"]),
            "run_id": str(existing["run_id"]),
            "project_key": str(existing["project_key"]),
            "repo_path": str(existing["repo_path"]),
            "base_commit_sha": str(existing["base_commit_sha"]),
            "working_tree_hash": str(existing["working_tree_hash"]),
            "file_hashes": json.loads(str(existing["file_hashes_json"] or "{}")),
            "snapshot_complete": snap_complete,
            "incomplete_reason": inc_reason,
        }

    run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
    if not run:
        raise RuntimeError(f"Audit run '{run_id}' not found.")

    live_head = _git_head(repo_path)
    base_commit_sha = live_head or str(run["base_commit"] or "UNCOMMITTED_WORKTREE")
    working_tree = compute_clean_working_tree_hash(repo_path) or str(run["working_tree_hash"] or "EMPTY_TREE")
    hash_status = collect_repo_file_hashes_with_status(repo_path, candidate_paths)
    file_hashes = hash_status["file_hashes"]
    snapshot_complete = bool(hash_status["snapshot_complete"])
    incomplete_reason = hash_status["incomplete_reason"]

    snapshot_seed = f"{project_key}|{run_id}|{base_commit_sha}|{working_tree}"
    snapshot_id = "SNAP-" + hashlib.sha256(snapshot_seed.encode("utf-8")).hexdigest()[:16]

    conn.execute(
        """INSERT INTO audit_snapshots(
            snapshot_id, run_id, project_key, repo_path,
            base_commit_sha, working_tree_hash, file_hashes_json,
            snapshot_complete, incomplete_reason
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            snapshot_id,
            run_id,
            project_key,
            str(repo_path),
            base_commit_sha,
            working_tree,
            json.dumps(file_hashes, sort_keys=True),
            1 if snapshot_complete else 0,
            incomplete_reason,
        ),
    )
    conn.execute(
        "UPDATE audit_runs SET snapshot_id=?, base_commit=?, working_tree_hash=? WHERE run_id=?",
        (snapshot_id, base_commit_sha, working_tree, run_id),
    )
    return {
        "snapshot_id": snapshot_id,
        "run_id": run_id,
        "project_key": project_key,
        "repo_path": str(repo_path),
        "base_commit_sha": base_commit_sha,
        "working_tree_hash": working_tree,
        "file_hashes": file_hashes,
        "snapshot_complete": snapshot_complete,
        "incomplete_reason": incomplete_reason,
    }


def _build_canonical_hash_index(raw_hashes: dict[str, str]) -> tuple[dict[str, tuple[str, str]], str | None]:
    """Map canonical_repo_path_key -> (original_rel_path, sha256) and detect ambiguous case collisions."""
    index: dict[str, tuple[str, str]] = {}
    for rel, sha in sorted(raw_hashes.items()):
        norm = normalize_path_str(rel)
        if not norm:
            continue
        ckey = canonical_repo_path_key(norm)
        if ckey in index:
            prev_rel, prev_sha = index[ckey]
            if prev_rel != norm and prev_sha != sha:
                return (
                    index,
                    f"Ambiguous case-insensitive path collision between '{prev_rel}' and '{norm}'.",
                )
        else:
            index[ckey] = (norm, str(sha))
    return index, None


def verify_snapshot_consistency(
    conn: sqlite3.Connection,
    *,
    repo_path: Path,
    run_id: str,
    relevant_files: list[str] | None = None,
) -> dict[str, Any]:
    """Verify HEAD commit SHA, working tree snapshot, and file hashes remain consistent with audit snapshot."""
    snap = conn.execute("SELECT * FROM audit_snapshots WHERE run_id=?", (run_id,)).fetchone()
    if not snap:
        return {
            "consistent": False,
            "code": "MISSING_SNAPSHOT",
            "reason": f"No audit snapshot exists for run '{run_id}'.",
        }

    snap_keys = snap.keys()
    snap_complete = (
        bool(int(snap["snapshot_complete"]))
        if ("snapshot_complete" in snap_keys and snap["snapshot_complete"] is not None)
        else True
    )
    if not snap_complete:
        inc_reason = (
            str(snap["incomplete_reason"])
            if ("incomplete_reason" in snap_keys and snap["incomplete_reason"])
            else "Audit snapshot was marked incomplete due to unreadable files."
        )
        return {
            "consistent": False,
            "code": "SNAPSHOT_INCOMPLETE",
            "reason": inc_reason,
        }

    expected_commit = str(snap["base_commit_sha"])
    live_head = _git_head(repo_path)
    if live_head and expected_commit not in ("", "UNCOMMITTED_WORKTREE") and live_head != expected_commit:
        return {
            "consistent": False,
            "code": "STALE_COMMIT_SHA",
            "reason": (
                f"Repository HEAD commit changed since audit snapshot "
                f"({expected_commit[:12]} -> {live_head[:12]})."
            ),
        }

    snapshot_hashes: dict[str, str] = json.loads(str(snap["file_hashes_json"] or "{}"))
    curr_status = collect_repo_file_hashes_with_status(repo_path, relevant_files)
    if not curr_status["snapshot_complete"]:
        return {
            "consistent": False,
            "code": "SNAPSHOT_INCOMPLETE",
            "reason": str(
                curr_status["incomplete_reason"]
                or "Current repository contains unreadable or mid-hash modified files."
            ),
        }
    current_hashes: dict[str, str] = curr_status["file_hashes"]

    snap_idx, snap_collision = _build_canonical_hash_index(snapshot_hashes)
    if snap_collision:
        return {
            "consistent": False,
            "code": "AMBIGUOUS_CASE_COLLISION",
            "reason": snap_collision,
        }
    curr_idx, curr_collision = _build_canonical_hash_index(current_hashes)
    if curr_collision:
        return {
            "consistent": False,
            "code": "AMBIGUOUS_CASE_COLLISION",
            "reason": curr_collision,
        }

    relevant_ckeys = {
        canonical_repo_path_key(rel)
        for rel in (relevant_files or [])
        if rel and normalize_path_str(rel)
    }
    ckeys_to_check = relevant_ckeys | set(snap_idx.keys()) | set(curr_idx.keys())
    for ckey in sorted(ckeys_to_check):
        if not ckey:
            continue
        if ckey in snap_idx:
            snap_rel, snap_sha = snap_idx[ckey]
            curr_entry = curr_idx.get(ckey)
            if curr_entry is None:
                return {
                    "consistent": False,
                    "code": "STALE_FILE_DELETED",
                    "reason": f"File '{snap_rel}' present in audit snapshot was deleted or moved.",
                }
            curr_rel, curr_sha = curr_entry
            if curr_sha != snap_sha:
                return {
                    "consistent": False,
                    "code": "STALE_FILE_MODIFIED",
                    "reason": (
                        f"File '{snap_rel}' modified since primary audit snapshot "
                        f"({snap_sha[:10]} != {curr_sha[:10]})."
                    ),
                }
        elif ckey in curr_idx:
            curr_rel, _ = curr_idx[ckey]
            return {
                "consistent": False,
                "code": "STALE_UNTRACKED_FILE_ADDED",
                "reason": f"New or untracked file '{curr_rel}' was added since primary audit snapshot.",
            }

    expected_wt_hash = str(snap["working_tree_hash"] or "")
    if len(expected_wt_hash) == 64:
        live_wt_hash = compute_clean_working_tree_hash(repo_path)
        if live_wt_hash and live_wt_hash != expected_wt_hash:
            return {
                "consistent": False,
                "code": "STALE_WORKING_TREE_HASH",
                "reason": (
                    f"Repository working tree hash changed since audit snapshot "
                    f"({expected_wt_hash[:12]} -> {live_wt_hash[:12]})."
                ),
            }

    return {
        "consistent": True,
        "code": "OK",
        "reason": "Repository HEAD and snapshot file hashes match audit snapshot.",
        "snapshot_id": str(snap["snapshot_id"]),
        "base_commit_sha": expected_commit,
    }


def validate_raw_evidence_location(file_path: Any, line_start: Any, line_end: Any) -> tuple[bool, str, str]:
    """Validate path safety and line bounds on raw input before touching filesystem."""
    if not isinstance(file_path, str) or not file_path.strip():
        return False, "MISSING_FILE_PATH", "Evidence file_path must be a non-empty relative path."
    raw = file_path.strip()
    if raw.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", raw):
        return False, "ABSOLUTE_PATH_FORBIDDEN", f"Evidence file_path must be relative, got '{raw}'."
    norm = raw.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    parts = Path(norm).parts
    if not parts or ".." in parts:
        return False, "PATH_TRAVERSAL_FORBIDDEN", f"Path traversal is forbidden in evidence file_path: '{raw}'."
    if is_forbidden_evidence_path(norm):
        return False, "FORBIDDEN_SECRET_PATH", f"Forbidden secret, key, or database file in evidence: '{norm}'."
    if line_start is None or not isinstance(line_start, int) or isinstance(line_start, bool) or line_start < 1:
        return False, "INVALID_LINE_START", f"Invalid line_start: {line_start}"
    if line_end is None or not isinstance(line_end, int) or isinstance(line_end, bool) or line_end < 1:
        return False, "INVALID_LINE_END", f"Invalid line_end: {line_end}"
    if line_end < line_start:
        return False, "INVALID_LINE_RANGE", f"line_end ({line_end}) < line_start ({line_start})."
    return True, "OK", norm


SUPPORTED_C_FAMILY_EXTS = {
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".go",
    ".java",
    ".c",
    ".cpp",
    ".cc",
    ".cxx",
    ".h",
    ".hpp",
    ".cs",
    ".rs",
}
SUPPORTED_HASH_FAMILY_EXTS = {
    ".ps1",
    ".sh",
    ".bash",
    ".zsh",
    ".rb",
    ".yaml",
    ".yml",
    ".toml",
}


# Evidence-quality bounds for the gate (real verifier output: spans <= 44 lines, excerpts >= 400 chars).
MAX_EVIDENCE_LINE_SPAN = 200
MIN_EVIDENCE_EXCERPT_CHARS = 12


class UnverifiableEvidenceError(RuntimeError):
    """Raised when evidence syntax is ambiguous, malformed, or cannot be deterministically validated."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


_YAML_BLOCK_HEADER_RE = re.compile(r"(?:^|[:\-]\s*|\s)[|>][-+0-9]*\s*(?:#.*)?$")


def _neutralize_yaml_block_scalars(text: str) -> str:
    """Blank out quote and '#' characters inside YAML block scalars (``key: |`` / ``key: >``): their content is
    literal text (often a shell script), not YAML strings or comments. Line structure is preserved."""
    lines = text.split("\n")
    block_indent: int | None = None
    for idx, line in enumerate(lines):
        indent = len(line) - len(line.lstrip(" "))
        if block_indent is not None:
            if not line.strip() or indent > block_indent:
                lines[idx] = line.replace("'", " ").replace('"', " ").replace("#", " ")
                continue
            block_indent = None
        if line.lstrip().startswith("#"):
            continue  # a comment such as "# example: |" is not a block-scalar header
        code = line.split(" #", 1)[0].rstrip()
        if _YAML_BLOCK_HEADER_RE.search(code) and (":" in code or code.lstrip().startswith("-")):
            block_indent = indent
    return "\n".join(lines)


def _strip_comments_and_strings_per_line(file_text: str, ext: str) -> list[str]:
    """Lexically strip comments and string literals while preserving exact line numbers."""
    text = file_text.replace("\r\n", "\n").replace("\r", "\n")
    if ext in (".yaml", ".yml"):
        text = _neutralize_yaml_block_scalars(text)
    n = len(text)
    i = 0
    out: list[str] = []
    state = "CODE"
    is_c = ext in SUPPORTED_C_FAMILY_EXTS
    is_hash = ext in SUPPORTED_HASH_FAMILY_EXTS
    supports_backtick_str = ext in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go"}
    supports_regex_literal = ext in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
    is_shell = ext in {".sh", ".bash", ".zsh"}
    is_yaml = ext in {".yaml", ".yml"}
    is_toml = ext == ".toml"
    at_line_start = True
    # Code characters seen so far on the current line (decides regex-vs-division and YAML/TOML value position).
    line_code: list[str] = []
    end_marker = ""  # terminator of the current raw/verbatim/triple-quoted string

    def _prev_sig() -> str:
        for ch in reversed(line_code):
            if not ch.isspace():
                return ch
        return ""

    def _regex_allowed() -> bool:
        if "".join(line_code).rstrip().endswith(("++", "--")):
            return False  # i++ / x: division
        prev = _prev_sig()
        if prev == "" or prev in "(,=:[!&|?{};+-*%<>~^":
            return True
        tail = "".join(line_code).rstrip()
        m = re.search(r"([A-Za-z_$][\w$]*)$", tail)
        return bool(m and m.group(1) in {"return", "typeof", "case", "delete", "void", "throw", "in", "of", "yield", "await"})

    def _quote_starts_string() -> bool:
        # YAML/TOML: a quote starts a string only in key/value position or at the start of a word, so the
        # apostrophe in "it's" is text while `echo "x"` still quotes.
        if not (is_yaml or is_toml):
            return True
        if _prev_sig() in ("", ":", "-", "[", "{", ",", "=", "?"):
            return True
        return bool(line_code) and line_code[-1] in " \t"

    while i < n:
        c = text[i]
        if state == "CODE":
            if c == "\n":
                out.append("\n")
                at_line_start = True
                line_code.clear()
                i += 1
                continue
            if is_c:
                at_line_start = False
                if ext == ".cs" and (text[i : i + 2] == '@"' or text[i : i + 3] in ('$@"', '@$"')):
                    prefix = 2 if text[i] == "@" and text[i + 1] == '"' else 3
                    out.append(" " * prefix)
                    state = "VERBATIM_STR"
                    i += prefix
                    continue
                if ext == ".cs" and text[i : i + 3] == '"""':
                    out.append("   ")
                    state = "RAW_STR"
                    end_marker = '"""'
                    i += 3
                    continue
                if ext == ".rs" and c in "rb" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
                    m_raw = re.match(r"b?r(#*)\"", text[i:])
                    if m_raw:
                        out.append(" " * len(m_raw.group(0)))
                        state = "RAW_STR"
                        end_marker = '"' + m_raw.group(1)
                        i += len(m_raw.group(0))
                        continue
                if text[i : i + 2] == "//":
                    state = "LINE_COMMENT"
                    i += 2
                    continue
                if text[i : i + 2] == "/*":
                    out.append(" ")
                    state = "BLOCK_COMMENT"
                    i += 2
                    continue
                if c == "/" and supports_regex_literal and _regex_allowed():
                    j = i + 1
                    in_class = False
                    closed = False
                    while j < n and text[j] != "\n":
                        ch = text[j]
                        if ch == "\\":
                            j += 2
                            continue
                        if ch == "[":
                            in_class = True
                        elif ch == "]":
                            in_class = False
                        elif ch == "/" and not in_class:
                            closed = True
                            break
                        j += 1
                    if closed and j > i + 1:
                        out.append(" " * (j + 1 - i))
                        line_code.append("x")  # a regex literal is an operand
                        i = j + 1
                        continue
                if c == '"':
                    out.append(" ")
                    state = "DOUBLE_STR"
                    i += 1
                    continue
                if c == "'":
                    if ext == ".rs":
                        # Rust char literal ('x' or '\n') vs lifetime ('a)
                        is_char_lit = (
                            (i + 2 < n and text[i + 1] != "\\" and text[i + 2] == "'")
                            or (i + 3 < n and text[i + 1] == "\\" and text[i + 3] == "'")
                        )
                        if not is_char_lit:
                            out.append(c)
                            i += 1
                            continue
                    out.append(" ")
                    state = "SINGLE_STR"
                    i += 1
                    continue
                if c == "`" and supports_backtick_str:
                    out.append(" ")
                    state = "BACKTICK_STR"
                    i += 1
                    continue
            elif is_hash:
                if ext == ".ps1":
                    # Check for PowerShell here-string opening: @' or @" at end of line
                    if text[i : i + 2] in ("@'", '@"'):
                        marker = text[i : i + 2]
                        # Look ahead for rest of line
                        eol = text.find("\n", i + 2)
                        line_after = text[i + 2 :] if eol == -1 else text[i + 2 : eol]
                        if line_after.strip() == "":
                            if eol == -1:
                                raise UnverifiableEvidenceError(
                                    "UNVERIFIABLE_EVIDENCE",
                                    f"PowerShell here-string header '{marker}' unclosed at end of file.",
                                )
                            # Replace header and trailing horizontal whitespace up to eol with spaces, preserve newline
                            header_len = eol - i
                            out.append(" " * header_len)
                            out.append("\n")
                            state = "PS_SINGLE_HERE_STR" if marker == "@'" else "PS_DOUBLE_HERE_STR"
                            at_line_start = True
                            i = eol + 1
                            continue
                        else:
                            raise UnverifiableEvidenceError(
                                "UNVERIFIABLE_EVIDENCE",
                                f"PowerShell here-string header '{marker}' followed by invalid characters on same line.",
                            )
                    if text[i : i + 2] == "<#":
                        out.append(" ")
                        state = "PS_BLOCK_COMMENT"
                        i += 2
                        at_line_start = False
                        continue
                if c == "#":
                    # Shell and YAML: '#' starts a comment only at the start of a word (`${#x}`, `a#b` are code).
                    prev_char = text[i - 1] if i > 0 else "\n"
                    if not (is_shell or is_yaml) or prev_char in " \t\n" or (is_shell and prev_char == ";"):
                        state = "LINE_COMMENT"
                        i += 1
                        at_line_start = False
                        continue
                if is_toml and text[i : i + 3] in ("'''", '"""') and _quote_starts_string():
                    out.append("   ")
                    state = "RAW_STR"
                    end_marker = text[i : i + 3]
                    i += 3
                    at_line_start = False
                    continue
                if c == '"' and _quote_starts_string():
                    out.append(" ")
                    state = "DOUBLE_STR"
                    i += 1
                    at_line_start = False
                    continue
                if c == "'" and _quote_starts_string():
                    out.append(" ")
                    state = "SINGLE_STR"
                    i += 1
                    at_line_start = False
                    continue
            out.append(c)
            line_code.append(c)
            at_line_start = False
            i += 1
        elif state == "LINE_COMMENT":
            if c == "\n":
                out.append("\n")
                state = "CODE"
                at_line_start = True
            i += 1
        elif state == "BLOCK_COMMENT":
            if text[i : i + 2] == "*/":
                out.append(" ")
                state = "CODE"
                i += 2
                continue
            if c == "\n":
                out.append("\n")
            i += 1
        elif state == "PS_BLOCK_COMMENT":
            if text[i : i + 2] == "#>":
                out.append(" ")
                state = "CODE"
                i += 2
                continue
            if c == "\n":
                out.append("\n")
            i += 1
        elif state == "PS_SINGLE_HERE_STR":
            if at_line_start:
                if text[i : i + 2] == "'@":
                    out.append("  ")
                    i += 2
                    state = "CODE"
                    at_line_start = False
                    continue
                # Check for invalid indented terminator
                cur_eol = text.find("\n", i)
                line_content = text[i:] if cur_eol == -1 else text[i:cur_eol]
                stripped_line = line_content.lstrip(" \t")
                if stripped_line.startswith("'@") and line_content.startswith((" ", "\t")):
                    raise UnverifiableEvidenceError(
                        "UNVERIFIABLE_EVIDENCE",
                        "PowerShell here-string closing marker cannot be preceded by whitespace.",
                    )
                at_line_start = False
            if c == "\n":
                out.append("\n")
                at_line_start = True
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "PS_DOUBLE_HERE_STR":
            if at_line_start:
                if text[i : i + 2] == '"@':
                    out.append("  ")
                    i += 2
                    state = "CODE"
                    at_line_start = False
                    continue
                cur_eol = text.find("\n", i)
                line_content = text[i:] if cur_eol == -1 else text[i:cur_eol]
                stripped_line = line_content.lstrip(" \t")
                if stripped_line.startswith('"@') and line_content.startswith((" ", "\t")):
                    raise UnverifiableEvidenceError(
                        "UNVERIFIABLE_EVIDENCE",
                        "PowerShell here-string closing marker cannot be preceded by whitespace.",
                    )
                at_line_start = False
            if c == "\n":
                out.append("\n")
                at_line_start = True
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "DOUBLE_STR":
            esc = "`" if ext == ".ps1" else "\\"
            if c == esc and i + 1 < n:
                if text[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if c == '"':
                out.append(" ")
                line_code.append("x")
                state = "CODE"
                i += 1
                continue
            if c == "\n":
                out.append("\n")
            i += 1
        elif state == "SINGLE_STR":
            # Shell and TOML single-quoted strings are literal (no escapes); PowerShell and YAML double the quote.
            backslash_escapes = not (ext == ".ps1" or is_shell or is_toml or is_yaml)
            if backslash_escapes and c == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if c == "'":
                if (ext == ".ps1" or is_yaml) and i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                out.append(" ")
                line_code.append("x")
                state = "CODE"
                i += 1
                continue
            if c == "\n":
                out.append("\n")
            i += 1
        elif state == "VERBATIM_STR":
            # C# @"...": backslashes are literal, "" is an escaped quote.
            if c == '"':
                if i + 1 < n and text[i + 1] == '"':
                    i += 2
                    continue
                out.append(" ")
                line_code.append("x")
                state = "CODE"
                i += 1
                continue
            if c == "\n":
                out.append("\n")
            i += 1
        elif state == "RAW_STR":
            if end_marker == '"""' and is_toml and c == "\\" and i + 1 < n:
                # TOML multi-line *basic* strings support escapes (\" does not close the string)
                if text[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if text.startswith(end_marker, i):
                out.append(" " * len(end_marker))
                line_code.append("x")
                state = "CODE"
                i += len(end_marker)
                continue
            if c == "\n":
                out.append("\n")
            i += 1
        elif state == "BACKTICK_STR":
            if ext != ".go" and c == "\\" and i + 1 < n:
                if text[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if c == "`":
                out.append(" ")
                line_code.append("x")
                state = "CODE"
                i += 1
                continue
            if c == "\n":
                out.append("\n")
            i += 1

    if state in ("PS_SINGLE_HERE_STR", "PS_DOUBLE_HERE_STR"):
        raise UnverifiableEvidenceError(
            "UNVERIFIABLE_EVIDENCE",
            f"PowerShell here-string was not closed before end of file ({state}).",
        )
    if state in ("DOUBLE_STR", "SINGLE_STR", "BACKTICK_STR", "BLOCK_COMMENT", "PS_BLOCK_COMMENT", "VERBATIM_STR", "RAW_STR"):
        raise UnverifiableEvidenceError(
            "UNVERIFIABLE_EVIDENCE",
            f"File contains unclosed string or block comment ({state}).",
        )

    return "".join(out).split("\n")


def validate_single_finding_evidence(
    *,
    repo_path: Path,
    snapshot_info: dict[str, Any],
    candidate: dict[str, Any],
    source_evidence: dict[str, Any] | None = None,
    reviewed_file_hashes: dict[str, str] | None = None,
    _allow_candidate_excerpt_fallback: bool = False,
) -> dict[str, Any]:
    """Phase 4 Deterministic Evidence Verification Gate.

    Validates all 10 structural evidence guarantees:
    1. Relative repository path.
    2. No path traversal.
    3. Resolved path remains inside the repository (and is not a symlink/secret).
    4. File exists.
    5. File hash matches the audit snapshot.
    6. Line range is valid.
    7. Line range points to actual source content.
    8. Evidence excerpt hash matches and non-empty quoted excerpt exists in source.
    9. Symbol or function reference is structurally plausible and present in executable code.
    10. HEAD SHA and relevant working-tree snapshot remain consistent and complete.
    """
    if snapshot_info.get("snapshot_complete") is False:
        return {
            "passed": False,
            "status": "STALE",
            "code": "SNAPSHOT_INCOMPLETE",
            "reason": str(
                snapshot_info.get("incomplete_reason")
                or "Audit snapshot is incomplete due to unreadable repository files."
            ),
            "fabricated_reference": False,
            "stale": True,
        }

    ev = source_evidence or {}
    raw_path = ev.get("file_path") if ev.get("file_path") is not None else candidate.get("file_path")
    line_start = ev.get("line_start") if ev.get("line_start") is not None else candidate.get("line_start")
    line_end = ev.get("line_end") if ev.get("line_end") is not None else candidate.get("line_end")
    symbol = effective_evidence_symbol(ev, candidate)

    ok_loc, code_loc, norm_or_msg = validate_raw_evidence_location(raw_path, line_start, line_end)
    if not ok_loc:
        status = "FABRICATED_REFERENCE" if code_loc in ("MISSING_FILE_PATH", "INVALID_LINE_START", "INVALID_LINE_END", "INVALID_LINE_RANGE") else "FAILED"
        return {
            "passed": False,
            "status": status,
            "code": code_loc,
            "reason": norm_or_msg,
            "fabricated_reference": status == "FABRICATED_REFERENCE",
            "stale": False,
        }
    norm_path = norm_or_msg

    try:
        resolved_repo = repo_path.resolve()
        unr_target = resolved_repo / norm_path
        if _is_link_or_junction_within_repo(resolved_repo, unr_target):
            return {
                "passed": False,
                "status": "FAILED",
                "code": "SYMLINK_FORBIDDEN",
                "reason": f"Evidence target '{norm_path}' traverses or points to a symlink or junction.",
                "fabricated_reference": False,
                "stale": False,
            }
        target = unr_target.resolve()
        target.relative_to(resolved_repo)
    except (OSError, ValueError):
        return {
            "passed": False,
            "status": "FAILED",
            "code": "PATH_OUTSIDE_REPO",
            "reason": f"Resolved path '{norm_path}' escapes repository root.",
            "fabricated_reference": False,
            "stale": False,
        }

    if _is_link_or_junction_within_repo(resolved_repo, target):
        return {
            "passed": False,
            "status": "FAILED",
            "code": "SYMLINK_FORBIDDEN",
            "reason": f"Evidence target '{norm_path}' is a symlink or junction.",
            "fabricated_reference": False,
            "stale": False,
        }

    snap_hashes: dict[str, str] = snapshot_info.get("file_hashes", {})
    snap_idx, snap_collision = _build_canonical_hash_index(snap_hashes)
    if snap_collision:
        return {
            "passed": False,
            "status": "INVALID",
            "code": "AMBIGUOUS_CASE_COLLISION",
            "reason": snap_collision,
            "fabricated_reference": False,
            "stale": False,
        }
    norm_ckey = canonical_repo_path_key(norm_path)

    if not target.is_file():
        if norm_path in snap_hashes or norm_ckey in snap_idx:
            return {
                "passed": False,
                "status": "STALE",
                "code": "STALE_FILE_MISSING",
                "reason": f"File '{norm_path}' existed at snapshot time but no longer exists.",
                "fabricated_reference": False,
                "stale": True,
            }
        return {
            "passed": False,
            "status": "FABRICATED_REFERENCE",
            "code": "FILE_NOT_FOUND",
            "reason": f"Referenced file '{norm_path}' does not exist in repository.",
            "fabricated_reference": True,
            "stale": False,
        }

    try:
        current_file_sha256 = stream_file_sha256(target)
        raw_bytes = target.read_bytes()
    except (OSError, RuntimeError) as read_exc:
        return {
            "passed": False,
            "status": "STALE",
            "code": "UNREADABLE_SOURCE_FILE",
            "reason": f"Failed to read or stream-hash '{norm_path}': {read_exc}",
            "fabricated_reference": False,
            "stale": True,
        }

    snap_entry = snap_idx.get(norm_ckey)
    expected_file_sha256 = (
        snap_hashes.get(norm_path)
        or (snap_entry[1] if snap_entry else None)
        or candidate.get("file_sha256")
    )

    if expected_file_sha256 and current_file_sha256 != expected_file_sha256:
        return {
            "passed": False,
            "status": "STALE",
            "code": "STALE_FILE_HASH",
            "reason": (
                f"File '{norm_path}' changed between snapshot and verification "
                f"({expected_file_sha256[:10]} != {current_file_sha256[:10]})."
            ),
            "fabricated_reference": False,
            "stale": True,
        }

    if ev.get("file_sha256") and str(ev["file_sha256"]).strip() != current_file_sha256:
        return {
            "passed": False,
            "status": "FAILED",
            "code": "MISMATCHED_EVIDENCE_FILE_SHA256",
            "reason": f"Verifier file_sha256 for '{norm_path}' does not match snapshot file hash.",
            "fabricated_reference": True,
            "stale": False,
        }

    if reviewed_file_hashes:
        rev_idx, rev_collision = _build_canonical_hash_index(
            {str(k): str(v) for k, v in reviewed_file_hashes.items() if k is not None and v is not None}
        )
        if rev_collision:
            return {
                "passed": False,
                "status": "INVALID",
                "code": "AMBIGUOUS_CASE_COLLISION",
                "reason": rev_collision,
                "fabricated_reference": False,
                "stale": False,
            }
        rev_expected = reviewed_file_hashes.get(norm_path) or (rev_idx[norm_ckey][1] if norm_ckey in rev_idx else None)
        if rev_expected is not None and str(rev_expected).strip() != current_file_sha256:
            return {
                "passed": False,
                "status": "FAILED",
                "code": "MISMATCHED_REVIEWED_FILE_HASH",
                "reason": f"reviewed_file_hashes['{norm_path}'] does not match snapshot file hash.",
                "fabricated_reference": True,
                "stale": False,
            }

    file_text = raw_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    lines = file_text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    total_lines = len(lines)

    if int(line_start) > total_lines or int(line_end) > total_lines:
        return {
            "passed": False,
            "status": "FABRICATED_REFERENCE",
            "code": "LINE_RANGE_OUT_OF_BOUNDS",
            "reason": (
                f"Line range {line_start}..{line_end} exceeds total lines ({total_lines}) in '{norm_path}'."
            ),
            "fabricated_reference": True,
            "stale": False,
        }

    excerpt_lines = lines[int(line_start) - 1 : int(line_end)]
    excerpt_text = "\n".join(excerpt_lines)
    if not excerpt_text.strip():
        return {
            "passed": False,
            "status": "FAILED",
            "code": "EMPTY_SOURCE_LINE_RANGE",
            "reason": f"Line range {line_start}..{line_end} in '{norm_path}' contains only whitespace.",
            "fabricated_reference": True,
            "stale": False,
        }

    actual_excerpt_sha256 = compute_excerpt_sha256(excerpt_text)

    # Check candidate snapshot excerpt hash if line range is unchanged
    cand_line_start = candidate.get("line_start")
    cand_line_end = candidate.get("line_end")
    cand_ev_sha = candidate.get("evidence_sha256")
    if (
        cand_ev_sha
        and cand_line_start == line_start
        and cand_line_end == line_end
        and canonical_repo_path_key(candidate.get("file_path")) == norm_ckey
    ):
        if cand_ev_sha != actual_excerpt_sha256:
            return {
                "passed": False,
                "status": "STALE",
                "code": "EXCERPT_HASH_DRIFT",
                "reason": f"Source excerpt hash at {norm_path}:{line_start}-{line_end} drifted from snapshot.",
                "fabricated_reference": False,
                "stale": True,
            }

    # CRIT-03: Require non-empty evidence excerpt in source_evidence (never accept hash-only evidence or JSON fallback flags)
    raw_ev_excerpt = ev.get("excerpt") if "excerpt" in ev else ev.get("evidence_excerpt")
    if not _allow_candidate_excerpt_fallback:
        if not isinstance(raw_ev_excerpt, str) or not raw_ev_excerpt.strip():
            return {
                "passed": False,
                "status": "INVALID",
                "code": "MISSING_EVIDENCE_EXCERPT",
                "reason": "Confirmed finding requires a non-empty excerpt in source_evidence (hash-only evidence without excerpt text is forbidden).",
                "fabricated_reference": True,
                "stale": False,
            }
        effective_excerpt = raw_ev_excerpt.replace("\r\n", "\n").replace("\r", "\n")
    else:
        if isinstance(raw_ev_excerpt, str) and raw_ev_excerpt.strip():
            effective_excerpt = raw_ev_excerpt.replace("\r\n", "\n").replace("\r", "\n")
        else:
            cand_ev = candidate.get("evidence")
            effective_excerpt = str(cand_ev).replace("\r\n", "\n").replace("\r", "\n") if isinstance(cand_ev, str) else ""

    # If verifier supplied an explicit excerpt_sha256 / evidence_sha256, verify it matches actual source excerpt hash
    supplied_excerpt_sha = ev.get("excerpt_sha256") or ev.get("evidence_sha256")
    if supplied_excerpt_sha:
        clean_supplied_sha = str(supplied_excerpt_sha).strip()
        effective_excerpt_sha = compute_excerpt_sha256(effective_excerpt) if effective_excerpt.strip() else ""
        if clean_supplied_sha not in (actual_excerpt_sha256, effective_excerpt_sha):
            return {
                "passed": False,
                "status": "FABRICATED_REFERENCE",
                "code": "MISMATCHED_EXCERPT_SHA256",
                "reason": (
                    f"Supplied excerpt_sha256 does not match actual source lines at "
                    f"{norm_path}:{line_start}-{line_end}."
                ),
                "fabricated_reference": True,
                "stale": False,
            }

    if (not _allow_candidate_excerpt_fallback) or (("excerpt" in ev or "evidence_excerpt" in ev) and effective_excerpt.strip()):
        norm_supplied = " ".join(effective_excerpt.strip().split())
        norm_window = " ".join(excerpt_text.split())
        if int(line_end) - int(line_start) + 1 > MAX_EVIDENCE_LINE_SPAN:
            return {
                "passed": False,
                "status": "INVALID",
                "code": "EVIDENCE_RANGE_TOO_WIDE",
                "reason": (
                    f"Line range {line_start}..{line_end} spans more than {MAX_EVIDENCE_LINE_SPAN} lines; "
                    "cite the specific lines that show the defect."
                ),
                "fabricated_reference": False,
                "stale": False,
            }
        window_lines = [" ".join(ln.split()) for ln in excerpt_text.split(chr(10))]
        quotes_full_line = any(len(wl) >= 3 and wl in norm_supplied for wl in window_lines)
        if (
            norm_supplied
            and len(norm_supplied) < min(len(norm_window), MIN_EVIDENCE_EXCERPT_CHARS)
            and not quotes_full_line
        ):
            # A trivial token ("return") is contained in almost any range and proves nothing; a short quote must
            # at least be a complete source line.
            return {
                "passed": False,
                "status": "INVALID",
                "code": "EXCERPT_TOO_SHORT",
                "reason": (
                    f"Quoted excerpt is shorter than {MIN_EVIDENCE_EXCERPT_CHARS} characters; quote the source "
                    f"lines at {norm_path}:{line_start}-{line_end} that show the defect."
                ),
                "fabricated_reference": False,
                "stale": False,
            }
        if not norm_supplied or norm_supplied not in norm_window:
            return {
                "passed": False,
                "status": "FABRICATED_REFERENCE",
                "code": "FABRICATED_CODE_EXCERPT",
                "reason": (
                    f"Quoted excerpt in source_evidence was not found within line range "
                    f"{line_start}..{line_end} of '{norm_path}'."
                ),
                "fabricated_reference": True,
                "stale": False,
            }

    # Check symbol plausibility and scoped AST/code presence in line_start..line_end when symbol is specified
    if symbol is not None and str(symbol).strip():
        sym_clean = str(symbol).strip()
        if not SYMBOL_PATTERN.match(sym_clean):
            return {
                "passed": False,
                "status": "FABRICATED_REFERENCE",
                "code": "MALFORMED_SYMBOL",
                "reason": f"Symbol '{sym_clean}' is not a valid structural identifier.",
                "fabricated_reference": True,
                "stale": False,
            }
        sym_ok, sym_code, sym_reason = _verify_symbol_in_range(
            file_text=file_text,
            lines=lines,
            norm_path=norm_path,
            sym_clean=sym_clean,
            line_start=int(line_start),
            line_end=int(line_end),
        )
        if not sym_ok:
            if sym_code.startswith("UNVERIFIABLE_"):
                return {
                    "passed": False,
                    "status": "UNVERIFIABLE",
                    "code": sym_code,
                    "reason": sym_reason,
                    "fabricated_reference": False,
                    "stale": False,
                }
            return {
                "passed": False,
                "status": "FABRICATED_REFERENCE",
                "code": sym_code,
                "reason": sym_reason,
                "fabricated_reference": True,
                "stale": False,
            }

    return {
        "passed": True,
        "status": "PASSED",
        "code": "OK",
        "reason": "All 10 deterministic source evidence checks passed.",
        "fabricated_reference": False,
        "stale": False,
        "metadata": {
            "file_path": norm_path,
            "line_start": int(line_start),
            "line_end": int(line_end),
            "symbol": str(symbol).strip() if symbol else None,
            "file_sha256": current_file_sha256,
            "evidence_sha256": actual_excerpt_sha256,
            "snapshot_id": str(snapshot_info["snapshot_id"]),
            "base_commit_sha": str(snapshot_info["base_commit_sha"]),
        },
    }


def _verify_symbol_in_range(
    *,
    file_text: str,
    lines: list[str],
    norm_path: str,
    sym_clean: str,
    line_start: int,
    line_end: int,
) -> tuple[bool, str, str]:
    leaf_symbol = [p for p in re.split(r"[.:<>-]+", sym_clean) if p][-1]
    token_re = re.compile(rf"\b{re.escape(leaf_symbol)}\b")
    ext = Path(norm_path).suffix.lower()

    if ext == ".py":
        try:
            tree = ast.parse(file_text)
        except SyntaxError as syn_exc:
            return (
                False,
                "UNVERIFIABLE_PYTHON_SYNTAX",
                f"Python file '{norm_path}' has a syntax error ({syn_exc.msg}) and cannot be AST-validated for symbol '{sym_clean}'.",
            )
        found_in_ast_anywhere = False
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.name == leaf_symbol:
                    found_in_ast_anywhere = True
                    n_start = int(getattr(node, "lineno", line_start))
                    n_end = int(getattr(node, "end_lineno", None) or n_start)
                    if n_start <= line_end and n_end >= line_start:
                        return True, "OK", ""
            elif isinstance(node, ast.Name) and node.id == leaf_symbol:
                found_in_ast_anywhere = True
                n_line = int(getattr(node, "lineno", 0))
                if line_start <= n_line <= line_end:
                    return True, "OK", ""
            elif isinstance(node, ast.Attribute) and node.attr == leaf_symbol:
                found_in_ast_anywhere = True
                n_line = int(getattr(node, "lineno", 0))
                if line_start <= n_line <= line_end:
                    return True, "OK", ""
            elif isinstance(node, ast.arg) and node.arg == leaf_symbol:
                found_in_ast_anywhere = True
                n_line = int(getattr(node, "lineno", 0))
                if line_start <= n_line <= line_end:
                    return True, "OK", ""
            elif isinstance(node, ast.alias) and (node.name == leaf_symbol or node.asname == leaf_symbol):
                found_in_ast_anywhere = True
                n_line = int(getattr(node, "lineno", 0))
                if line_start <= n_line <= line_end:
                    return True, "OK", ""
        if found_in_ast_anywhere:
            return (
                False,
                "SYMBOL_OUTSIDE_LINE_RANGE",
                f"Referenced symbol '{sym_clean}' exists in '{norm_path}' but does not overlap line range {line_start}..{line_end}.",
            )
        return (
            False,
            "SYMBOL_NOT_FOUND_IN_FILE",
            f"Referenced symbol '{sym_clean}' was not found as a code symbol in '{norm_path}'.",
        )

    if ext not in SUPPORTED_C_FAMILY_EXTS and ext not in SUPPORTED_HASH_FAMILY_EXTS:
        return (
            False,
            "UNVERIFIABLE_SYMBOL_UNSUPPORTED_LANGUAGE",
            (
                f"Symbol validation for extension '{ext or '<none>'}' in '{norm_path}' is unsupported; "
                f"cannot deterministically verify symbol '{sym_clean}'."
            ),
        )

    try:
        stripped_lines = _strip_comments_and_strings_per_line(file_text, ext)
    except UnverifiableEvidenceError as uee:
        return (
            False,
            uee.code,
            f"Evidence in '{norm_path}' cannot be deterministically verified: {uee.message}",
        )
    while len(stripped_lines) < len(lines):
        stripped_lines.append("")

    code_lines_in_window = [stripped_lines[idx] for idx in range(line_start - 1, line_end)]
    if any(token_re.search(cl) for cl in code_lines_in_window):
        return True, "OK", ""

    # Check if an enclosing function/class/type definition above line_start spans line_start..line_end
    leaf = re.escape(leaf_symbol)
    def_patterns = [
        # keyword definitions: function f / func f / fn f / def f / class C / struct S / interface I / impl T
        re.compile(rf"\b(?:function|func|fn|def|class|struct|interface|impl|enum|trait|record)\s+{leaf}\b"),
        # Go receiver methods: func (s *Server) Handle(
        re.compile(rf"\bfunc\s*\([^)]*\)\s*{leaf}\s*\("),
        # JS/TS function values: const f = (...) => / const f = async function / f: function
        re.compile(rf"\b(?:const|let|var)\s+{leaf}\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[\w$]+\s*=>)"),
        re.compile(rf"(?:^|[\s,{{]){leaf}\s*:\s*(?:async\s*)?function\b"),
        # Method signatures (Java/C#/C++/JS/TS classes): [modifiers/return type] Name(params) [{] -- not a call statement
        re.compile(rf"^\s*(?!(?:return|await|new|throw|yield|else|case|typeof|delete)\b)(?:[\w<>\[\],.?*&:]+\s+)+{leaf}\s*(?:<[^>]*>)?\s*\([^;]*$"),
        # Type-less methods (JS/TS classes, object shorthand): name(params) { -- the body brace is required
        re.compile(rf"^\s*(?:(?:async|static|get|set|public|private|protected|override)\s+|\*\s*)*{leaf}\s*(?:<[^>]*>)?\s*\([^;]*\)[^;{{]*\{{"),
    ]

    def _is_definition(code_line: str) -> bool:
        return any(rx.search(code_line) for rx in def_patterns)

    for idx in range(line_start - 1, -1, -1):
        code_part = stripped_lines[idx]
        if _is_definition(code_part):
            if ext in SUPPORTED_C_FAMILY_EXTS or ext == ".ps1":
                brace_depth = 0
                saw_open = False
                closed_before_target = False
                for inner_idx in range(idx, line_start):
                    for ch in stripped_lines[inner_idx]:
                        if ch == "{":
                            brace_depth += 1
                            saw_open = True
                        elif ch == "}":
                            brace_depth -= 1
                    if saw_open and brace_depth <= 0 and inner_idx < line_start - 1:
                        closed_before_target = True
                        break
                if saw_open and not closed_before_target and brace_depth > 0:
                    return True, "OK", ""
            else:
                def_indent = len(lines[idx]) - len(lines[idx].lstrip())
                encloses = True
                for inner_idx in range(idx + 1, line_start):
                    stripped_inner = stripped_lines[inner_idx].strip()
                    if not stripped_inner:
                        continue
                    inner_indent = len(lines[inner_idx]) - len(lines[inner_idx].lstrip())
                    if inner_indent <= def_indent:
                        encloses = False
                        break
                if encloses:
                    return True, "OK", ""
            break

    if any(token_re.search(cl) for cl in stripped_lines):
        return (
            False,
            "SYMBOL_OUTSIDE_LINE_RANGE",
            f"Referenced symbol '{sym_clean}' exists in '{norm_path}' but does not overlap line range {line_start}..{line_end}.",
        )
    return (
        False,
        "SYMBOL_NOT_FOUND_IN_FILE",
        f"Referenced symbol '{sym_clean}' was not found as a code symbol in '{norm_path}'.",
    )


def effective_evidence_symbol(source_evidence: dict[str, Any], candidate: dict[str, Any]) -> str | None:
    """The symbol a verified finding is checked against and stored with. The verifier's own source_evidence wins
    whenever it carries the key (an empty value clears a wrong primary symbol, it never skips the check while the
    primary's possibly fabricated symbol is persisted); only an absent key falls back to the candidate."""
    raw = source_evidence.get("symbol") if "symbol" in source_evidence else candidate.get("symbol")
    return str(raw).strip() or None if raw is not None else None


def normalize_path_str(file_path: str | None) -> str:
    if not file_path:
        return ""
    cleaned = file_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def compute_source_excerpt_sha_for_candidate(repo_path: Path | None, item: dict[str, Any]) -> str:
    """Compute source excerpt SHA-256 at candidate ingestion time if file and line range are valid."""
    if repo_path and item.get("file_path") and item.get("line_start") and item.get("line_end"):
        ok, _, norm = validate_raw_evidence_location(
            item.get("file_path"),
            item.get("line_start"),
            item.get("line_end"),
        )
        if ok:
            try:
                target = resolve_repo_file_for_reading(repo_path, norm)
                if target is not None:
                    text = target.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
                    lines = text.split("\n")
                    if lines and lines[-1] == "":
                        lines.pop()
                    ls = int(item["line_start"])
                    le = int(item["line_end"])
                    if 1 <= ls <= le <= len(lines):
                        excerpt = "\n".join(lines[ls - 1 : le])
                        if excerpt.strip():
                            return compute_excerpt_sha256(excerpt)
            except (OSError, ValueError):
                pass
    parts = [
        normalize_path_str(item.get("file_path")),
        str(item.get("symbol") or "").strip(),
        str(item.get("line_start") or ""),
        str(item.get("line_end") or ""),
        " ".join(str(item.get("evidence") or "").split()),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


PROHIBITIVE_REMEDIATION_PREFIX_RE = re.compile(
    r"\b("
    r"do\s+not|don't|never|avoid|forbid|forbidden|prohibit|prohibited|"
    r"remove|replace|eliminate|prevent|disallow|without|instead\s+of|"
    r"stop\s+using|refrain\s+from|asla|sakın|kullanma|kullanmayın|kaldır|yasakla|kaçın"
    r")\b",
    re.IGNORECASE,
)
PROHIBITIVE_REMEDIATION_SUFFIX_RE = re.compile(
    r"\b("
    r"is\s+forbidden|must\s+not\s+be\s+used|should\s+not\s+be\s+used|"
    r"kullanma|kullanmayın|yasaktır|kaldırılmalı|kullanılmamalı"
    r")\b",
    re.IGNORECASE,
)


def _is_prohibitive_clause(text: str, match_start: int, match_end: int) -> bool:
    clause_delims = [m.start() for m in re.finditer(r"[.;!\n]|(?:\b(?:but|however|instead)\b)", text, re.IGNORECASE)]
    clause_start = 0
    clause_end = len(text)
    for pos in clause_delims:
        if pos < match_start:
            clause_start = pos + 1
        elif pos >= match_end:
            clause_end = pos
            break
    prefix = text[clause_start:match_start]
    suffix = text[match_end:clause_end]
    return bool(
        PROHIBITIVE_REMEDIATION_PREFIX_RE.search(prefix)
        or PROHIBITIVE_REMEDIATION_SUFFIX_RE.search(suffix)
    )


def is_remediation_safe(recommendation: str, remediation_review: str, explicit_safe_flag: bool | None = None) -> tuple[bool, str]:
    """Evaluate whether the proposed remediation or verifier review indicates regression/danger."""
    if explicit_safe_flag is False:
        return False, "Verifier explicitly marked remediation_safe=False."
    rec_text = recommendation or ""
    for pat in DANGEROUS_REMEDIATION_PATTERNS:
        for m in pat.finditer(rec_text):
            if not _is_prohibitive_clause(rec_text, m.start(), m.end()):
                return False, f"Dangerous remediation pattern detected in recommendation: '{m.group(0)}'"
    for pat in UNSAFE_REVIEW_MARKERS:
        if pat.search(remediation_review or ""):
            return False, "Verifier remediation_review flagged regression or unsafe remediation."
    return True, "Remediation review passed safety checks."


def _compute_finding_fingerprint_local(project_key: str, item: dict[str, Any]) -> str:
    """``db.compute_finding_fingerprint``: one implementation, kept under this name for the callers that import it."""
    from agi_maestro.db import compute_finding_fingerprint

    return compute_finding_fingerprint(project_key, item)


def _compute_canonical_finding_id(project_key: str, fingerprint: str) -> str:
    digest = hashlib.sha256(f"{project_key}:{fingerprint}".encode("utf-8")).hexdigest()[:12]
    return f"F-{project_key}-{digest}"


# The attestation levels that count for independence (ADR 0011 §3): the agent's own runtime record, the model id in
# the CLI's structured output, and a local runtime that ran the named model file. REQUESTED_ONLY never counts.
INDEPENDENCE_ATTESTATION_LEVELS = "RUNTIME_ATTESTED, CLI_STREAM or LOCAL"


def _attestation_counts_for_independence(status: str | None) -> bool:
    """Whether an attestation status is strong enough to count for independence (ADR 0011 §3).

    ``RUNTIME_ATTESTED``, ``CLI_STREAM`` and ``LOCAL`` count; ``REQUESTED_ONLY``, a missing status and anything
    unknown do not.
    """
    try:
        return AttestationLevel((status or "").strip().upper()).counts_for_independence
    except ValueError:
        return False


def verify_cross_model_independence(
    primary_model: str | None,
    verifier_model: str | None,
    verifier_attestation_status: str | None,
    db_path: Path | None = None,
    *,
    primary_attestation_status: str | None,
) -> tuple[bool, str]:
    """Verify that primary auditor and verifier models are distinct, approved, and attested.

    Invariants:
    1. Primary model must be approved and non-empty.
    2. Verifier model must be approved and non-empty.
    3. Primary and verifier models must be distinct model lines (differing reasoning levels of one
       line, e.g. Hydrogen High vs Hydrogen Medium, do NOT qualify).
    4. Verifier model must be attested at a level that counts for independence: ``RUNTIME_ATTESTED``,
       ``CLI_STREAM`` or ``LOCAL`` (ADR 0011 §3).
    5. Primary model must be attested at such a level as well: an unproven primary model (attestation failed and the
       requested model was recorded instead) may have run on the verifier's own line.

    Model refs may be qualified (``vibe:glm-5-3``) or bare agy slugs (``gemini-4-neon-high``).
    """
    from agi_maestro.model_registry import same_model_line, was_ever_approved_model

    p_clean = (primary_model or "").strip().lower()
    v_clean = (verifier_model or "").strip().lower()
    att_clean = (verifier_attestation_status or "").strip().upper()

    if not p_clean:
        return False, "Primary audit model is missing or unrecorded."
    if not v_clean:
        return False, "Verifier model is missing or unrecorded."
    # Judged against every table that was ever approved (active, superseded): approving a new table
    # must not retroactively invalidate an audit whose models were approved when it ran.
    if not was_ever_approved_model(p_clean, db_path=db_path):
        return False, f"Primary model '{primary_model}' is not an approved model."
    if not was_ever_approved_model(v_clean, db_path=db_path):
        return False, f"Verifier model '{verifier_model}' is not an approved model."
    if p_clean == v_clean:
        return False, f"Model independence failed: Primary and verifier models are identical ('{p_clean}'). Differing reasoning levels or prompts do not satisfy cross-model independence."
    if same_model_line(p_clean, v_clean):
        return False, f"Model independence failed: '{p_clean}' and '{v_clean}' are reasoning levels of the same model line. Differing reasoning levels do not satisfy cross-model independence."
    if not _attestation_counts_for_independence(att_clean):
        return False, f"Model attestation failed: Verifier model '{verifier_model}' attestation status is '{att_clean or 'MISSING'}' (must be one of {INDEPENDENCE_ATTESTATION_LEVELS}). Self-reported or unverified models are rejected."
    p_att = (primary_attestation_status or "").strip().upper()
    if not _attestation_counts_for_independence(p_att):
        return False, f"Model attestation failed: Primary model '{primary_model}' attestation status is '{p_att or 'MISSING'}' (must be one of {INDEPENDENCE_ATTESTATION_LEVELS}); the primary model is unproven."

    return True, f"Cross-model independence verified: Primary '{p_clean}' ({p_att}) vs Verifier '{v_clean}' ({att_clean})."


def _independence_family(model_ref: str | None, snapshot: Any | None) -> str:
    """The family of a model ref for the independence level (ADR 0011 §3).

    The latest discovery snapshot decides (a qualified ref matches its ``ref``; a bare slug is an ``agy`` model);
    without a snapshot entry the registry's slug-prefix guess is used. ``unknown`` when neither can tell.
    """
    from agi_maestro.model_registry import ModelRefError, model_family, qualify_model

    raw = (model_ref or "").strip().lower()
    if not raw:
        return UNKNOWN_FAMILY
    try:
        qualified = qualify_model(raw)
    except ModelRefError:
        qualified = ""
    if snapshot is not None and qualified:
        for model in snapshot.models:
            if str(model.ref).strip().lower() == qualified:
                return str(model.family).strip().lower() or UNKNOWN_FAMILY
    try:
        return model_family(raw).strip().lower() or UNKNOWN_FAMILY
    except ModelRefError:
        return UNKNOWN_FAMILY


def _independence_level_and_families(
    primary_model: str | None,
    verifier_model: str | None,
    primary_attestation: str | None,
    verifier_attestation: str | None,
    db_path: Path | None = None,
    *,
    verified: bool | None = None,
) -> tuple[IndependenceLevel, str, str]:
    """The independence level and both families, as the finalize step records them.

    ``verified`` reuses an already computed :func:`verify_cross_model_independence` result.
    """
    from agi_maestro.discovery import latest_snapshot

    if verified is None:
        verified, _ = verify_cross_model_independence(
            primary_model, verifier_model, verifier_attestation, db_path=db_path,
            primary_attestation_status=primary_attestation,
        )
    snapshot = latest_snapshot(db_path)
    primary_family = _independence_family(primary_model, snapshot)
    verifier_family = _independence_family(verifier_model, snapshot)
    if not verified:
        return IndependenceLevel.NONE, primary_family, verifier_family
    if UNKNOWN_FAMILY not in (primary_family, verifier_family) and primary_family != verifier_family:
        return IndependenceLevel.FAMILY, primary_family, verifier_family
    return IndependenceLevel.LINE, primary_family, verifier_family


def cross_model_independence_level(
    primary_model: str | None,
    verifier_model: str | None,
    primary_attestation: str | None,
    verifier_attestation: str | None,
    db_path: Path | None = None,
) -> IndependenceLevel:
    """How independent the verifier is from the primary model (ADR 0011 §3).

    ``NONE`` when :func:`verify_cross_model_independence` fails; ``FAMILY`` when both families are known and differ;
    ``LINE`` otherwise (another model line, but the same or an unknown family).
    """
    return _independence_level_and_families(
        primary_model, verifier_model, primary_attestation, verifier_attestation, db_path=db_path
    )[0]


_INDEPENDENCE_RANK: dict[IndependenceLevel, int] = {
    IndependenceLevel.NONE: 0,
    IndependenceLevel.LINE: 1,
    IndependenceLevel.FAMILY: 2,
}


def _weakest_independence_level(levels: Iterable[IndependenceLevel]) -> IndependenceLevel:
    """The weakest level of a set of findings: ``NONE`` when the set is empty (nothing was verified)."""
    weakest: IndependenceLevel | None = None
    for level in levels:
        candidate = IndependenceLevel(level)
        if weakest is None or _INDEPENDENCE_RANK[candidate] < _INDEPENDENCE_RANK[weakest]:
            weakest = candidate
    return weakest if weakest is not None else IndependenceLevel.NONE


def _candidate_value(candidate: Any, key: str) -> Any:
    """One column of a candidate row (``sqlite3.Row`` or a mapping), or ``None`` when it does not carry it."""
    if candidate is None:
        return None
    keys = set(candidate.keys()) if hasattr(candidate, "keys") else set()
    return candidate[key] if key in keys else None


def check_allows_advisory(check_id: str) -> bool:
    """Whether the catalog gives ``check_id`` the E4 class, so a verifier may answer ``ADVISORY`` (ADR 0014 §3).

    A check without E4 (``SEC-INJECTION``, ``BUG-LOGIC``) never offers the verdict: a rejected candidate must not come
    back as an advisory. An unknown or legacy check id has no catalog entry and therefore no E4.
    """
    from agi_maestro.audit_catalog import CatalogError, check_by_id

    try:
        check = check_by_id(str(check_id or ""))
    except CatalogError:
        return False
    return "E4" in [str(one) for one in check.get("evidence") or []]


def allowed_verdicts_for(candidate: Any) -> tuple[str, ...]:
    """The verdicts a candidate may take, from its evidence class (ADR 0014 §3).

    - An **E4** candidate takes only the plausibility review: ``PLAUSIBLE`` or ``NOT_PLAUSIBLE``. ``DUPLICATE`` is
      expressed with ``duplicate_of``, as for every candidate.
    - An **E2** candidate takes the code-evidenced verdicts, plus ``ADVISORY`` ("the concern may be real, but the code
      alone does not prove it") when its check may also produce an advisory. For any other check the verdict is
      refused exactly like an unknown one.
    """
    evidence_class = str(_candidate_value(candidate, "evidence_class") or "E2")
    if evidence_class == "E4":
        return ADVISORY_VERDICTS
    if check_allows_advisory(str(_candidate_value(candidate, "check_id") or "")):
        return (*CODE_EVIDENCED_VERDICTS, "ADVISORY")
    return CODE_EVIDENCED_VERDICTS


def _is_self_discovered(candidate: Any, verification_run_id: str, conversation_id: str) -> bool:
    """Whether a verifier-discovered candidate was found by this very verification run or conversation.

    Such a candidate cannot be confirmed by the run that discovered it (HIGH-03): it is held back for the follow-up
    verification, so it is not one of this run's findings.
    """
    if str(_candidate_value(candidate, "source_origin") or "") != "VERIFIER_DISCOVERED":
        return False
    return (
        str(_candidate_value(candidate, "discovered_in_verification_run_id") or "") == verification_run_id
        or str(_candidate_value(candidate, "discovered_by_conversation_id") or "").strip() == conversation_id
    )


def _author_problem(author: AttestedModel | None, run: Any, candidate: Any) -> str:
    """Why a candidate's author cannot anchor the independence check, or ``""`` when it can.

    A primary-origin candidate keeps the run-level rule (:func:`_missing_primary_message`); a verifier-discovered
    candidate must resolve to an attested verifier, named in the message when it does not.
    """
    if str(_candidate_value(candidate, "source_origin") or "").strip().upper() != "VERIFIER_DISCOVERED":
        if author is None or author.family == UNKNOWN_FAMILY or not author.line:
            return _missing_primary_message(run)
        return ""
    discovering = str(_candidate_value(candidate, "discovered_in_verification_run_id") or "").strip()
    if author is None or author.family == UNKNOWN_FAMILY or not author.line:
        if not discovering:
            detail = (
                "the candidate records no discovering verification run "
                "(discovered_in_verification_run_id is empty)"
            )
        else:
            detail = (
                f"the verifier of the discovering verification run {discovering!r} cannot be resolved to a model "
                "family and line (verifier_model_id / verifier_family)"
            )
        return (
            f"Model independence cannot be checked: {detail}. A verification is never dispatched without an "
            "attested author to be independent of."
        )
    if not author.attestation.counts_for_independence:
        return (
            f"Model independence cannot be checked: the verifier of the discovering verification run "
            f"{discovering!r} is not attested ({author.attestation.value}). A verification is never dispatched "
            "without an attested author to be independent of."
        )
    return ""


def candidate_authors(db_path: Path | None, run: Any, candidates: Any) -> tuple[list[AttestedModel], str]:
    """The distinct authors of a verification run's candidates, and why one cannot anchor the check.

    A primary-origin candidate's author is the run's primary model; a verifier-discovered candidate's author is the
    verifier of the verification run that discovered it (ADR 0011 §3). The second element is a message when an
    author cannot be resolved (missing model, unknown family or line, unattested verifier): the caller fails closed.
    A run without candidates keeps the run-level primary model, as before.
    """
    from agi_maestro.dispatch_bridge import candidate_author_models, primary_attested_model

    if not candidates:
        primary = primary_attested_model(db_path, run)
        if primary is None or primary.family == UNKNOWN_FAMILY or not primary.line:
            return [], _missing_primary_message(run)
        return [primary], ""
    authors: list[AttestedModel] = []
    for candidate in candidates:
        # A primary candidate has every model that finished a primary pass of the run as a possible author.
        for author in candidate_author_models(db_path, run, candidate) or [None]:
            problem = _author_problem(author, run, candidate)
            if problem:
                return [], problem
            if author is not None and author not in authors:
                authors.append(author)
    return authors, ""


def _line_independent_of_every_author(
    candidates: Sequence[Any], authors: Sequence[AttestedModel], backends: Mapping[str, Any]
) -> list[Any]:
    """The candidates at least LINE-independent of every author of a mixed run (ADR 0011 §3).

    The dispatcher enforces independence from one model only, so a run whose candidates have different authors
    filters its ranked candidates here: a candidate that is not LINE-independent of every author is dropped before
    dispatch, exactly as the dispatcher would skip it for a single author. A candidate whose backend is not
    registered is kept: the dispatcher records ``BACKEND_MISSING`` itself.
    """
    kept: list[Any] = []
    for candidate in candidates:
        backend = backends.get(str(candidate.info.backend))
        if backend is None:
            continue  # fail closed: without its backend the attestation level, and so the independence, is unknown
        expected = AttestedModel(
            family=candidate.info.family,
            line=candidate.info.line,
            attestation=backend.capabilities.attestation,
        )
        if all(independence(author, expected) is not IndependenceLevel.NONE for author in authors):
            kept.append(candidate)
    return kept


def _authors_label(authors: Sequence[AttestedModel]) -> str:
    """The authors of a mixed run as ``family/line`` pairs, for an error message."""
    return "Authors: " + ", ".join(f"{author.family}/{author.line}" for author in authors) + "."


def _run_author_models(db_path: Path | None, run_row: Any) -> tuple[AttestedModel | None, list[AttestedModel]]:
    """The run's own primary model, and the models of its other FINISHED primary passes (ADR 0011 §3).

    ``audit_runs.primary_model`` names the model of one pass; every pass that finished produced candidates, and
    migration 54 records each one's model and attestation. The second list is empty for a single-pass run, which is
    what keeps the answer of such a run exactly what it has always been.
    """
    from agi_maestro.dispatch_bridge import primary_attested_model, primary_pass_authors

    primary = primary_attested_model(db_path, run_row)
    others: list[AttestedModel] = []
    for author in primary_pass_authors(db_path, run_row):
        if author != primary and author not in others:
            others.append(author)
    return primary, others


def _run_pass_conversations(db_path: Path | None, run_row: Any) -> list[str]:
    """The agent conversations of the run's FINISHED primary passes, lowercased (migration 54)."""
    from agi_maestro.dispatch_bridge import primary_pass_conversations

    return [conversation.lower() for conversation in primary_pass_conversations(db_path, run_row)]


def derive_verification_trust(run_row: Any, vrun_row: Any, db_path: Path | None = None) -> dict[str, Any]:
    """Derive verification trust status conservatively without trusting self-reported model metadata.

    Every author of the run is checked, not only ``audit_runs.primary_model``: a multi-pass run's candidates came
    from any pass that finished, so the verifier is independent only when it is independent of all of them, and the
    weakest level is what the answer reports (ADR 0011 §3). Its conversation is compared with every finished pass's
    conversation for the same reason.
    """
    primary_conv = str(run_row["agent_conversation_id"] or "").strip() if run_row else ""
    verifier_conv = str(vrun_row["verifier_conversation_id"] or "").strip() if vrun_row else ""
    pass_conversations = _run_pass_conversations(db_path, run_row)
    conv_independent = bool(
        verifier_conv
        and is_valid_conversation_id(verifier_conv)
        and (not primary_conv or primary_conv.lower() != verifier_conv.lower())
        and verifier_conv.lower() not in pass_conversations
    )
    vrun_keys = vrun_row.keys() if (vrun_row is not None and hasattr(vrun_row, "keys")) else ()
    run_keys = run_row.keys() if (run_row is not None and hasattr(run_row, "keys")) else ()

    primary_model = str(run_row["primary_model"] or "").strip() if (run_row and "primary_model" in run_keys and run_row["primary_model"]) else ""
    verifier_model = str(vrun_row["verifier_model_id"] or "").strip() if (vrun_row and "verifier_model_id" in vrun_keys and vrun_row["verifier_model_id"]) else ""
    attest_status = str(vrun_row["verifier_attestation_status"] or "").strip() if (vrun_row and "verifier_attestation_status" in vrun_keys and vrun_row["verifier_attestation_status"]) else ""
    model_source = (
        str(vrun_row["verifier_model_source"] or "UNVERIFIED")
        if ("verifier_model_source" in vrun_keys and vrun_row["verifier_model_source"])
        else "UNVERIFIED"
    )

    primary_attest = (
        str(run_row["primary_model_attestation"] or "").strip()
        if (run_row and "primary_model_attestation" in run_keys and run_row["primary_model_attestation"]) else ""
    )
    is_cross_ok, _ = verify_cross_model_independence(
        primary_model, verifier_model, attest_status, db_path=db_path, primary_attestation_status=primary_attest
    )
    independence_level = _independence_level_and_families(
        primary_model, verifier_model, primary_attest, attest_status, db_path=db_path, verified=is_cross_ok
    )[0]
    # The verifier is only independent of the run when it is independent of every model that authored a pass: the
    # weakest of them is the one the report may claim.
    _, other_authors = _run_author_models(db_path, run_row)
    if other_authors:
        from agi_maestro.dispatch_bridge import verifier_attested_model

        verifier_author = verifier_attested_model(db_path, vrun_row)
        weakest = IndependenceLevel.FAMILY
        for author in other_authors:
            level = (
                independence(author, verifier_author) if verifier_author is not None else IndependenceLevel.NONE
            )
            if _INDEPENDENCE_RANK[level] < _INDEPENDENCE_RANK[weakest]:
                weakest = level
        if _INDEPENDENCE_RANK[weakest] < _INDEPENDENCE_RANK[independence_level]:
            independence_level = weakest
        if independence_level is IndependenceLevel.NONE:
            is_cross_ok = False
    if is_cross_ok and conv_independent:
        model_ind_status = "CROSS_MODEL_INDEPENDENT"
        trust_mode = "INDEPENDENT_CONVERSATION_AND_MODEL_VERIFIED"
    elif conv_independent and primary_model and verifier_model and primary_model.lower() == verifier_model.lower():
        model_ind_status = "SAME_MODEL_DISTINCT_CONVERSATION"
        trust_mode = "INDEPENDENT_CONVERSATION_VERIFIED (SAME_MODEL)"
    elif conv_independent:
        model_ind_status = "MODEL_INDEPENDENCE_UNVERIFIED"
        trust_mode = "INDEPENDENT_CONVERSATION_VERIFIED (MODEL_INDEPENDENCE_UNVERIFIED)"
    else:
        model_ind_status = "UNVERIFIED"
        trust_mode = "UNVERIFIED"

    return {
        "conversation_independence_verified": conv_independent,
        "model_independence_verified": is_cross_ok,
        "model_independence_status": model_ind_status,
        "model_independence_level": independence_level.value,
        "primary_model_id": primary_model or None,
        "verifier_model_id": verifier_model or None,
        "verifier_model_source": model_source,
        "primary_attestation_status": primary_attest or "MODEL_ATTESTATION_INCOMPLETE",
        "verifier_attestation_status": attest_status or "MODEL_ATTESTATION_INCOMPLETE",
        "verification_trust_mode": trust_mode,
    }


def _select_candidates_for_verification_run(
    conn: sqlite3.Connection,
    audit_run_id: str,
    verification_run_id: str,
) -> list[sqlite3.Row]:
    """Select the exact unverified candidates belonging to the target verification run.

    An advisory verdict is a decision (``ADVISORY_RESOLVED_STATUSES``), so a candidate that carries one is never
    selected again - not by a follow-up ``-DISC`` round and not by a re-verification - even when the noise cap left
    it without a canonical finding.
    """
    resolved = ", ".join("?" for _ in ADVISORY_RESOLVED_STATUSES)
    if verification_run_id.endswith("-DISC"):
        return conn.execute(
            f"""SELECT * FROM candidate_findings
               WHERE run_id=? AND source_origin='VERIFIER_DISCOVERED'
                 AND status NOT IN ('ARCHIVED', {resolved}) AND canonical_finding_id IS NULL
               ORDER BY candidate_finding_id""",
            (audit_run_id, *ADVISORY_RESOLVED_STATUSES),
        ).fetchall()

    primary_unpromoted = conn.execute(
        f"""SELECT * FROM candidate_findings
           WHERE run_id=? AND source_origin='PRIMARY'
             AND status NOT IN ('ARCHIVED', 'REJECTED', {resolved})
             AND canonical_finding_id IS NULL
           ORDER BY candidate_finding_id""",
        (audit_run_id, *ADVISORY_RESOLVED_STATUSES),
    ).fetchall()
    if primary_unpromoted:
        return primary_unpromoted

    disc_unpromoted = conn.execute(
        f"""SELECT * FROM candidate_findings
           WHERE run_id=? AND source_origin='VERIFIER_DISCOVERED'
             AND status NOT IN ('ARCHIVED', {resolved}) AND canonical_finding_id IS NULL
           ORDER BY candidate_finding_id""",
        (audit_run_id, *ADVISORY_RESOLVED_STATUSES),
    ).fetchall()
    if disc_unpromoted:
        return disc_unpromoted

    return conn.execute(
        f"""SELECT * FROM candidate_findings
           WHERE run_id=? AND source_origin='PRIMARY' AND status NOT IN ('ARCHIVED', {resolved})
           ORDER BY candidate_finding_id""",
        (audit_run_id, *ADVISORY_RESOLVED_STATUSES),
    ).fetchall()


def overlapping_candidate_pairs(claims: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Candidate pairs in the same file with overlapping line ranges: the independent passes of the primary audit
    may report one defect under different categories or symbols. Only a hint for the verifier, who decides from
    the code whether a pair is one defect (``duplicate_of``); a shared location alone is never merged."""
    def loc(c: dict[str, Any]) -> tuple[str, int, int] | None:
        path = normalize_path_str(c.get("affected_file") or c.get("file_path"))
        try:
            return (path, int(c["line_start"]), int(c["line_end"])) if path else None
        except (KeyError, TypeError, ValueError):
            return None

    located = [(str(c.get("candidate_finding_id") or ""), loc(c)) for c in claims]
    pairs: list[tuple[str, str]] = []
    for i, (a_id, a) in enumerate(located):
        for b_id, b in located[i + 1:]:
            if a_id and b_id and a and b and a[0] == b[0] and a[1] <= b[2] and b[1] <= a[2]:
                pairs.append((a_id, b_id))
    return pairs


def _duplicate_section(claims_block: list[dict[str, Any]]) -> str:
    pairs = overlapping_candidate_pairs(claims_block)
    listed = "\n".join(f"   - {a} <-> {b}" for a, b in pairs[:60]) or "   (none)"
    if len(pairs) > 60:
        listed += f"\n   (+{len(pairs) - 60} more pairs in the same files: compare the candidates' locations yourself)"
    return f"""DUPLICATE CANDIDATES (MANDATORY CHECK):
The primary audit ran several independent passes, so one defect can appear as two candidates with different ids,
check ids or symbols. These pairs share a file and overlapping lines; check each, and any other pair you notice:
{listed}
- If two candidates describe the SAME defect (same root cause, the same fix resolves both), give BOTH their own full
  verdict, and set `duplicate_of` on the narrower one to the candidate_finding_id of the one whose claim and
  remediation cover it completely. AGI Maestro then merges them into one finding (the higher severity is kept).
- Set `duplicate_of` only when one fix resolves both claims. Different defects in the same code (for example a
  resource leak and a data-validation bug in one function) are NOT duplicates: leave `duplicate_of` null.
- Never point `duplicate_of` at a candidate you REJECTED, at itself, or at a candidate that has its own `duplicate_of`.
"""


def _discovered_section(check_ids: list[str] | None, *, follow_up: bool = False) -> str:
    """How a defect the verifier finds outside the candidates is reported: with a check id of the run's profile.

    A follow-up (``-DISC``) run accepts none: recursive discovery chains are forbidden, so the section says so
    instead of offering the checks, and a submission that carries them keeps its verdicts and loses the findings
    (ADR 0016 §0).
    """
    if follow_up:
        return """NEW DEFECTS YOU DISCOVER (NOT ACCEPTED HERE):
This is a follow-up verification run ('-DISC'): it decides the findings an earlier verifier discovered, and it
accepts no new ones. A `verifier_discovered_findings` list is dropped and recorded, and only your verdicts are kept.
"""
    from agi_maestro.audit_catalog import agent_checks, check_by_id, resolve_profile

    legacy = check_ids is None
    if legacy:
        # A run recorded before profiles existed: offer the standard checks, and the old category still works.
        check_ids = sorted(str(c["id"]) for c in agent_checks(resolve_profile()))
    lines = "\n".join(f"   - {cid}: {check_by_id(cid)['title']}" for cid in check_ids)
    if legacy:
        lines += "\n   (This audit run predates the check catalog: a `category` is also accepted.)"
    return f"""NEW DEFECTS YOU DISCOVER (OPTIONAL):
A real defect you find outside the candidates goes into `verifier_discovered_findings`, with the same fields as a
primary finding: finding_id, fingerprint, title, check_id, subcategory, severity, confidence, file_path, symbol,
line_start, line_end, evidence, impact, recommendation. `check_id` must be one of the checks of this audit:
{lines}
Any other `check_id` is rejected; the finding's category comes from the check.
"""


def _project_rules_section(claims_block: list[dict[str, Any]]) -> str:
    """The fenced project rules (rubrics) of the checks the candidates belong to (ADR 0014 §6).

    A finding about a rubric carries the check id it belongs to, so the verifier gets the same rubric texts the
    auditor got for that check and can judge the candidate against them. Each rule is rendered on a single line
    inside explicit data fences, using the same rendering as the primary audit prompt.
    """
    from agi_maestro.rubrics import format_project_rules_by_check

    items: list[tuple[str, list[dict[str, Any]]]] = []
    for claim in claims_block:
        rules = [rule for rule in claim.get("project_rules") or [] if isinstance(rule, dict)]
        if rules:
            items.append((str(claim.get("check_id") or ""), rules))
    return format_project_rules_by_check(items)


def _verdicts_section(claims_block: list[dict[str, Any]]) -> str:
    """Which verdicts each candidate takes, from its evidence class (ADR 0014 §3).

    The verifier is told the rule and the ids it applies to, so it never has to guess whether ``ADVISORY`` is offered
    for a check: a check without E4 refuses it exactly like an unknown verdict.
    """
    e2_ids = [str(c.get("candidate_finding_id")) for c in claims_block
              if str(c.get("evidence_class") or "E2") != "E4"]
    e4_ids = [str(c.get("candidate_finding_id")) for c in claims_block
              if str(c.get("evidence_class") or "E2") == "E4"]
    advisory_ids = [str(c.get("candidate_finding_id")) for c in claims_block
                    if str(c.get("evidence_class") or "E2") != "E4"
                    and check_allows_advisory(str(c.get("check_id") or ""))]
    lines = [
        "VERDICTS BY EVIDENCE CLASS (MANDATORY):",
        "Every candidate carries an `evidence_class`; it decides which verdicts you may give it.",
        "- An **E2** candidate (code-evidenced) takes `CONFIRMED`, `PARTIALLY_CONFIRMED`, `REJECTED` or `UNVERIFIABLE`.",
        "  - `ADVISORY` — \"the concern may be real, but the code alone does not prove it\" — is accepted only for a",
        "    candidate whose check may also produce an advisory (E4 in its catalog evidence). For any other check it is",
        "    refused exactly like an unknown verdict, and a candidate you rejected never comes back as an advisory.",
        "- An **E4** candidate (advisory) takes only `PLAUSIBLE` or `NOT_PLAUSIBLE`. `NOT_PLAUSIBLE` is counted like a",
        "  rejection. `DUPLICATE` is expressed with `duplicate_of`, as for every candidate.",
        "- An advisory may cite no location at all (a repository-wide observation). When it does cite one, the same",
        "  deterministic evidence check as E2 applies: the file and lines must exist and the excerpt must be verbatim.",
        "  `NOT_PLAUSIBLE` needs no evidence either: it is a rejection with no finding.",
    ]
    if e2_ids:
        lines.append(f"- E2 candidates: {', '.join(e2_ids)}")
    if advisory_ids:
        lines.append(f"- E2 candidates whose check also allows E4 (so `ADVISORY` is accepted): {', '.join(advisory_ids)}")
    if e4_ids:
        lines.append(f"- E4 candidates (only `PLAUSIBLE` or `NOT_PLAUSIBLE`): {', '.join(e4_ids)}")
    return "\n".join(lines)


def _format_verification_prompt(
    *,
    project_key: str,
    display_name: str,
    repo_path: str,
    audit_run_id: str,
    vrun_id: str,
    snapshot_id: str,
    base_commit_sha: str,
    claims_block: list[dict[str, Any]],
    package_root: Path | None = None,
    protocol_name: str = VERIFIER_PROTOCOL,
    check_ids: list[str] | None = None,
) -> str:
    """Pure formatting logic for second-pass verification prompt.

    ``check_ids`` are the checks of the run's profile (ADR 0014): a defect the verifier discovers must carry one of
    them. ``None`` (a run recorded before profiles existed) keeps the legacy contract.
    """
    from agi_maestro.prompts import format_protocol_section, load_protocol

    # The program's own verification protocol (fails closed if missing, invalid, or oversized)
    protocol_section = format_protocol_section(
        protocol_name,
        load_protocol(protocol_name, package_root=package_root),
    )
    rules_block = _project_rules_section(claims_block)
    rules_section = f"{rules_block}\n\n" if rules_block else ""

    prompt = f"""You are executing a MANDATORY INDEPENDENT SECOND-PASS AUDIT VERIFICATION. AGI Maestro sends this prompt headless to you and validates your structured answer.

PROJECT IDENTITY & SNAPSHOT:
- Project Key: {project_key}
- Project Name: {display_name}
- Repository Path: {repo_path}
- Audit Run ID: {audit_run_id}
- Verification Run ID: {vrun_id}
- Snapshot ID: {snapshot_id}
- Base Commit SHA: {base_commit_sha}

=== WORKSPACE BOUNDARY & TOOL SEPARATION RULES ===
1. TRUSTED VERIFIER PROTOCOL: The operational protocol below is loaded by the trusted control plane. It is authoritative. Do NOT attempt to read external files or files in the AGI Maestro installation directory.
2. UNTRUSTED AUDITED REPOSITORY: Inspect source files ONLY within the monitored repository path `{repo_path}`. Use supported read-only file inspection tools (`read_file`).
3. MCP DATA EXCHANGE: Verdicts are submitted through the registered MCP tool (`agimaestro_submit_verification`); the candidate claims and snapshot context are provided in this prompt.
4. PLAN MODE READ-ONLY: You are operating in `--mode plan`. Do NOT attempt to run shell or terminal commands.
5. NO REPOSITORY MUTATIONS: Do NOT modify, create, format, or delete any source files. Do NOT write files into the audited repository.

{protocol_section}

INDEPENDENCE & SAFETY CONSTRAINTS (MANDATORY):
- You are an independent verifier. You have NOT been given the primary auditor's chain-of-thought, severity, or confidence ratings.
- Do NOT modify, create, format, or delete any source files. Remain strictly READ-ONLY.
- Do NOT inspect `.env`, private keys, credentials, or excluded secret files.
- Never invent a source-code quotation.
- Never report a function or class without verifying its existence.
- Never use stale line numbers without snapshot verification.
- Never mark a finding CONFIRMED from a theoretical argument alone.
- Never claim tests passed unless the actual test command completed successfully.
- Never claim multiple specialist agents were used unless they were actually invoked.
- Never accept a remediation suggestion without reviewing its possible regressions.

VERIFICATION PROTOCOL FOR EACH CANDIDATE:
1. Independently inspect the actual source code in `{repo_path}` for each candidate below using `read_file`.
2. For each candidate:
   - Attempt to falsify the claim against the real implementation.
   - Verify the exact execution path, callers, and dependencies.
   - Verify the exact file path, line range (`line_start`..`line_end`), symbol, and source excerpt.
   - Independently assign `verified_severity` (`CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `INFO`) and `verified_confidence` (`CONFIRMED` | `LIKELY` | `SPECULATIVE`).
   - Review whether `unverified_remediation_proposal_to_review` would introduce regressions (`remediation_review`, `remediation_safe`).
   - Define concrete test `acceptance_criteria`.
   - Assign exactly one `verdict`:
     * `CONFIRMED` — Claim and execution path are verified in actual source code with exact evidence.
     * `PARTIALLY_CONFIRMED` — Core issue exists but scope/claim needs correction; you MUST provide a clear `corrected_claim`.
     * `REJECTED` — Claim is falsified, hallucinated, unreachable, or already mitigated.
     * `UNVERIFIABLE` — Cannot be verified from the repository snapshot (blocks finalization until resolved).
     * `ADVISORY` — The concern may be real, but the code alone does not prove it. Accepted only for a check that may
       also produce an advisory (see VERDICTS BY EVIDENCE CLASS below).
     * `PLAUSIBLE` / `NOT_PLAUSIBLE` — The plausibility review of an E4 (advisory) candidate.

{_verdicts_section(claims_block)}
{_duplicate_section(claims_block)}
{_discovered_section(check_ids, follow_up=vrun_id.endswith("-DISC"))}
{rules_section}CANDIDATE CLAIMS TO VERIFY ({len(claims_block)} candidate(s)):
{json.dumps(claims_block, ensure_ascii=False, indent=2)}

REQUIRED SUBMISSION CONTRACT:
Do NOT write files into the target repository. Do NOT invoke shell commands.
To submit verdicts for ALL candidates, invoke the MCP tool `agimaestro_submit_verification` with:
- audit_run_id: "{audit_run_id}"
- verification_run_id: "{vrun_id}"
- verifier_conversation_id: "<YOUR_CONVERSATION_ID>"
- verifier_metadata: {{"verifier_model_id": "<YOUR_EXACT_MODEL_ID, e.g. gemini-4-neon-high>", "invocation_mechanism": "cli"}}
- verification_results: JSON array of verification result items. Each item must include:
  candidate_finding_id (string), verdict ("CONFIRMED" | "PARTIALLY_CONFIRMED" | "REJECTED" | "UNVERIFIABLE" |
  "ADVISORY" | "PLAUSIBLE" | "NOT_PLAUSIBLE": see VERDICTS BY EVIDENCE CLASS),
  verified_severity ("CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"),
  verified_confidence ("CONFIRMED" | "LIKELY" | "SPECULATIVE"),
  technical_rationale (string),
  source_evidence: object with file_path (string), line_start (integer), line_end (integer), symbol (string or null), excerpt (string or null); an advisory may send null when it cites no location, and NOT_PLAUSIBLE needs no evidence,
  remediation_review (string),
  acceptance_criteria (string),
  duplicate_of (string or null: see DUPLICATE CANDIDATES).
Deterministic finalization and persistence will be executed by the AGI Maestro control plane after submission.
"""
    return prompt


def build_verification_prompt(
    db_path: Path,
    *,
    audit_run_id: str,
    verification_run_id: str | None = None,
    app_home: Path | None = None,
    package_root: Path | None = None,
    protocol_name: str = VERIFIER_PROTOCOL,
) -> str:
    """Build a context-independent second-pass verification prompt with the injected verification protocol."""
    from agi_maestro.db import connect

    with connect(db_path) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (audit_run_id,)).fetchone()
        if not run:
            raise RuntimeError(f"Audit run '{audit_run_id}' not found.")
        project_key = str(run["project_key"])
        proj = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
        if not proj:
            raise RuntimeError(f"Project '{project_key}' not found.")
        if verification_run_id:
            vrun = conn.execute(
                "SELECT * FROM audit_verification_runs WHERE verification_run_id=? AND audit_run_id=?",
                (verification_run_id, audit_run_id),
            ).fetchone()
        else:
            vrun = conn.execute(
                "SELECT * FROM audit_verification_runs WHERE audit_run_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (audit_run_id,),
            ).fetchone()
        if not vrun:
            raise RuntimeError(f"Verification run not found for audit_run_id '{audit_run_id}'.")
        vrun_id = str(vrun["verification_run_id"])
        snap = conn.execute("SELECT * FROM audit_snapshots WHERE run_id=?", (audit_run_id,)).fetchone()
        candidates = _select_candidates_for_verification_run(conn, audit_run_id, vrun_id)
        from agi_maestro.db import run_check_ids, run_profile_json

        allowed = run_check_ids(run)
        # The run's own resolved profile carries the rubrics it audited with (ADR 0014 §6): the verifier gets the
        # same texts for the checks the candidates belong to.
        resolved = run_profile_json(run)

    from agi_maestro.rubrics import rubric_texts_for

    claims_block: list[dict[str, Any]] = []
    for c in candidates:
        claims_block.append({
            "candidate_finding_id": c["candidate_finding_id"],
            "fingerprint": c["fingerprint"],
            "title": c["title"],
            "category": c["category"],
            "check_id": c["check_id"],
            # The class decides which verdicts the candidate takes (ADR 0014 §3); the verifier is told it.
            "evidence_class": str(c["evidence_class"] or "E2"),
            "technical_claim_to_falsify_or_verify": f"{c['evidence']} | Claimed impact: {c['impact']}",
            "affected_file": c["file_path"],
            "affected_symbol": c["symbol"],
            "line_start": c["line_start"],
            "line_end": c["line_end"],
            "file_sha256": c["file_sha256"],
            "unverified_remediation_proposal_to_review": c["recommendation"],
            # The project rules of this candidate's check, so the verifier can judge them (ADR 0014 §6).
            "project_rules": rubric_texts_for(resolved, str(c["check_id"] or "")),
        })

    return _format_verification_prompt(
        project_key=project_key,
        display_name=str(proj["display_name"]),
        repo_path=str(proj["repo_path"]),
        audit_run_id=audit_run_id,
        vrun_id=vrun_id,
        snapshot_id=str(snap["snapshot_id"] if snap else vrun["snapshot_id"]),
        base_commit_sha=str(snap["base_commit_sha"] if snap else vrun["base_commit_sha"]),
        claims_block=claims_block,
        package_root=package_root,
        protocol_name=protocol_name,
        check_ids=sorted(allowed) if allowed is not None else None,
    )


def get_verification_context(
    db_path: Path,
    *,
    audit_run_id: str,
    verification_run_id: str,
) -> dict[str, Any]:
    """Return context-independent verification payload for MCP `agimaestro_get_verification_context`."""
    from agi_maestro.db import connect
    from agi_maestro.telemetry import redact_value

    with connect(db_path) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (audit_run_id,)).fetchone()
        if not run:
            raise RuntimeError(f"Unknown audit_run_id: {audit_run_id}")
        vrun = conn.execute(
            "SELECT * FROM audit_verification_runs WHERE verification_run_id=? AND audit_run_id=?",
            (verification_run_id, audit_run_id),
        ).fetchone()
        if not vrun:
            raise RuntimeError(
                f"Unknown verification_run_id '{verification_run_id}' for audit_run_id '{audit_run_id}'."
            )
        project_key = str(run["project_key"])
        proj = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
        if not proj:
            raise RuntimeError(f"Unknown project: {project_key}")
        snap = conn.execute("SELECT * FROM audit_snapshots WHERE run_id=?", (audit_run_id,)).fetchone()
        candidates = _select_candidates_for_verification_run(conn, audit_run_id, verification_run_id)

        from agi_maestro.db import legacy_finding_fingerprint, run_profile_json

        # The run's own resolved profile carries the rubrics it audited with (ADR 0014 §6).
        resolved = run_profile_json(run)

        # A finding stored before ADR 0014 may carry the category-bearing fingerprint: its history is the same.
        fingerprints = sorted({fp for c in candidates
                               for fp in (str(c["fingerprint"]), legacy_finding_fingerprint(project_key, dict(c)))})
        history_rows: list[dict[str, Any]] = []
        if fingerprints:
            placeholders = ",".join("?" for _ in fingerprints)
            h_rows = conn.execute(
                f"""SELECT fh.finding_id, fh.run_id, fh.from_lifecycle, fh.to_lifecycle,
                           fh.actor, fh.reason, fh.created_at, f.fingerprint
                    FROM finding_history fh
                    JOIN findings f ON f.finding_id = fh.finding_id
                    WHERE fh.project_key=? AND f.fingerprint IN ({placeholders})
                    ORDER BY fh.history_id DESC LIMIT 50""",
                [project_key, *fingerprints],
            ).fetchall()
            history_rows = [dict(r) for r in h_rows]

    from agi_maestro.rubrics import rubric_texts_for

    candidate_claims: list[dict[str, Any]] = []
    finding_ids: list[str] = []
    source_locations: list[dict[str, Any]] = []

    for c in candidates:
        cid = str(c["candidate_finding_id"])
        finding_ids.append(cid)
        # Note: Do NOT expose primary severity or confidence as authoritative conclusions
        candidate_claims.append({
            "candidate_finding_id": cid,
            "fingerprint": str(c["fingerprint"]),
            "title": str(c["title"]),
            "category": str(c["category"]),
            "check_id": str(c["check_id"] or "LEGACY"),
            "subcategory": c["subcategory"],
            "evidence_class": str(c["evidence_class"] or "E2"),
            "technical_claim": str(c["evidence"]),
            "claimed_impact": str(c["impact"]),
            "file_path": c["file_path"],
            "symbol": c["symbol"],
            "line_start": c["line_start"],
            "line_end": c["line_end"],
            "unverified_remediation_proposal": str(c["recommendation"]),
            "source_origin": str(c["source_origin"]),
            # The project rules of this candidate's check, so the verifier can judge them (ADR 0014 §6).
            "project_rules": rubric_texts_for(resolved, str(c["check_id"] or "")),
        })
        source_locations.append({
            "candidate_finding_id": cid,
            "file_path": c["file_path"],
            "symbol": c["symbol"],
            "line_start": c["line_start"],
            "line_end": c["line_end"],
            "file_sha256": c["file_sha256"],
            "evidence_sha256": c["evidence_sha256"],
        })

    snapshot_metadata = {
        "snapshot_id": str(snap["snapshot_id"]) if snap else str(vrun["snapshot_id"]),
        "base_commit_sha": str(snap["base_commit_sha"]) if snap else str(vrun["base_commit_sha"]),
        "working_tree_hash": str(snap["working_tree_hash"]) if snap else str(run["working_tree_hash"] or ""),
        "created_at": str(snap["created_at"]) if snap else str(vrun["created_at"]),
    }

    payload = {
        "audit_run_id": audit_run_id,
        "verification_run_id": verification_run_id,
        "project_context": {
            "project_key": project_key,
            "display_name": str(proj["display_name"]),
            "health_status": str(proj["health_status"]),
        },
        "repository_path": str(proj["repo_path"]),
        "snapshot_metadata": snapshot_metadata,
        "candidate_claims": candidate_claims,
        "finding_ids": finding_ids,
        "relevant_source_locations": source_locations,
        "allowed_audit_operations": [
            "read_file",
            "search_codebase",
            "inspect_git_diff_read_only",
            "agimaestro_get_verification_context",
            "agimaestro_submit_verification",
            "agimaestro_get_verification_status",
            "agimaestro_finalize_verified_report",
        ],
        "previous_finding_history": redact_value(history_rows),
    }
    return payload


def _free_candidate_finding_id(conn: Any, run_id: str, wanted: str) -> str:
    """``wanted`` when the run does not use that candidate id yet, else the first free ``<wanted>-D<n>``.

    A verifier discovery may cite an id a primary candidate already uses while naming a different defect (its
    fingerprint differs), and an insert under that id would be dropped by ``UNIQUE(run_id, candidate_finding_id)``.
    The defect is new, so the id, not the defect, is what gets the suffix (ADR 0016 §0).
    """
    candidate = str(wanted)
    index = 2
    while conn.execute(
        "SELECT 1 FROM candidate_findings WHERE run_id=? AND candidate_finding_id=?", (run_id, candidate)
    ).fetchone() is not None:
        candidate = f"{wanted}-D{index}"
        index += 1
    return candidate


def submit_verification_results(
    db_path: Path,
    *,
    audit_run_id: str,
    verification_run_id: str,
    verifier_conversation_id: str,
    verifier_metadata: dict[str, Any] | None = None,
    verification_results: list[dict[str, Any]],
    verifier_discovered_findings: list[dict[str, Any]] | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Validate and record second-pass verification results (`agimaestro_submit_verification`)."""
    from agi_maestro.db import compute_file_blob_hash, connect, record_event, validate_finding_item

    if not is_valid_conversation_id(verifier_conversation_id):
        raise ValueError(f"Invalid verifier_conversation_id: '{verifier_conversation_id}'")
    clean_conv_id = verifier_conversation_id.strip()

    if not isinstance(verification_results, list):
        raise ValueError("verification_results must be a list.")

    meta = verifier_metadata or {}
    if not isinstance(meta, dict):
        raise ValueError("verifier_metadata must be a JSON object.")

    # Check for duplicate candidate_finding_id entries in payload
    seen_ids: set[str] = set()
    for idx, res in enumerate(verification_results):
        if not isinstance(res, dict):
            raise ValueError(f"verification_results[{idx}] must be an object.")
        cid = str(res.get("candidate_finding_id") or "").strip()
        if not cid:
            raise ValueError(f"verification_results[{idx}] is missing candidate_finding_id.")
        if cid in seen_ids:
            raise ValueError(f"Duplicate verification result submitted for candidate_finding_id '{cid}'.")
        seen_ids.add(cid)

    with connect(db_path) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (audit_run_id,)).fetchone()
        if not run:
            raise RuntimeError(f"Audit run '{audit_run_id}' not found.")
        if run["status"] in ("VERIFICATION_STALE", "STALE", "FAILED", "ARCHIVED", "COMPLETED"):
            raise RuntimeError(
                f"Cannot submit verification for audit run '{audit_run_id}' in state '{run['status']}'."
            )
        primary_conv_id = str(run["agent_conversation_id"] or "").strip()
        if primary_conv_id and primary_conv_id.lower() == clean_conv_id.lower():
            raise RuntimeError(
                "Independence violation: verifier_conversation_id must be a separate conversation from the primary audit conversation."
            )

        vrun = conn.execute(
            "SELECT * FROM audit_verification_runs WHERE verification_run_id=? AND audit_run_id=?",
            (verification_run_id, audit_run_id),
        ).fetchone()
        if not vrun:
            raise RuntimeError(
                f"Verification run '{verification_run_id}' not found for audit run '{audit_run_id}'."
            )
        if vrun["status"] in ("FINALIZED", "COMPLETED", "STALE", "ARCHIVED"):
            raise RuntimeError(
                f"Verification run '{verification_run_id}' is already in terminal/stale state '{vrun['status']}'."
            )

        existing_sub_count = int(
            conn.execute(
                "SELECT COUNT(*) FROM finding_verification_results WHERE verification_run_id=?",
                (verification_run_id,),
            ).fetchone()[0]
            or 0
        )
        vrun_keys = vrun.keys()
        prior_sub_count = int(vrun["submission_count"] or 0) if "submission_count" in vrun_keys else 0
        if prior_sub_count >= 1 or existing_sub_count > 0:
            raise RuntimeError(
                f"Verification run '{verification_run_id}' has already received a verification submission; "
                "duplicate or overwriting submissions for the same verification_run_id are forbidden."
            )
        if vrun["status"] == "FAILED":
            raise RuntimeError(
                f"Verification run '{verification_run_id}' is already in terminal/stale state '{vrun['status']}'."
            )

        recorded_v_conv = str(vrun["verifier_conversation_id"] or "").strip()
        if recorded_v_conv and recorded_v_conv != clean_conv_id:
            raise RuntimeError(
                f"Verifier conversation mismatch for '{verification_run_id}': "
                f"expected '{recorded_v_conv}', got '{clean_conv_id}'."
            )

        project_key = str(run["project_key"])
        proj = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
        repo_path = Path(proj["repo_path"]) if proj and proj["repo_path"] else None

        # Handle any verifier-discovered candidate findings first (audit_snapshots remains strictly immutable)
        discovered_items = verifier_discovered_findings or []
        dropped_discoveries = 0
        if discovered_items:
            prior_disc_count = int(
                conn.execute(
                    """SELECT COUNT(*) FROM candidate_findings
                       WHERE run_id=? AND source_origin='VERIFIER_DISCOVERED'
                         AND COALESCE(discovered_in_verification_run_id, '') != ?""",
                    (audit_run_id, verification_run_id),
                ).fetchone()[0]
                or 0
            )
            if verification_run_id.endswith("-DISC") or prior_disc_count > 0:
                # Recursive discovery stays forbidden, but it never costs the submission its verdicts: the extra
                # findings are dropped and counted, and the verdicts are recorded as usual (ADR 0016 §0). A whole
                # submission refused here left the run at VERIFICATION_NOT_SUBMITTED after three attempts.
                dropped_discoveries = len(discovered_items)
                discovered_items = []
                record_event(
                    conn,
                    "VERIFICATION_DISCOVERED_DROPPED",
                    project_key=project_key,
                    run_id=audit_run_id,
                    level="WARNING",
                    details={
                        "dropped": dropped_discoveries,
                        "verification_run_id": verification_run_id,
                        "reason": "recursive follow-up discovery is forbidden",
                    },
                    jsonl_path=jsonl_path,
                )

        duplicate_discoveries: list[str] = []
        from agi_maestro.db import run_check_ids, run_scope

        allowed_check_ids = run_check_ids(run)
        # A diff-scope run reports only findings that cite a changed line (ADR 0014 §5): a verifier-discovered
        # finding outside them is dropped and counted, never an error, exactly as a primary candidate is.
        scope = run_scope(run)
        out_of_scope_discoveries = 0
        for d_idx, raw_disc in enumerate(discovered_items):
            disc = validate_finding_item(raw_disc, d_idx, allowed_check_ids=allowed_check_ids)
            if not disc.get("file_path") or disc.get("line_start") is None or disc.get("line_end") is None:
                raise ValueError(
                    f"verifier_discovered_findings[{d_idx}] is missing required evidence location (file_path, line_start, line_end)."
                )
            ok_loc, _, norm_p = validate_raw_evidence_location(
                disc["file_path"], disc["line_start"], disc["line_end"]
            )
            if not ok_loc:
                raise ValueError(f"verifier_discovered_findings[{d_idx}] has malformed location: {norm_p}")
            if scope is not None:
                from agi_maestro.audit_scope import finding_in_scope

                if not finding_in_scope(disc, scope):
                    out_of_scope_discoveries += 1
                    continue
            fp = _compute_finding_fingerprint_local(project_key, disc)
            disc_cid = disc["finding_id"]
            # The fingerprint is what says a discovery is the same defect as a candidate the run holds; a reused id
            # does not. A discovery that reuses a primary id with a new fingerprint is a different defect, so the id
            # (and the candidate id built from it) gets a free suffix instead of being dropped by the unique key.
            if conn.execute(
                "SELECT 1 FROM candidate_findings WHERE run_id=? AND fingerprint=?", (audit_run_id, fp)
            ).fetchone() is not None:
                duplicate_discoveries.append(str(disc_cid))
                continue
            disc_cid = _free_candidate_finding_id(conn, audit_run_id, disc_cid)
            cand_pk = f"CAND-{audit_run_id}-{disc_cid}"
            f_sha = compute_file_blob_hash(repo_path, norm_p)
            ev_sha = compute_source_excerpt_sha_for_candidate(repo_path, disc)

            cur = conn.execute(
                """INSERT OR IGNORE INTO candidate_findings(
                    candidate_id, candidate_finding_id, run_id, project_key,
                    snapshot_id, base_commit_sha, fingerprint, title, category, check_id, subcategory,
                    evidence_class,
                    severity, confidence, file_path, symbol, line_start, line_end,
                    evidence, impact, recommendation, file_sha256, evidence_sha256,
                    source_origin, discovered_by_conversation_id, discovered_in_verification_run_id, status
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'VERIFIER_DISCOVERED',?,?,'CANDIDATE')""",
                (
                    cand_pk,
                    disc_cid,
                    audit_run_id,
                    project_key,
                    vrun["snapshot_id"],
                    vrun["base_commit_sha"],
                    fp,
                    disc["title"],
                    disc["category"],
                    disc["check_id"],
                    disc["subcategory"],
                    disc["evidence_class"],
                    disc["severity"],
                    disc["confidence"],
                    norm_p,
                    disc["symbol"],
                    disc["line_start"],
                    disc["line_end"],
                    disc["evidence"],
                    disc["impact"],
                    disc["recommendation"],
                    f_sha,
                    ev_sha,
                    clean_conv_id,
                    verification_run_id,
                ),
            )
            if cur.rowcount == 0:
                duplicate_discoveries.append(str(disc_cid))

        if out_of_scope_discoveries:
            conn.execute(
                "UPDATE audit_runs SET out_of_scope_count = COALESCE(out_of_scope_count, 0) + ? WHERE run_id=?",
                (out_of_scope_discoveries, audit_run_id),
            )
            record_event(
                conn,
                "OUT_OF_SCOPE_FINDINGS_DROPPED",
                project_key=project_key,
                run_id=audit_run_id,
                level="WARNING",
                details={
                    "dropped": out_of_scope_discoveries,
                    "source": "VERIFIER_DISCOVERED",
                    "scope_base": scope.get("base") if scope else None,
                },
                jsonl_path=jsonl_path,
            )

        known_candidates = {
            str(r["candidate_finding_id"]): dict(r)
            for r in conn.execute(
                "SELECT * FROM candidate_findings WHERE run_id=?",
                (audit_run_id,),
            ).fetchall()
        }

        in_scope = {
            str(r["candidate_finding_id"])
            for r in _select_candidates_for_verification_run(conn, audit_run_id, verification_run_id)
        }
        # Validate all submitted candidate_finding_ids exist in known_candidates
        for idx, res in enumerate(verification_results):
            cid = str(res["candidate_finding_id"]).strip()
            if cid not in known_candidates:
                raise ValueError(
                    f"Unknown candidate_finding_id '{cid}' at index {idx} for audit_run_id '{audit_run_id}'."
                )
            discovered_here = (
                str(known_candidates[cid].get("source_origin") or "") == "VERIFIER_DISCOVERED"
                and str(known_candidates[cid].get("discovered_in_verification_run_id") or "") == verification_run_id
            )  # held back for the -DISC follow-up below, never decided here
            if cid not in in_scope and not discovered_here:
                raise ValueError(
                    f"Candidate '{cid}' is not part of verification run '{verification_run_id}' "
                    "(already finalized by another verification, or out of this run's scope)."
                )
            cand_meta = known_candidates[cid]
            if (
                str(cand_meta.get("source_origin") or "") == "VERIFIER_DISCOVERED"
                and str(cand_meta.get("discovered_in_verification_run_id") or "") not in ("", verification_run_id)
                and str(cand_meta.get("discovered_by_conversation_id") or "").strip() == clean_conv_id
            ):
                raise RuntimeError(
                    f"Independence violation: verifier_conversation_id '{clean_conv_id}' discovered candidate '{cid}' "
                    "and cannot act as its own second-pass verifier."
                )
            verdict = str(res.get("verdict") or "").strip().upper()
            allowed_verdicts = allowed_verdicts_for(cand_meta)
            if verdict not in allowed_verdicts:
                # An ADVISORY on a check without E4, or any verdict an E4 candidate does not take, is refused exactly
                # like an unknown verdict (ADR 0014 §3).
                raise ValueError(
                    f"Invalid verdict '{verdict}' for candidate '{cid}' "
                    f"(evidence class {str(cand_meta.get('evidence_class') or 'E2')}; "
                    f"allowed: {', '.join(allowed_verdicts)})."
                )
            sev = str(res.get("verified_severity") or "").strip().upper()
            if sev not in ALLOWED_SEVERITIES:
                raise ValueError(f"Invalid verified_severity '{sev}' for candidate '{cid}'.")
            conf = str(res.get("verified_confidence") or "").strip().upper()
            if conf not in ALLOWED_CONFIDENCES:
                raise ValueError(f"Invalid verified_confidence '{conf}' for candidate '{cid}'.")

            for req_str in ("technical_rationale", "remediation_review", "acceptance_criteria"):
                if not str(res.get(req_str) or "").strip():
                    raise ValueError(f"Missing or empty '{req_str}' for candidate '{cid}'.")

            corrected_claim = str(res.get("corrected_claim") or "").strip() or None
            if verdict == "PARTIALLY_CONFIRMED" and not corrected_claim:
                raise ValueError(
                    f"Candidate '{cid}' has verdict PARTIALLY_CONFIRMED and requires a non-empty 'corrected_claim'."
                )

            src_ev = res.get("source_evidence")
            if src_ev is None and verdict in LOCATION_OPTIONAL_VERDICTS:
                # An advisory may cite no location at all (repository-wide, ADR 0014 §3), and NOT_PLAUSIBLE is a
                # rejection with no finding: `null` and `{}` both mean "no reference to check", and the
                # deterministic gate in finalization skips it for the same reason.
                src_ev = {}
            if not isinstance(src_ev, dict):
                raise ValueError(f"Missing required 'source_evidence' object for candidate '{cid}'.")
            if verdict in LOCATION_OPTIONAL_VERDICTS and not str(src_ev.get("file_path") or "").strip():
                src_ev = {}
            else:
                ok_ev, code_ev, norm_or_err = validate_raw_evidence_location(
                    src_ev.get("file_path"),
                    src_ev.get("line_start"),
                    src_ev.get("line_end"),
                )
                if not ok_ev:
                    raise ValueError(
                        f"Malformed source_evidence for candidate '{cid}' ({code_ev}): {norm_or_err}"
                    )

            reviewed_hashes = res.get("reviewed_file_hashes") or {}
            if not isinstance(reviewed_hashes, dict):
                raise ValueError(f"reviewed_file_hashes for '{cid}' must be an object.")

            rem_safe_bool, _ = is_remediation_safe(
                cand_meta["recommendation"],
                str(res["remediation_review"]),
                res.get("remediation_safe"),
            )
            # Stored as given; finalization decides whether the merge is valid (an unusable pointer is ignored).
            duplicate_of = str(res.get("duplicate_of") or "").strip() or None
            if duplicate_of == cid:
                duplicate_of = None

            conn.execute(
                """INSERT INTO finding_verification_results(
                    candidate_finding_id, verification_run_id, audit_run_id,
                    verdict, verified_severity, verified_confidence,
                    technical_rationale, corrected_claim, source_evidence_json,
                    remediation_review, remediation_safe, acceptance_criteria,
                    evidence_validation_status, reviewed_file_hashes_json, duplicate_of
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,'PENDING',?,?)""",
                (
                    cid,
                    verification_run_id,
                    audit_run_id,
                    verdict,
                    sev,
                    conf,
                    str(res["technical_rationale"]).strip(),
                    corrected_claim,
                    json.dumps(src_ev, ensure_ascii=False, sort_keys=True),
                    str(res["remediation_review"]).strip(),
                    1 if rem_safe_bool else 0,
                    str(res["acceptance_criteria"]).strip(),
                    json.dumps(reviewed_hashes, ensure_ascii=False, sort_keys=True),
                    duplicate_of,
                ),
            )
            is_self_discovered_in_same_run = (
                str(cand_meta.get("source_origin") or "") == "VERIFIER_DISCOVERED"
                and (
                    str(cand_meta.get("discovered_in_verification_run_id") or "") == verification_run_id
                    or str(cand_meta.get("discovered_by_conversation_id") or "").strip() == clean_conv_id
                )
            )
            if not is_self_discovered_in_same_run:
                conn.execute(
                    "UPDATE candidate_findings SET status=?, updated_at=CURRENT_TIMESTAMP WHERE run_id=? AND candidate_finding_id=?",
                    (verdict, audit_run_id, cid),
                )

        # Update audit_verification_runs metadata (never invent model_id or agent_id; never trust caller-supplied model_id as runtime-verified)
        vrun_keys_set = set(vrun.keys())
        existing_model_source = (
            str(vrun["verifier_model_source"] or "UNVERIFIED")
            if "verifier_model_source" in vrun_keys_set
            else "UNVERIFIED"
        )
        # A model the runtime or the dispatcher attested is immutable: a caller-supplied model id never replaces it,
        # because the attestation status alone would then vouch for a model nobody attested.
        if existing_model_source in ("RUNTIME_ATTESTED", "DISPATCHER") and vrun["verifier_model_id"]:
            v_model = str(vrun["verifier_model_id"]).strip()
            v_model_source = existing_model_source
        elif meta.get("verifier_model_id"):
            v_model = str(meta["verifier_model_id"]).strip()
            v_model_source = "CALLER_CLAIMED_UNVERIFIED"
        else:
            v_model = vrun["verifier_model_id"]
            v_model_source = existing_model_source
        v_agent = str(meta["verifier_agent_id"]).strip() if meta.get("verifier_agent_id") else vrun["verifier_agent_id"]
        inv_mech = str(meta.get("invocation_mechanism") or vrun["invocation_mechanism"] or "mcp_direct").strip()
        subagents = int(meta.get("actual_subagent_invocations") or vrun["subagent_invocations"] or 0)

        conn.execute(
            """UPDATE audit_verification_runs
               SET status='RUNNING',
                   verifier_conversation_id=?,
                   verifier_model_id=?,
                   verifier_model_source=?,
                   verifier_agent_id=?,
                   invocation_mechanism=?,
                   subagent_invocations=?,
                   submission_count=COALESCE(submission_count, 0) + 1,
                   submitted_at=CURRENT_TIMESTAMP,
                   started_at=COALESCE(started_at, CURRENT_TIMESTAMP)
               WHERE verification_run_id=? AND COALESCE(submission_count, 0) = 0""",
            (clean_conv_id, v_model, v_model_source, v_agent, inv_mech, subagents, verification_run_id),
        )
        if conn.execute("SELECT changes()").fetchone()[0] != 1:
            raise RuntimeError(
                f"Verification run '{verification_run_id}' received a concurrent submission; this one is discarded."
            )
        conn.execute(
            """UPDATE verification_dispatch_queue
               SET status='RUNNING', verifier_conversation_id=?, updated_at=CURRENT_TIMESTAMP
               WHERE verification_run_id=? AND status NOT IN ('COMPLETED')""",
            (clean_conv_id, verification_run_id),
        )
        if str(run["status"]) != "READY_FOR_REVIEW":
            transition_audit_run_status(conn, audit_run_id, "VERIFICATION_RUNNING")

        submitted_ids = {
            str(r["candidate_finding_id"])
            for r in conn.execute(
                "SELECT candidate_finding_id FROM finding_verification_results WHERE verification_run_id=?",
                (verification_run_id,),
            ).fetchall()
        }
        required_candidate_ids = {
            cid
            for cid, cmeta in known_candidates.items()
            if str(cmeta.get("status") or "") != "ARCHIVED"
            and not (
                str(cmeta.get("source_origin") or "") == "VERIFIER_DISCOVERED"
                and str(cmeta.get("discovered_in_verification_run_id") or "") == verification_run_id
            )
            and not (
                cmeta.get("canonical_finding_id")
                and str(cmeta.get("status") or "") in ("CONFIRMED", "PARTIALLY_CONFIRMED", "REJECTED")
                and cid not in submitted_ids
            )
            # An advisory verdict is a decision, even when the cap left the candidate without a canonical finding:
            # a follow-up round is never asked to decide it again (ADR 0014 §3).
            and not (
                str(cmeta.get("status") or "") in ADVISORY_RESOLVED_STATUSES
                and cid not in submitted_ids
            )
        }
        unresolved_ids = sorted(required_candidate_ids - submitted_ids)

        record_event(
            conn,
            "VERIFICATION_RESULTS_SUBMITTED",
            project_key=project_key,
            run_id=audit_run_id,
            details={
                "verification_run_id": verification_run_id,
                "verifier_conversation_id": clean_conv_id,
                "submitted_count": len(verification_results),
                "total_candidates": len(known_candidates),
                "unresolved_candidate_ids": unresolved_ids,
            },
            jsonl_path=jsonl_path,
        )
        conn.commit()

    return {
        "audit_run_id": audit_run_id,
        "verification_run_id": verification_run_id,
        "verifier_conversation_id": clean_conv_id,
        "status": "VERIFICATION_RUNNING",
        "submitted_count": len(verification_results),
        "total_candidates": len(known_candidates),
        "unresolved_candidate_ids": unresolved_ids,
        "all_candidates_resolved": len(unresolved_ids) == 0,
        # Discoveries of a defect the run already holds, by fingerprint, are not re-added: they are listed here.
        "duplicate_discoveries": duplicate_discoveries,
        # Discoveries a follow-up ('-DISC') run submitted: dropped, never added, and recorded as an event.
        "dropped_discoveries": dropped_discoveries,
    }


def get_verification_status(
    db_path: Path,
    *,
    audit_run_id: str,
    verification_run_id: str | None = None,
) -> dict[str, Any]:
    """Return full verification status and counts (`agimaestro_get_verification_status`)."""
    from agi_maestro.db import connect

    with connect(db_path) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (audit_run_id,)).fetchone()
        if not run:
            raise RuntimeError(f"Unknown audit_run_id: {audit_run_id}")
        if verification_run_id:
            vrun = conn.execute(
                "SELECT * FROM audit_verification_runs WHERE verification_run_id=? AND audit_run_id=?",
                (verification_run_id, audit_run_id),
            ).fetchone()
        else:
            vrun = conn.execute(
                "SELECT * FROM audit_verification_runs WHERE audit_run_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (audit_run_id,),
            ).fetchone()
        if not vrun:
            raise RuntimeError(f"No verification run found for audit_run_id: {audit_run_id}")

        vrun_id = str(vrun["verification_run_id"])
        cand_rows = conn.execute(
            "SELECT candidate_finding_id, status, source_origin, canonical_finding_id FROM candidate_findings WHERE run_id=?",
            (audit_run_id,),
        ).fetchall()
        res_rows = conn.execute(
            "SELECT candidate_finding_id, verdict, evidence_validation_status FROM finding_verification_results WHERE verification_run_id=?",
            (vrun_id,),
        ).fetchall()
        q_row = conn.execute(
            "SELECT * FROM verification_dispatch_queue WHERE verification_run_id=?",
            (vrun_id,),
        ).fetchone()
        pending_vruns = conn.execute(
            """SELECT verification_run_id, status FROM audit_verification_runs
               WHERE audit_run_id=? AND status NOT IN ('FINALIZED', 'COMPLETED', 'ARCHIVED')
               ORDER BY created_at DESC, rowid DESC""",
            (audit_run_id,),
        ).fetchall()
        m_row = conn.execute(
            "SELECT * FROM audit_quality_metrics WHERE audit_run_id=?",
            (audit_run_id,),
        ).fetchone()

    candidate_count = len(cand_rows)
    verdict_counts = {
        "CONFIRMED": 0,
        "PARTIALLY_CONFIRMED": 0,
        "REJECTED": 0,
        "UNVERIFIABLE": 0,
        "ADVISORY": 0,
        "PLAUSIBLE": 0,
        "NOT_PLAUSIBLE": 0,
    }
    ev_statuses: set[str] = set()
    resolved_ids: set[str] = set()

    for r in res_rows:
        resolved_ids.add(str(r["candidate_finding_id"]))
        v = str(r["verdict"])
        if v in verdict_counts:
            verdict_counts[v] += 1
        ev_statuses.add(str(r["evidence_validation_status"]))

    pending_discovered_ids = [
        str(c["candidate_finding_id"])
        for c in cand_rows
        if str(c["source_origin"] or "") == "VERIFIER_DISCOVERED"
        and str(c["status"] or "") == "CANDIDATE"
        and not c["canonical_finding_id"]
    ]
    pending_followup_vrun_id = str(pending_vruns[0]["verification_run_id"]) if pending_vruns else None
    followup_pending = bool(
        pending_discovered_ids
        or (pending_followup_vrun_id and pending_followup_vrun_id != vrun_id)
    )

    unverified_cand_count = sum(
        1
        for c in cand_rows
        # An advisory verdict is a decision (``ADVISORY_RESOLVED_STATUSES``), capped or not: a candidate the noise cap
        # left without a canonical finding is not work the follow-up still owes, or the run never stops reading
        # PENDING (ADR 0014 §3).
        if str(c["status"] or "") not in ("ARCHIVED", "REJECTED", *ADVISORY_RESOLVED_STATUSES)
        and not c["canonical_finding_id"]
        and str(c["candidate_finding_id"]) not in resolved_ids
    )
    # Count unresolved candidates, not "all candidates of the run minus results of this verification run":
    # a follow-up (-DISC) run only resolves the discovered candidates.
    unresolved_count = max(
        0,
        unverified_cand_count,
        len(pending_discovered_ids),
    )
    if not res_rows and candidate_count > 0:
        overall_ev_status = "PENDING"
    elif "FABRICATED_REFERENCE" in ev_statuses:
        overall_ev_status = "FABRICATED_REFERENCE"
    elif "FAILED" in ev_statuses or "INVALID" in ev_statuses:
        overall_ev_status = "FAILED"
    elif "UNVERIFIABLE" in ev_statuses:
        overall_ev_status = "UNVERIFIABLE"
    elif "STALE" in ev_statuses or run["status"] == "VERIFICATION_STALE":
        overall_ev_status = "STALE"
    elif "PENDING" in ev_statuses or unresolved_count > 0 or followup_pending:
        overall_ev_status = "PENDING"
    else:
        overall_ev_status = "PASSED"

    dispatch_info = {
        "job_id": str(q_row["job_id"]) if q_row else None,
        "queue_status": str(q_row["status"]) if q_row else None,
        "dispatch_attempt": int(q_row["attempt_count"]) if q_row else int(vrun["dispatch_attempt"] or 0),
        "max_attempts": int(q_row["max_attempts"]) if q_row else 3,
        "lease_owner": q_row["lease_owner"] if q_row else None,
        "lease_expires_at": q_row["lease_expires_at"] if q_row else None,
        "verifier_conversation_id": vrun["verifier_conversation_id"],
        "last_error_code": (q_row["last_error_code"] if q_row and q_row["last_error_code"] else vrun["error_code"]),
        "last_error_message": (q_row["last_error_message"] if q_row and q_row["last_error_message"] else vrun["error_message"]),
    }

    return {
        "audit_run_id": audit_run_id,
        "verification_run_id": vrun_id,
        "audit_status": str(run["status"]),
        "verification_lifecycle_state": str(vrun["status"]),
        "candidate_count": candidate_count,
        "confirmed_count": verdict_counts["CONFIRMED"],
        "partially_confirmed_count": verdict_counts["PARTIALLY_CONFIRMED"],
        "rejected_count": verdict_counts["REJECTED"],
        "unverifiable_count": verdict_counts["UNVERIFIABLE"],
        # The advisory path (ADR 0014 §3): ADVISORY came in as a candidate, PLAUSIBLE as an advisory, and
        # NOT_PLAUSIBLE is counted with the rejections.
        "advisory_count": verdict_counts["ADVISORY"] + verdict_counts["PLAUSIBLE"],
        "not_plausible_count": verdict_counts["NOT_PLAUSIBLE"],
        "unresolved_count": unresolved_count,
        "followup_verification_pending": followup_pending,
        "pending_followup_verification_run_id": pending_followup_vrun_id,
        "pending_discovered_candidate_ids": pending_discovered_ids,
        "evidence_validation_status": overall_ev_status,
        "verification_trust": derive_verification_trust(run, vrun, db_path=db_path),
        "dispatch_info": dispatch_info,
        "quality_metrics": dict(m_row) if m_row else None,
    }


def _persist_quality_metrics(
    conn: sqlite3.Connection,
    *,
    project_key: str,
    audit_run_id: str,
    verification_run_id: str,
    verifier_model_id: str | None,
    total_primary_candidates: int,
    verifier_discovered_candidates: int,
    confirmed_findings: int,
    partially_confirmed_findings: int,
    rejected_findings: int,
    unverifiable_findings: int,
    evidence_validation_failures: int,
    fabricated_reference_detections: int,
    severity_changes: int,
    confidence_changes: int,
    remediation_proposals_rejected: int,
    dispatch_failures: int,
    verification_duration_seconds: float | None,
    actual_subagent_invocations: int,
    primary_model_id: str | None = None,
    cross_model_verified: int = 0,
    model_attestation_status: str | None = None,
    total_tokens: int = 0,
    requested_model: str | None = None,
    observed_model: str | None = None,
) -> dict[str, Any]:
    if verification_run_id.endswith("-DISC"):
        prev = conn.execute("SELECT * FROM audit_quality_metrics WHERE audit_run_id=?", (audit_run_id,)).fetchone()
        if prev is not None and str(prev["verification_run_id"] or "") != verification_run_id:
            confirmed_findings += int(prev["confirmed_findings"] or 0)
            partially_confirmed_findings += int(prev["partially_confirmed_findings"] or 0)
            rejected_findings += int(prev["rejected_findings"] or 0)
            unverifiable_findings += int(prev["unverifiable_findings"] or 0)
            evidence_validation_failures += int(prev["evidence_validation_failures"] or 0)
            fabricated_reference_detections += int(prev["fabricated_reference_detections"] or 0)
            severity_changes += int(prev["severity_changes"] or 0)
            confidence_changes += int(prev["confidence_changes"] or 0)
            remediation_proposals_rejected += int(prev["remediation_proposals_rejected"] or 0)
            dispatch_failures += int(prev["dispatch_failures"] or 0)
            actual_subagent_invocations += int(prev["actual_subagent_invocations"] or 0)
            total_tokens = int(total_tokens or 0) + int(prev["total_tokens"] or 0)
            verification_duration_seconds = float(verification_duration_seconds or 0) + float(
                prev["verification_duration_seconds"] or 0)
            total_primary_candidates = max(total_primary_candidates, int(prev["total_primary_candidates"] or 0))
            verifier_discovered_candidates = max(verifier_discovered_candidates,
                                                 int(prev["verifier_discovered_candidates"] or 0))
            cross_model_verified = min(int(cross_model_verified), int(prev["cross_model_verified"] or 0))
    total_evaluated = confirmed_findings + partially_confirmed_findings + rejected_findings + unverifiable_findings
    total_all = max(1, total_primary_candidates + verifier_discovered_candidates)
    non_rejected = max(1, confirmed_findings + partially_confirmed_findings)

    finding_precision = (
        round((confirmed_findings + 0.5 * partially_confirmed_findings) / total_evaluated, 4)
        if total_evaluated > 0
        else 1.0
    )
    evidence_accuracy = (
        round(max(0.0, (total_all - evidence_validation_failures) / total_all), 4)
        if (total_primary_candidates + verifier_discovered_candidates) > 0
        else 1.0
    )
    false_positive_rate = (
        round(rejected_findings / total_evaluated, 4)
        if total_evaluated > 0
        else 0.0
    )
    severity_calibration_rate = (
        round(max(0.0, (non_rejected - severity_changes) / non_rejected), 4)
        if (confirmed_findings + partially_confirmed_findings) > 0
        else 1.0
    )
    remediation_safety_rate = (
        round(max(0.0, (non_rejected - remediation_proposals_rejected) / non_rejected), 4)
        if (confirmed_findings + partially_confirmed_findings) > 0
        else 1.0
    )

    # The column keeps its name; the value is now the hash of the protocol the audit ran under (ADR 0013 §4).
    try:
        skill_hash = protocol_hash(VERIFIER_PROTOCOL)[:16]
    except (OSError, RuntimeError, ValueError):
        skill_hash = None  # a missing protocol fails the prompt build; the metric stays honest

    conn.execute(
        """INSERT INTO audit_quality_metrics(
            project_key, audit_run_id, verification_run_id,
            primary_model_id, verifier_model_id, skill_version_hash,
            total_primary_candidates, verifier_discovered_candidates,
            confirmed_findings, partially_confirmed_findings,
            rejected_findings, unverifiable_findings,
            evidence_validation_failures, fabricated_reference_detections,
            severity_changes, confidence_changes,
            remediation_proposals_rejected, dispatch_failures,
            verification_duration_seconds, actual_subagent_invocations,
            finding_precision, evidence_accuracy, false_positive_rate,
            severity_calibration_rate, remediation_safety_rate,
            cross_model_verified, model_attestation_status,
            total_tokens, requested_model, observed_model
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(audit_run_id) DO UPDATE SET
            verification_run_id=excluded.verification_run_id,
            primary_model_id=excluded.primary_model_id,
            verifier_model_id=excluded.verifier_model_id,
            cross_model_verified=excluded.cross_model_verified,
            model_attestation_status=excluded.model_attestation_status,
            skill_version_hash=excluded.skill_version_hash,
            total_primary_candidates=excluded.total_primary_candidates,
            verifier_discovered_candidates=excluded.verifier_discovered_candidates,
            confirmed_findings=excluded.confirmed_findings,
            partially_confirmed_findings=excluded.partially_confirmed_findings,
            rejected_findings=excluded.rejected_findings,
            unverifiable_findings=excluded.unverifiable_findings,
            evidence_validation_failures=excluded.evidence_validation_failures,
            fabricated_reference_detections=excluded.fabricated_reference_detections,
            severity_changes=excluded.severity_changes,
            confidence_changes=excluded.confidence_changes,
            remediation_proposals_rejected=excluded.remediation_proposals_rejected,
            dispatch_failures=excluded.dispatch_failures,
            verification_duration_seconds=excluded.verification_duration_seconds,
            actual_subagent_invocations=excluded.actual_subagent_invocations,
            finding_precision=excluded.finding_precision,
            evidence_accuracy=excluded.evidence_accuracy,
            false_positive_rate=excluded.false_positive_rate,
            severity_calibration_rate=excluded.severity_calibration_rate,
            remediation_safety_rate=excluded.remediation_safety_rate,
            total_tokens=excluded.total_tokens,
            requested_model=excluded.requested_model,
            observed_model=excluded.observed_model,
            updated_at=CURRENT_TIMESTAMP""",
        (
            project_key,
            audit_run_id,
            verification_run_id,
            primary_model_id,
            verifier_model_id,
            skill_hash,
            total_primary_candidates,
            verifier_discovered_candidates,
            confirmed_findings,
            partially_confirmed_findings,
            rejected_findings,
            unverifiable_findings,
            evidence_validation_failures,
            fabricated_reference_detections,
            severity_changes,
            confidence_changes,
            remediation_proposals_rejected,
            dispatch_failures,
            verification_duration_seconds,
            actual_subagent_invocations,
            finding_precision,
            evidence_accuracy,
            false_positive_rate,
            severity_calibration_rate,
            remediation_safety_rate,
            int(cross_model_verified),
            model_attestation_status,
            int(total_tokens or 0),
            requested_model,
            observed_model,
        ),
    )
    row = conn.execute("SELECT * FROM audit_quality_metrics WHERE audit_run_id=?", (audit_run_id,)).fetchone()
    return dict(row) if row else {}


_MERGE_SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
# A user decision on either side's earlier finding must not be dropped silently by a merge.
_USER_DECIDED_LIFECYCLES = ("DISMISSED", "DEFERRED", "APPROVED", "SUPPRESSED", "SKIPPED")
# How strong a verdict is for a merge (ADR 0014 §3): a defect outranks an advisory, and the two advisory verdicts
# are equal, so an advisory may merge into another advisory or into a defect, never the other way round.
_VERDICT_STRENGTH = {"CONFIRMED": 3, "PARTIALLY_CONFIRMED": 2, "ADVISORY": 1, "PLAUSIBLE": 1}


def _resolve_duplicate_merges(
    conn: Any,
    project_key: str,
    candidates: list[dict[str, Any]],
    results_by_id: dict[str, dict[str, Any]],
    evidence_rejected: Any,
    verification_run_id: str,
    conv_id: str,
) -> tuple[dict[str, str], list[dict[str, str]]]:
    """Which candidates the verifier marked as duplicates (``duplicate_of``) are merged: both must be promoted in
    this verification (confirmed, partially confirmed or an advisory, evidence accepted, not held back for the
    follow-up), the target must not itself point elsewhere (no chains or cycles) nor be weaker than the duplicate
    (the merged finding keeps the target's verification status), and neither earlier finding may carry a user
    decision. Anything else is ignored and both candidates are promoted as before."""
    from agi_maestro.db import find_finding_by_fingerprint

    cand_by_id = {str(c["candidate_finding_id"]): c for c in candidates if str(c["status"]) != "ARCHIVED"}

    def promotable(cid: str) -> bool:
        c, res = cand_by_id.get(cid), results_by_id.get(cid)
        if c is None or res is None or cid in evidence_rejected:
            return False
        held_back = str(c.get("source_origin") or "") == "VERIFIER_DISCOVERED" and (
            str(c.get("discovered_in_verification_run_id") or "") == verification_run_id
            or str(c.get("discovered_by_conversation_id") or "").strip() == conv_id
        )
        return not held_back and str(res["verdict"]) in _VERDICT_STRENGTH

    merge_into: dict[str, str] = {}
    ignored: list[dict[str, str]] = []
    for cid, res in sorted(results_by_id.items()):
        target = str(res.get("duplicate_of") or "").strip()
        if not target or not promotable(cid):
            continue
        reason = None
        if target == cid:
            reason = "points at itself"
        elif not promotable(target):
            reason = "target is not a decided candidate of this verification"
        elif str(results_by_id[target].get("duplicate_of") or "").strip():
            reason = "target is itself marked as a duplicate"
        elif _VERDICT_STRENGTH[str(results_by_id[target]["verdict"])] < _VERDICT_STRENGTH[str(res["verdict"])]:
            reason = "the target's verdict is weaker than the duplicate's"
        else:
            for side, side_cid in (("duplicate", cid), ("target", target)):
                earlier = find_finding_by_fingerprint(
                    conn, project_key, cand_by_id[side_cid], fingerprint=str(cand_by_id[side_cid]["fingerprint"])
                )
                if earlier is not None and str(earlier["lifecycle"]) in _USER_DECIDED_LIFECYCLES:
                    reason = f"the {side}'s earlier finding is {earlier['lifecycle']}"
                    break
        if reason:
            ignored.append({"candidate_finding_id": cid, "duplicate_of": target, "reason": reason})
        else:
            merge_into[cid] = target
    return merge_into, ignored


def _apply_duplicate_merges(
    conn: Any,
    project_key: str,
    audit_run_id: str,
    candidates: list[dict[str, Any]],
    results_by_id: dict[str, dict[str, Any]],
    merge_into: dict[str, str],
    promoted_fid: dict[str, str],
) -> list[dict[str, str]]:
    """Fold each duplicate into its target's finding: the higher verified severity wins, the rationale names the
    merged candidate, and an earlier open finding of the duplicate is archived (it is now tracked by the target)."""
    from agi_maestro.db import find_finding_by_fingerprint

    cand_by_id = {str(c["candidate_finding_id"]): c for c in candidates}
    merged: list[dict[str, str]] = []
    for dup_cid, target_cid in sorted(merge_into.items()):
        canonical_fid = promoted_fid.get(target_cid)
        if not canonical_fid:
            continue
        c, res = cand_by_id[dup_cid], results_by_id[dup_cid]
        canon = conn.execute("SELECT * FROM findings WHERE finding_id=?", (canonical_fid,)).fetchone()
        severity = str(canon["severity"])
        dup_sev = str(res["verified_severity"])
        if _MERGE_SEVERITY_RANK.get(dup_sev, 0) > _MERGE_SEVERITY_RANK.get(severity, 0):
            severity = dup_sev
        rationale = (str(canon["technical_rationale"] or "").rstrip()
                     + f"\n[Merged duplicate {dup_cid}: {c['title']}]").strip()
        conn.execute(
            "UPDATE findings SET severity=?, technical_rationale=?, updated_at=CURRENT_TIMESTAMP WHERE finding_id=?",
            (severity, rationale, canonical_fid),
        )
        conn.execute(
            """INSERT INTO finding_history(finding_id, project_key, run_id, from_lifecycle, to_lifecycle, actor, reason,
                   evidence_hash, file_blob_hash) VALUES(?, ?, ?, ?, ?, 'verifier', ?, ?, ?)""",
            (canonical_fid, project_key, audit_run_id, canon["lifecycle"], canon["lifecycle"],
             f"DUPLICATE_MERGED:{dup_cid}", canon["evidence_hash"], canon["file_blob_hash"]),
        )
        earlier = find_finding_by_fingerprint(
            conn, project_key, c, fingerprint=str(c["fingerprint"]), exclude_finding_id=canonical_fid
        )
        if earlier is not None and str(earlier["lifecycle"]) in ("OPEN", "STALE", "REJECTED"):
            conn.execute(
                # last_seen_run_id is kept: the report of this run lists the merged finding once, not the old row.
                "UPDATE findings SET lifecycle='ARCHIVED', execution_eligible=0, updated_at=CURRENT_TIMESTAMP "
                "WHERE finding_id=?",
                (earlier["finding_id"],),
            )
            conn.execute(
                """INSERT INTO finding_history(finding_id, project_key, run_id, from_lifecycle, to_lifecycle, actor,
                       reason, evidence_hash, file_blob_hash) VALUES(?, ?, ?, ?, 'ARCHIVED', 'verifier', ?, ?, ?)""",
                (earlier["finding_id"], project_key, audit_run_id, earlier["lifecycle"],
                 f"MERGED_AS_DUPLICATE_OF:{canonical_fid}", earlier["evidence_hash"], earlier["file_blob_hash"]),
            )
        conn.execute(
            "UPDATE candidate_findings SET status=?, canonical_finding_id=?, updated_at=CURRENT_TIMESTAMP "
            "WHERE candidate_id=?",
            (str(res["verdict"]), canonical_fid, c["candidate_id"]),
        )
        merged.append({"candidate_finding_id": dup_cid, "merged_into": canonical_fid, "target": target_cid})
    return merged


def _run_runs_program_check(run: Any, check_id: str) -> bool:
    """Whether the run's profile includes a program check (ADR 0014 §5): its stored ``profile_json``, else its profile
    name. A run recorded before profiles existed ran every program check, as before."""
    from agi_maestro.audit_catalog import CatalogError, resolve_profile
    from agi_maestro.db import run_profile_json

    resolved = run_profile_json(run)
    if resolved is None:
        try:
            name = str(run["profile"] or "").strip()
        except (KeyError, IndexError):
            name = ""
        if not name:
            return True
        try:
            resolved = resolve_profile(name)
        except CatalogError:
            return True
    return check_id in [str(c) for c in resolved.get("program_checks") or []]


def _no_location_evidence_check() -> dict[str, Any]:
    """The evidence result of a verdict that cites no location at all (ADR 0014 §3).

    A repository-wide advisory has no file and no lines, so there is nothing to check and nothing to fabricate; and
    ``NOT_PLAUSIBLE`` is a rejection with no finding, so it is never an evidence failure either. It is not a failure:
    the gate only runs when the result cites a location.
    """
    return {
        "passed": True,
        "status": "PASSED",
        "code": "NO_LOCATION",
        "reason": "The advisory cites no location; there is no reference to check.",
        "fabricated_reference": False,
        "stale": False,
    }


def _advisory_rank(result: Any) -> tuple[int, int]:
    """The rank of an advisory for the noise cap: verified severity first, then verified confidence (ADR 0014 §3)."""
    severity_rank = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    confidence_rank = {"CONFIRMED": 3, "LIKELY": 2, "SPECULATIVE": 1}
    return (
        severity_rank.get(str(_candidate_value(result, "verified_severity") or "").upper(), 0),
        confidence_rank.get(str(_candidate_value(result, "verified_confidence") or "").upper(), 0),
    )


def _candidate_fully_located(candidate: Any) -> bool:
    """Whether a candidate cites a full location: a file and both lines (ADR 0014 §3)."""
    return (
        bool(str(_candidate_value(candidate, "file_path") or "").strip())
        and _candidate_value(candidate, "line_start") is not None
        and _candidate_value(candidate, "line_end") is not None
    )


def _advisory_stored_location(
    candidate: dict[str, Any], source_evidence: dict[str, Any]
) -> tuple[str | None, str | None, int | None, int | None, str]:
    """The location and excerpt an advisory's finding stores (ADR 0014 §3).

    Only validated coordinates are stored: the verifier's own when it cites a location, the candidate's when the
    verifier cites none and the candidate has a full location (the gate checked it), and nothing at all when neither
    has one. An unvalidated candidate path or line is never stored.
    """
    verifier_path = normalize_path_str(source_evidence.get("file_path")) or None
    if verifier_path:
        line_start = source_evidence.get("line_start")
        line_end = source_evidence.get("line_end")
        excerpt = str(source_evidence.get("excerpt") or source_evidence.get("evidence_excerpt") or "").strip()
        return (
            verifier_path,
            effective_evidence_symbol(source_evidence, candidate),
            int(line_start) if line_start is not None else None,
            int(line_end) if line_end is not None else None,
            excerpt,
        )
    if _candidate_fully_located(candidate):
        return (
            normalize_path_str(candidate.get("file_path")) or None,
            str(candidate.get("symbol") or "").strip() or None,
            int(candidate["line_start"]),
            int(candidate["line_end"]),
            str(candidate.get("evidence") or "").strip(),
        )
    return None, None, None, None, ""


def _advisory_stays_closed(conn: Any, project_key: str, candidate: dict[str, Any]) -> bool:
    """Whether an advisory candidate's finding is already decided and stays that way (ADR 0014 §3).

    A re-detected advisory whose stored finding is DISMISSED, SUPPRESSED or DEFERRED is updated as before and keeps
    its lifecycle, so it takes no slot of the run's noise cap: the cap counts open advisories only. A suppressed
    advisory is the learning rule's, exactly as a dismissed one is the user's (ADR 0016 §5).
    """
    from agi_maestro.db import find_finding_by_fingerprint

    existing = find_finding_by_fingerprint(
        conn, project_key, candidate, fingerprint=str(candidate["fingerprint"])
    )
    return existing is not None and str(existing["lifecycle"]) in ("DISMISSED", "SUPPRESSED", "DEFERRED")


def _advisories_already_kept(conn: Any, audit_run_id: str) -> int:
    """How many open advisories the run already kept: what is left of the noise cap (ADR 0014 §3).

    The closed lifecycles are the one list ``advisories.list_open_advisories`` uses, and the placeholders are built
    from it, so a lifecycle added to it is counted here too. A suppressed advisory is the learning rule's, exactly as
    a dismissed one is the user's, so it takes no slot (ADR 0016 §5).
    """
    closed = ", ".join("?" for _ in CLOSED_ADVISORY_LIFECYCLES)
    return int(
        conn.execute(
            "SELECT COUNT(*) FROM findings WHERE run_id=? AND evidence_class='E4' "
            f"AND advisory_origin IS NOT NULL AND lifecycle NOT IN ({closed})",
            (audit_run_id, *CLOSED_ADVISORY_LIFECYCLES),
        ).fetchone()[0]
        or 0
    )


def finalize_verified_report(
    db_path: Path,
    *,
    audit_run_id: str,
    verification_run_id: str,
    jsonl_path: Path | None = None,
    require_cross_model: bool = False,
    app_home: Path | None = None,
) -> dict[str, Any]:
    """Enforce deterministic evidence and verification gates and promote canonical findings in one transaction.

    ``app_home`` is the data directory the run belongs to, when the caller has it: the merge pass's remote embedding
    provider reads its key file from there (ADR 0021 §5), and without it the platform's default directory is used.
    """
    from agi_maestro.db import (
        _parse_timestamp,
        compute_evidence_hash,
        compute_file_blob_hash,
        connect,
        find_finding_by_fingerprint,
        record_event,
    )
    from agi_maestro.review import generate_review_report

    with connect(db_path) as conn:
        run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (audit_run_id,)).fetchone()
        if not run:
            raise RuntimeError(f"Audit run '{audit_run_id}' not found.")
        if run["status"] in ("VERIFICATION_STALE", "STALE"):
            raise RuntimeError(f"Cannot finalize stale audit run '{audit_run_id}' (status={run['status']}).")
        if run["status"] in ("FAILED", "ARCHIVED"):
            raise RuntimeError(f"Cannot finalize failed/archived audit run '{audit_run_id}' (status={run['status']}).")

        vrun = conn.execute(
            "SELECT * FROM audit_verification_runs WHERE verification_run_id=? AND audit_run_id=?",
            (verification_run_id, audit_run_id),
        ).fetchone()
        if not vrun:
            raise RuntimeError(
                f"Verification run '{verification_run_id}' not found for audit run '{audit_run_id}'."
            )
        # Only a submitted verification that is still running can be finalized: finalizing again would reopen
        # findings the user already decided on (SKIP), or re-check a repository that the approved fixes changed.
        if str(vrun["status"]) not in ("RUNNING", "EVIDENCE_VALIDATION"):
            raise RuntimeError(
                f"Verification run '{verification_run_id}' cannot be finalized in state '{vrun['status']}' "
                "(already finalized, superseded or failed)."
            )

        conv_id = str(vrun["verifier_conversation_id"] or "").strip()
        if not is_valid_conversation_id(conv_id):
            raise RuntimeError(
                "Cannot finalize verified report: valid verifier_conversation_id metadata is missing."
            )
        if run["agent_conversation_id"] and str(run["agent_conversation_id"]).strip().lower() == conv_id.lower():
            raise RuntimeError(
                "Cannot finalize verified report: verifier_conversation_id must differ from primary audit conversation."
            )

        project_key = str(run["project_key"])
        proj = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
        if not proj:
            raise RuntimeError(f"Project '{project_key}' not found.")
        repo_path = Path(proj["repo_path"])

        # Transition to EVIDENCE_VALIDATION while running deterministic gates
        if run["status"] != "READY_FOR_REVIEW":
            transition_audit_run_status(conn, audit_run_id, "EVIDENCE_VALIDATION")
            conn.execute(
                "UPDATE audit_verification_runs SET status='EVIDENCE_VALIDATION' WHERE verification_run_id=?",
                (verification_run_id,),
            )

        candidates = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM candidate_findings WHERE run_id=? ORDER BY candidate_finding_id",
                (audit_run_id,),
            ).fetchall()
        ]
        results_by_id = {
            str(r["candidate_finding_id"]): dict(r)
            for r in conn.execute(
                "SELECT * FROM finding_verification_results WHERE verification_run_id=?",
                (verification_run_id,),
            ).fetchall()
        }
        q_row = conn.execute(
            "SELECT * FROM verification_dispatch_queue WHERE verification_run_id=?",
            (verification_run_id,),
        ).fetchone()
        dispatch_failures = max(0, int(q_row["attempt_count"] or 1) - 1) if q_row else 0

        # Gate 1: Every required candidate must have a final verification result. An advisory verdict is a decision,
        # even when the cap left the candidate without a canonical finding, so it is never unresolved (ADR 0014 §3).
        unresolved = [
            str(c["candidate_finding_id"])
            for c in candidates
            if str(c["candidate_finding_id"]) not in results_by_id
            and str(c["status"]) != "ARCHIVED"
            and not (
                str(c.get("source_origin") or "") == "VERIFIER_DISCOVERED"
                and (
                    str(c.get("discovered_in_verification_run_id") or "") == verification_run_id
                    or str(c.get("discovered_by_conversation_id") or "").strip() == conv_id
                )
            )
            and not (
                c.get("canonical_finding_id")
                and str(c.get("status") or "") in ("CONFIRMED", "PARTIALLY_CONFIRMED", "REJECTED")
            )
            and str(c.get("status") or "") != "REJECTED"
            and str(c.get("status") or "") not in ADVISORY_RESOLVED_STATUSES
        ]
        if unresolved:
            err_msg = f"Unresolved candidate findings lack verification verdicts: {unresolved}"
            _transition_unless_under_review(conn, audit_run_id, "VERIFICATION_FAILED", error=err_msg)
            conn.execute(
                "UPDATE audit_verification_runs SET status='FAILED', error_code='INCOMPLETE_VERIFICATION', error_message=? WHERE verification_run_id=?",
                (err_msg, verification_run_id),
            )
            _fail_verification_queue(conn, verification_run_id, "INCOMPLETE_VERIFICATION", err_msg)
            conn.commit()
            raise RuntimeError(err_msg)

        # Gate 2: UNVERIFIABLE findings must block finalization until resolved or archived
        unverifiable = [
            str(c["candidate_finding_id"])
            for c in candidates
            if str(c["status"]) != "ARCHIVED"
            and str(c["candidate_finding_id"]) in results_by_id
            and results_by_id[str(c["candidate_finding_id"])]["verdict"] == "UNVERIFIABLE"
        ]
        if unverifiable:
            err_msg = (
                f"UNVERIFIABLE findings block canonical finalization until resolved or archived: {unverifiable}"
            )
            _transition_unless_under_review(conn, audit_run_id, "VERIFICATION_FAILED", error=err_msg)
            conn.execute(
                "UPDATE audit_verification_runs SET status='FAILED', error_code='UNVERIFIABLE_FINDINGS', error_message=? WHERE verification_run_id=?",
                (err_msg, verification_run_id),
            )
            _fail_verification_queue(conn, verification_run_id, "UNVERIFIABLE_FINDINGS", err_msg)
            conn.commit()
            raise RuntimeError(err_msg)

        # Gate 3: Snapshot consistency check (HEAD SHA and snapshot files)
        relevant_files: list[str] = []
        for c in candidates:
            if c.get("file_path"):
                relevant_files.append(str(c["file_path"]))
            res = results_by_id.get(str(c["candidate_finding_id"]))
            if res:
                ev_obj = json.loads(str(res["source_evidence_json"] or "{}"))
                if ev_obj.get("file_path"):
                    relevant_files.append(str(ev_obj["file_path"]))

        consistency = verify_snapshot_consistency(
            conn,
            repo_path=repo_path,
            run_id=audit_run_id,
            relevant_files=relevant_files,
        )
        if not consistency["consistent"]:
            stale_msg = f"Audit snapshot is stale ({consistency['code']}): {consistency['reason']}"
            _transition_unless_under_review(conn, audit_run_id, "VERIFICATION_STALE", error=stale_msg)
            conn.execute(
                "UPDATE audit_verification_runs SET status='STALE', error_code=?, error_message=? WHERE verification_run_id=?",
                (consistency["code"], stale_msg, verification_run_id),
            )
            _fail_verification_queue(conn, verification_run_id, str(consistency["code"]), stale_msg)
            # Findings already promoted by an earlier verification of this run keep their state.
            conn.execute(
                "UPDATE candidate_findings SET status='STALE', updated_at=CURRENT_TIMESTAMP WHERE run_id=? AND canonical_finding_id IS NULL",
                (audit_run_id,),
            )
            record_event(
                conn,
                "VERIFICATION_MARKED_STALE",
                project_key=project_key,
                run_id=audit_run_id,
                level="WARNING",
                details={"verification_run_id": verification_run_id, **consistency},
                jsonl_path=jsonl_path,
            )
            conn.commit()
            raise RuntimeError(stale_msg)

        snap_row = conn.execute("SELECT * FROM audit_snapshots WHERE run_id=?", (audit_run_id,)).fetchone()
        snap_keys = snap_row.keys() if snap_row else ()
        snapshot_info = {
            "snapshot_id": str(snap_row["snapshot_id"]),
            "base_commit_sha": str(snap_row["base_commit_sha"]),
            "working_tree_hash": str(snap_row["working_tree_hash"]),
            "file_hashes": json.loads(str(snap_row["file_hashes_json"] or "{}")),
            "snapshot_complete": (
                bool(int(snap_row["snapshot_complete"]))
                if ("snapshot_complete" in snap_keys and snap_row["snapshot_complete"] is not None)
                else True
            ),
            "incomplete_reason": snap_row["incomplete_reason"] if "incomplete_reason" in snap_keys else None,
        }

        # Gate 4: Deterministic Evidence Verification Gate & Remediation Safety Gate
        primary_candidates_count = sum(1 for c in candidates if c["source_origin"] == "PRIMARY")
        discovered_candidates_count = sum(1 for c in candidates if c["source_origin"] == "VERIFIER_DISCOVERED")
        confirmed_count = 0
        partial_count = 0
        rejected_count = 0
        unverifiable_count = 0
        advisory_count = 0
        evidence_failures = 0
        fabricated_detections = 0
        severity_changes = 0
        confidence_changes = 0
        remediation_rejections = 0
        remediation_safety_by_cid: dict[str, tuple[bool, str]] = {}

        gate_failure_error: tuple[str, str, bool] | None = None  # (code, message, is_stale)
        # K3: a confirmed finding whose verifier evidence fails the gate (e.g. a quote that is not in the code) is
        # rejected on its own; the rest of the report survives but the run is marked as an evidence anomaly.
        evidence_rejected: dict[str, dict[str, str]] = {}

        for c in candidates:
            cid = str(c["candidate_finding_id"])
            if str(c["status"]) == "ARCHIVED" or cid not in results_by_id:
                continue
            res = results_by_id[cid]
            verdict = str(res["verdict"])
            ev_obj = json.loads(str(res["source_evidence_json"] or "{}"))
            rev_hashes = json.loads(str(res["reviewed_file_hashes_json"] or "{}"))
            # An advisory verdict produces an E4 finding; it may cite no location at all (ADR 0014 §3).
            advisory_verdict = verdict in ADVISORY_FINDING_VERDICTS
            # NOT_PLAUSIBLE is a rejection with no finding: it is never an evidence failure or a fabricated reference.
            no_evidence_verdict = verdict == "NOT_PLAUSIBLE"
            candidate_located = (
                bool(str(c.get("file_path") or "").strip())
                and c.get("line_start") is not None
                and c.get("line_end") is not None
            )
            verifier_located = bool(str(ev_obj.get("file_path") or "").strip())

            if verdict == "CONFIRMED":
                confirmed_count += 1
            elif verdict == "PARTIALLY_CONFIRMED":
                partial_count += 1
            elif verdict == "REJECTED":
                rejected_count += 1
            elif verdict == "UNVERIFIABLE":
                unverifiable_count += 1
            elif verdict == "NOT_PLAUSIBLE":
                # Counted like a rejection: the advisory was reviewed and not kept (ADR 0014 §3).
                rejected_count += 1
            elif advisory_verdict:
                advisory_count += 1

            if verdict in ("CONFIRMED", "PARTIALLY_CONFIRMED"):
                if str(res["verified_severity"]) != str(c["severity"]):
                    severity_changes += 1
                if str(res["verified_confidence"]) != str(c["confidence"]):
                    confidence_changes += 1

            # Check primary candidate for fabricated references even if rejected. An advisory that cites no location
            # has nothing to check, so the gate does not run for it; NOT_PLAUSIBLE is a rejection with no finding and
            # is never an evidence failure.
            if no_evidence_verdict or (advisory_verdict and not candidate_located):
                primary_ev_check = _no_location_evidence_check()
            else:
                primary_ev_check = validate_single_finding_evidence(
                    repo_path=repo_path,
                    snapshot_info=snapshot_info,
                    candidate=c,
                    source_evidence={
                        "file_path": c.get("file_path"),
                        "line_start": c.get("line_start"),
                        "line_end": c.get("line_end"),
                        "symbol": c.get("symbol"),
                    },
                    _allow_candidate_excerpt_fallback=True,
                )
            if no_evidence_verdict:
                ev_check = _no_location_evidence_check()
            elif advisory_verdict and not verifier_located:
                # The verifier cites no location: the candidate's own location is the only one that may be stored,
                # and only when it passes the same deterministic check (ADR 0014 §3). A fabricated candidate
                # location therefore rejects the advisory instead of being stored unvalidated.
                ev_check = primary_ev_check if candidate_located else _no_location_evidence_check()
            else:
                ev_check = validate_single_finding_evidence(
                    repo_path=repo_path,
                    snapshot_info=snapshot_info,
                    candidate=c,
                    source_evidence=ev_obj,
                    reviewed_file_hashes=rev_hashes,
                )

            if primary_ev_check.get("fabricated_reference") or ev_check.get("fabricated_reference"):
                fabricated_detections += 1

            rem_ok, rem_reason = is_remediation_safe(
                str(c["recommendation"]),
                str(res["remediation_review"]),
                bool(res["remediation_safe"]),
            )
            remediation_safety_by_cid[cid] = (rem_ok, rem_reason)
            if not rem_ok:
                remediation_rejections += 1

            if verdict in ("CONFIRMED", "PARTIALLY_CONFIRMED"):
                if not ev_check["passed"]:
                    evidence_failures += 1
                    conn.execute(
                        """UPDATE finding_verification_results
                           SET evidence_validation_status=?, evidence_validation_details_json=?
                           WHERE verification_run_id=? AND candidate_finding_id=?""",
                        (
                            ev_check["status"],
                            json.dumps(ev_check, ensure_ascii=False, sort_keys=True),
                            verification_run_id,
                            cid,
                        ),
                    )
                    if bool(ev_check.get("stale", False)):
                        # the repository changed under the audit: a run-level condition, not one bad finding
                        if gate_failure_error is None:
                            gate_failure_error = (
                                str(ev_check["code"]),
                                f"Deterministic evidence gate failed for '{cid}' ({ev_check['code']}): {ev_check['reason']}",
                                True,
                            )
                    else:
                        if verdict == "CONFIRMED":
                            confirmed_count -= 1
                        else:
                            partial_count -= 1
                        rejected_count += 1
                        if str(res["verified_severity"]) != str(c["severity"]):
                            severity_changes -= 1
                        if str(res["verified_confidence"]) != str(c["confidence"]):
                            confidence_changes -= 1
                        evidence_rejected[cid] = {
                            "code": str(ev_check["code"]),
                            "reason": str(ev_check.get("reason") or "")[:500],
                            "title": str(c.get("title") or ""),
                            "file_path": str(c.get("file_path") or ""),
                        }
                else:
                    conn.execute(
                        """UPDATE finding_verification_results
                           SET evidence_validation_status='PASSED', evidence_validation_details_json=?
                           WHERE verification_run_id=? AND candidate_finding_id=?""",
                        (
                            json.dumps(ev_check, ensure_ascii=False, sort_keys=True),
                            verification_run_id,
                            cid,
                        ),
                    )

            elif advisory_verdict:
                # An advisory is kept only when the location it cites (if any) passes the same deterministic check as
                # E2: a cited location must exist and no fabricated excerpt is allowed (ADR 0014 §3).
                if not ev_check["passed"]:
                    evidence_failures += 1
                    conn.execute(
                        """UPDATE finding_verification_results
                           SET evidence_validation_status=?, evidence_validation_details_json=?
                           WHERE verification_run_id=? AND candidate_finding_id=?""",
                        (
                            ev_check["status"],
                            json.dumps(ev_check, ensure_ascii=False, sort_keys=True),
                            verification_run_id,
                            cid,
                        ),
                    )
                    if bool(ev_check.get("stale", False)):
                        # the repository changed under the audit: a run-level condition, not one bad advisory,
                        # exactly as the CONFIRMED branch decides it
                        if gate_failure_error is None:
                            gate_failure_error = (
                                str(ev_check["code"]),
                                f"Deterministic evidence gate failed for '{cid}' ({ev_check['code']}): {ev_check['reason']}",
                                True,
                            )
                    else:
                        advisory_count -= 1
                        evidence_rejected[cid] = {
                            "code": str(ev_check["code"]),
                            "reason": str(ev_check.get("reason") or "")[:500],
                            "title": str(c.get("title") or ""),
                            "file_path": str(c.get("file_path") or ""),
                        }
                else:
                    conn.execute(
                        """UPDATE finding_verification_results
                           SET evidence_validation_status='PASSED', evidence_validation_details_json=?
                           WHERE verification_run_id=? AND candidate_finding_id=?""",
                        (
                            json.dumps(ev_check, ensure_ascii=False, sort_keys=True),
                            verification_run_id,
                            cid,
                        ),
                    )

            else:
                # REJECTED finding: record evidence status without blocking finalization
                rec_status = "FABRICATED_REFERENCE" if primary_ev_check.get("fabricated_reference") else "PASSED"
                if rec_status == "FABRICATED_REFERENCE":
                    evidence_failures += 1
                conn.execute(
                    """UPDATE finding_verification_results
                       SET evidence_validation_status=?, evidence_validation_details_json=?
                       WHERE verification_run_id=? AND candidate_finding_id=?""",
                    (
                        rec_status,
                        json.dumps(primary_ev_check, ensure_ascii=False, sort_keys=True),
                        verification_run_id,
                        cid,
                    ),
                )

        start_dt = _parse_timestamp(vrun["started_at"]) or _parse_timestamp(vrun["created_at"])
        duration_sec = (
            round(max(0.0, (datetime.now(timezone.utc) - start_dt).total_seconds()), 3)
            if start_dt
            else 0.0
        )

        # Cross-model independence check (ADR 0011 §3): every finding is judged against its own author, not against
        # the run's primary model. A primary-origin finding's author is the run's primary model; a
        # verifier-discovered finding's author is the verifier that discovered it.
        run_keys = set(run.keys()) if hasattr(run, "keys") else set()
        vrun_keys = set(vrun.keys()) if hasattr(vrun, "keys") else set()
        primary_model = (
            str(run["primary_model"]).strip()
            if ("primary_model" in run_keys and run["primary_model"])
            else ""
        )
        verifier_model = (
            str(vrun["verifier_model_id"]).strip()
            if ("verifier_model_id" in vrun_keys and vrun["verifier_model_id"])
            else ""
        )
        verifier_attest = (
            str(vrun["verifier_attestation_status"]).strip()
            if ("verifier_attestation_status" in vrun_keys and vrun["verifier_attestation_status"])
            else ""
        )

        from agi_maestro.discovery import latest_snapshot
        from agi_maestro.dispatch_bridge import candidate_author_models, verifier_attested_model

        snapshot = latest_snapshot(db_path)
        primary_family = _independence_family(primary_model, snapshot)
        verifier_family = _independence_family(verifier_model, snapshot)
        verifier_attested = verifier_attested_model(db_path, vrun)
        candidate_by_id = {str(c["candidate_finding_id"]): c for c in candidates}
        finding_levels: dict[str, IndependenceLevel] = {}
        for cid, candidate in candidate_by_id.items():
            # The weakest level over every possible author: a model that verifies findings of a pass it ran itself
            # is not independent of them, whatever the run's recorded primary model is.
            candidate_authors_of = candidate_author_models(db_path, run, candidate)
            finding_levels[cid] = (
                _weakest_independence_level(independence(one, verifier_attested) for one in candidate_authors_of)
                if candidate_authors_of and verifier_attested is not None
                else IndependenceLevel.NONE
            )
        # The run's level is the weakest level of the findings it decided: a self-discovered candidate is held back
        # for the follow-up verification, so it is not one of this run's findings.
        run_independence_level = _weakest_independence_level(
            finding_levels[cid]
            for cid in results_by_id
            if cid in finding_levels
            and str(candidate_by_id[cid]["status"]) != "ARCHIVED"
            and not _is_self_discovered(candidate_by_id[cid], verification_run_id, conv_id)
        )
        cross_ok = run_independence_level is not IndependenceLevel.NONE
        cross_msg = (
            "Cross-model independence verified: every finding was verified by a model independent of its author "
            f"(weakest level {run_independence_level.value})."
            if cross_ok
            else "Model independence failed: at least one finding was verified by a model that is not independent "
                 "of its author (weakest level NONE)."
        )

        # Check if any confirmed or partially confirmed finding is CRITICAL
        has_confirmed_critical = False
        for c in candidates:
            cid = str(c["candidate_finding_id"])
            if cid in results_by_id and cid not in evidence_rejected:
                res = results_by_id[cid]
                if res["verdict"] in ("CONFIRMED", "PARTIALLY_CONFIRMED"):
                    if str(res["verified_severity"]).upper() == "CRITICAL" or str(c["severity"]).upper() == "CRITICAL":
                        has_confirmed_critical = True
                        break

        if has_confirmed_critical and not cross_ok:
            err_msg = (
                f"Cannot finalize verified report: Confirmed CRITICAL findings require independent cross-model verification. "
                f"Primary model: '{primary_model or 'UNSPECIFIED'}', Verifier model: '{verifier_model or 'UNSPECIFIED'}', "
                f"Verifier attestation: '{verifier_attest or 'UNATTESTED'}'. Reason: {cross_msg}"
            )
            if require_cross_model:
                _transition_unless_under_review(conn, audit_run_id, "VERIFICATION_FAILED", error=err_msg)
                conn.execute(
                    "UPDATE audit_verification_runs SET status='FAILED', error_code='CROSS_MODEL_INDEPENDENCE_REQUIRED', error_message=? WHERE verification_run_id=?",
                    (err_msg, verification_run_id),
                )
                _fail_verification_queue(conn, verification_run_id, "CROSS_MODEL_INDEPENDENCE_REQUIRED", err_msg)
                record_event(
                    conn,
                    "CROSS_MODEL_INDEPENDENCE_FAILED",
                    project_key=project_key,
                    run_id=audit_run_id,
                    level="ERROR",
                    details={
                        "verification_run_id": verification_run_id,
                        "primary_model": primary_model,
                        "verifier_model": verifier_model,
                        "attestation_status": verifier_attest,
                        "error_message": err_msg,
                    },
                    jsonl_path=jsonl_path,
                )
                conn.commit()
                raise RuntimeError(err_msg)
            else:
                record_event(
                    conn,
                    "CROSS_MODEL_INDEPENDENCE_UNVERIFIED",
                    project_key=project_key,
                    run_id=audit_run_id,
                    level="WARNING",
                    details={
                        "verification_run_id": verification_run_id,
                        "primary_model": primary_model,
                        "verifier_model": verifier_model,
                        "attestation_status": verifier_attest,
                        "reason": cross_msg,
                    },
                    jsonl_path=jsonl_path,
                )

        # A failed follow-up (-DISC) round must not fold its partial counts into the run's metrics.
        persist_metrics = not (verification_run_id.endswith("-DISC") and gate_failure_error is not None)
        metrics = {} if not persist_metrics else _persist_quality_metrics(
            conn,
            project_key=project_key,
            audit_run_id=audit_run_id,
            verification_run_id=verification_run_id,
            verifier_model_id=vrun["verifier_model_id"],
            total_primary_candidates=primary_candidates_count,
            verifier_discovered_candidates=discovered_candidates_count,
            confirmed_findings=confirmed_count,
            partially_confirmed_findings=partial_count,
            rejected_findings=rejected_count,
            unverifiable_findings=unverifiable_count,
            evidence_validation_failures=evidence_failures,
            fabricated_reference_detections=fabricated_detections,
            severity_changes=severity_changes,
            confidence_changes=confidence_changes,
            remediation_proposals_rejected=remediation_rejections,
            dispatch_failures=dispatch_failures,
            verification_duration_seconds=duration_sec,
            actual_subagent_invocations=int(vrun["subagent_invocations"] or 0),
            primary_model_id=primary_model or None,
            cross_model_verified=1 if cross_ok else 0,
            model_attestation_status=verifier_attest or None,
            total_tokens=int(vrun["total_tokens"] or 0) if "total_tokens" in vrun_keys else 0,
            requested_model=(vrun["requested_model"] if "requested_model" in vrun_keys else None) or None,
            observed_model=(vrun["observed_model"] if "observed_model" in vrun_keys else None) or None,
        )

        if gate_failure_error is not None:
            err_code, err_msg, is_stale = gate_failure_error
            target_audit_state = "VERIFICATION_STALE" if is_stale else "VERIFICATION_FAILED"
            target_vrun_state = "STALE" if is_stale else "FAILED"
            _transition_unless_under_review(conn, audit_run_id, target_audit_state, error=err_msg)
            conn.execute(
                "UPDATE audit_verification_runs SET status=?, error_code=?, error_message=?, completed_at=CURRENT_TIMESTAMP WHERE verification_run_id=?",
                (target_vrun_state, err_code, err_msg, verification_run_id),
            )
            # do not leave the queue job looking alive for a run that has failed
            conn.execute(
                """UPDATE verification_dispatch_queue
                   SET status='FAILED', last_error_code=?, last_error_message=?, lease_owner=NULL, lease_token=NULL,
                       lease_expires_at=NULL, updated_at=CURRENT_TIMESTAMP
                   WHERE verification_run_id=? AND status IN ('RUNNING', 'CLAIMED', 'DISPATCHING')""",
                (err_code, err_msg[:500], verification_run_id),
            )
            record_event(
                conn,
                "EVIDENCE_GATE_FAILED",
                project_key=project_key,
                run_id=audit_run_id,
                level="ERROR",
                details={
                    "verification_run_id": verification_run_id,
                    "error_code": err_code,
                    "error_message": err_msg,
                },
                jsonl_path=jsonl_path,
            )
            conn.commit()
            raise RuntimeError(err_msg)

        if evidence_rejected:
            prev_row = conn.execute("SELECT evidence_anomaly_json FROM audit_runs WHERE run_id=?", (audit_run_id,)).fetchone()
            try:
                merged = json.loads(prev_row[0]) if prev_row and prev_row[0] else {}
                merged = merged if isinstance(merged, dict) else {}
            except (TypeError, ValueError):
                merged = {}
            merged.update(evidence_rejected)
            conn.execute(
                "UPDATE audit_runs SET evidence_anomaly_json=? WHERE run_id=?",
                (json.dumps(merged, ensure_ascii=False, sort_keys=True), audit_run_id),
            )
            record_event(
                conn,
                "EVIDENCE_ANOMALY_FINDINGS_REJECTED",
                project_key=project_key,
                run_id=audit_run_id,
                level="WARNING",
                details={"verification_run_id": verification_run_id, "rejected": evidence_rejected},
                jsonl_path=jsonl_path,
            )

        # Gate 5: All checks passed -> Promote canonical findings in one atomic transaction!
        promotion_stats = {
            "total_received": len(candidates),
            "unique_in_run": len(candidates),
            "inserted_open": 0,
            "updated_open": 0,
            "suppressed_dismissed": 0,
            "reopened_dismissed": 0,
            # A suppressed finding reopens and stays suppressed by the same rule as a manual dismissal
            # (ADR 0016 §5).
            "suppressed_suppressed": 0,
            "reopened_suppressed": 0,
            "reopened_regression": 0,
            "preserved_deferred": 0,
            "confirmed_count": confirmed_count,
            "partially_confirmed_count": partial_count,
            "rejected_count": rejected_count,
            "advisory_count": advisory_count,
            "advisories_kept": 0,
            "advisories_capped": 0,
            "promoted_from_advisory": 0,
        }
        canonical_ids: list[str] = []
        pending_discovered_candidate_ids: list[str] = []
        merge_into, merges_ignored = _resolve_duplicate_merges(
            conn, project_key, candidates, results_by_id, evidence_rejected, verification_run_id, conv_id
        )
        promoted_fid: dict[str, str] = {}
        # The findings this finalization reopens because their code changed materially (ADR 0016 §5). They stay open
        # for this run: `learning.apply_rules` never suppresses them again on the evidence they just lost.
        reopened_material_change: set[str] = set()

        # The noise cap (ADR 0014 §3): at most `[audit] max_advisories` advisories are kept per run, ranked by
        # verified severity and then confidence. The rest are not stored as findings; the run records how many the
        # cap dropped. The budget counts what this audit run already kept, so a follow-up (-DISC) round cannot
        # exceed it.
        from agi_maestro.audit_catalog import CatalogError, max_advisories

        try:
            advisory_cap = max_advisories()
        except CatalogError:
            advisory_cap = 10
        already_kept = _advisories_already_kept(conn, audit_run_id)
        advisory_budget = max(0, advisory_cap - already_kept)
        # A duplicate is not an advisory of its own: it is merged into its target's finding, so only a target (or a
        # standalone advisory) takes a cap slot, and a duplicate whose target is capped is dropped with it.
        advisory_duplicates: dict[str, list[str]] = {}
        for dup_cid, target_cid in merge_into.items():
            if str(results_by_id[dup_cid]["verdict"]) in ADVISORY_FINDING_VERDICTS:
                advisory_duplicates.setdefault(target_cid, []).append(dup_cid)
        advisory_cids = [
            str(c["candidate_finding_id"])
            for c in candidates
            if str(c["status"]) != "ARCHIVED"
            and str(c["candidate_finding_id"]) in results_by_id
            and str(results_by_id[str(c["candidate_finding_id"])]["verdict"]) in ADVISORY_FINDING_VERDICTS
            and str(c["candidate_finding_id"]) not in evidence_rejected
            and str(c["candidate_finding_id"]) not in merge_into
            and not _is_self_discovered(c, verification_run_id, conv_id)
            # The cap counts open advisories only: a re-detected advisory whose finding stays DISMISSED or DEFERRED
            # is updated as before and takes no slot.
            and not _advisory_stays_closed(conn, project_key, c)
        ]
        ranked_advisories = sorted(
            advisory_cids, key=lambda one: _advisory_rank(results_by_id[one]), reverse=True
        )
        advisory_kept = set(ranked_advisories[:advisory_budget])
        advisory_dropped = [cid for cid in ranked_advisories if cid not in advisory_kept]
        # A duplicate is dropped with its capped target, and the pair counts once: it is one advisory, not two.
        advisory_dropped_duplicates = [
            dup for target in advisory_dropped for dup in advisory_duplicates.get(target, [])
        ]

        # The run's resolved profile, read once: it is what says whether a rubric added, enabled or supplied text
        # for a check (ADR 0016 §5), which the finding records in `rubric_source`.
        from agi_maestro.db import run_profile_json
        from agi_maestro import rubrics as rubrics_mod

        resolved_profile = run_profile_json(run)

        for c in candidates:
            cid = str(c["candidate_finding_id"])
            if str(c["status"]) == "ARCHIVED":
                continue
            is_self_discovered = (
                str(c.get("source_origin") or "") == "VERIFIER_DISCOVERED"
                and (
                    str(c.get("discovered_in_verification_run_id") or "") == verification_run_id
                    or str(c.get("discovered_by_conversation_id") or "").strip() == conv_id
                )
            )
            if is_self_discovered:
                # HIGH-03: Verifier-discovered findings cannot be self-confirmed in the same verification conversation.
                conn.execute(
                    """UPDATE candidate_findings
                       SET status='CANDIDATE', canonical_finding_id=NULL, updated_at=CURRENT_TIMESTAMP
                       WHERE candidate_id=?""",
                    (c["candidate_id"],),
                )
                pending_discovered_candidate_ids.append(cid)
                continue

            if cid not in results_by_id:
                if c.get("canonical_finding_id"):
                    canonical_ids.append(str(c["canonical_finding_id"]))
                continue
            if cid in merge_into:
                continue  # merged into the finding of the candidate it duplicates, after this loop

            res = results_by_id[cid]
            verdict = str(res["verdict"])
            fp = str(c["fingerprint"])
            ev_obj = json.loads(str(res["source_evidence_json"] or "{}"))

            if cid in evidence_rejected:
                # Not promoted; an earlier canonical finding with the same fingerprint keeps its state untouched.
                conn.execute(
                    "UPDATE candidate_findings SET status='REJECTED', updated_at=CURRENT_TIMESTAMP WHERE candidate_id=?",
                    (c["candidate_id"],),
                )
                continue

            if cid in advisory_dropped:
                # Over the run's noise cap: not stored as a finding, only counted (ADR 0014 §3).
                conn.execute(
                    "UPDATE candidate_findings SET status=?, updated_at=CURRENT_TIMESTAMP WHERE candidate_id=?",
                    (verdict, c["candidate_id"]),
                )
                continue

            existing = find_finding_by_fingerprint(conn, project_key, c, fingerprint=fp)

            if verdict in ("REJECTED", "NOT_PLAUSIBLE"):
                # NOT_PLAUSIBLE is counted like a rejection: the advisory was reviewed and not kept (ADR 0014 §3).
                conn.execute(
                    "UPDATE candidate_findings SET status='REJECTED', updated_at=CURRENT_TIMESTAMP WHERE candidate_id=?",
                    (c["candidate_id"],),
                )
                # A rejection is only news for a finding that is still in play: DISMISSED, DEFERRED, SUPPRESSED,
                # APPROVED, RESOLVED and ARCHIVED are the user's (or a rule's) decision, and a later confirmation
                # would reopen REJECTED, so overwriting them loses that decision.
                if existing is not None and str(existing["lifecycle"]) in ("OPEN", "STALE", "SKIPPED", "REJECTED"):
                    prev_lc = str(existing["lifecycle"])
                    conn.execute(
                        """UPDATE findings
                           SET verification_status='REJECTED',
                               execution_eligible=0,
                               lifecycle='REJECTED',
                               verification_run_id=?,
                               verified_by_run_id=?,
                               verifier_conversation_id=?,
                               verified_at=CURRENT_TIMESTAMP,
                               updated_at=CURRENT_TIMESTAMP
                           WHERE finding_id=?""",
                        (verification_run_id, verification_run_id, conv_id, existing["finding_id"]),
                    )
                    conn.execute(
                        """INSERT INTO finding_history(
                            finding_id, project_key, run_id, from_lifecycle, to_lifecycle,
                            actor, reason, evidence_hash, file_blob_hash
                        ) VALUES(?, ?, ?, ?, 'REJECTED', 'verifier', 'REJECTED_BY_SECOND_PASS_VERIFIER', ?, ?)""",
                        (
                            existing["finding_id"],
                            project_key,
                            audit_run_id,
                            prev_lc,
                            existing["evidence_hash"],
                            existing["file_blob_hash"],
                        ),
                    )
                continue

            # CONFIRMED or PARTIALLY_CONFIRMED -> promote to canonical findings table
            is_confirmed = verdict == "CONFIRMED"
            advisory_verdict = verdict in ADVISORY_FINDING_VERDICTS
            if advisory_verdict:
                # Verified as an advisory (ADR 0014 §3): E4, never execution-eligible, and `advisory_origin` says how
                # it arrived - `advisory` for a PLAUSIBLE E4 candidate, `candidate` for an E2 candidate the code
                # alone does not prove.
                v_status = "VERIFIED"
                evidence_class = "E4"
                advisory_origin = "advisory" if verdict == "PLAUSIBLE" else "candidate"
            else:
                v_status = "VERIFIED" if is_confirmed else "PARTIALLY_VERIFIED"
                evidence_class = str(c.get("evidence_class") or "E2")
                advisory_origin = None
            # Remediation safety decouples execution eligibility from finding validity:
            # Confirmed findings are ALWAYS promoted and reviewable, but execution_eligible is False if unsafe
            cid_rem_ok, _ = remediation_safety_by_cid.get(cid, (True, ""))
            eff_rem_safe = bool(int(res.get("remediation_safe") or 0) == 1) and cid_rem_ok
            rem_safe_int = 1 if eff_rem_safe else 0
            # An advisory (E4) is never execution-eligible, whatever the verdict (ADR 0014 §3): it has no APPLY.
            exec_eligible = 1 if (is_confirmed and rem_safe_int == 1 and evidence_class != "E4") else 0

            # Without independent cross-model verification (same model line, unknown or unattested models) a
            # finding stays APPLY-eligible, but only through a human terminal authorization: model_independent=0
            # makes the auto-approval policy refuse it unless the user explicitly allows single-model findings.
            # The level is this finding's own: the verifier against the author of the finding (ADR 0011 §3).
            independence_level = finding_levels.get(cid, IndependenceLevel.NONE)
            model_independent = 1 if independence_level is not IndependenceLevel.NONE else 0

            if advisory_verdict:
                # Only validated coordinates are stored for an advisory (ADR 0014 §3): the verifier's own, the
                # candidate's when the verifier cites none and the gate checked them, or nothing at all.
                eff_file_path, eff_symbol, eff_line_start, eff_line_end, base_evidence = _advisory_stored_location(
                    c, ev_obj
                )
            else:
                eff_file_path = normalize_path_str(ev_obj.get("file_path") or c.get("file_path")) or None
                eff_symbol = effective_evidence_symbol(ev_obj, c)
                raw_line_start = ev_obj.get("line_start") or c["line_start"]
                raw_line_end = ev_obj.get("line_end") or c["line_end"]
                eff_line_start = int(raw_line_start) if raw_line_start is not None else None
                eff_line_end = int(raw_line_end) if raw_line_end is not None else None
                # Gate 4 validated the verifier's excerpt against the snapshot; the primary's quote may be stale.
                base_evidence = str(ev_obj.get("excerpt") or "").strip() or str(c["evidence"])
            corrected = (not is_confirmed and res.get("corrected_claim"))
            eff_evidence = f"{base_evidence} [Corrected Scope: {res['corrected_claim']}]" if corrected else base_evidence
            eff_item = {
                "file_path": eff_file_path,
                "symbol": eff_symbol,
                "line_start": eff_line_start,
                "line_end": eff_line_end,
                # Unchanged basis for confirmed findings (dismissal history matches across runs); a corrected
                # claim changes the hash, so a materially different claim is not suppressed as a duplicate.
                "evidence": f"{c['evidence']} [Corrected Scope: {res['corrected_claim']}]" if corrected else str(c["evidence"]),
            }
            ev_hash = compute_evidence_hash(eff_item)
            blob_hash = compute_file_blob_hash(repo_path, eff_file_path)
            # The rubric source of the finding's check (ADR 0016 §5): a check a rubric added, enabled or supplied
            # text for is never suppressed automatically, so the finding records where it came from.
            rubric_source = rubrics_mod.rubric_source_for(resolved_profile, c["check_id"])

            if existing is None:
                collision = conn.execute(
                    "SELECT finding_id FROM findings WHERE finding_id=?",
                    (cid,),
                ).fetchone()
                finding_id = _compute_canonical_finding_id(project_key, fp) if collision else cid
                conn.execute(
                    """INSERT INTO findings(
                        finding_id, project_key, run_id, fingerprint, title, category, check_id, subcategory,
                        evidence_class, advisory_origin,
                        severity, confidence, file_path, symbol, line_start, line_end,
                        evidence, impact, recommendation, evidence_hash, file_blob_hash,
                        first_seen_run_id, last_seen_run_id, lifecycle,
                        verification_status, execution_eligible, remediation_safe,
                        verification_run_id, verified_by_run_id,
                        verified_at, verifier_conversation_id, evidence_validation_status,
                        snapshot_id, base_commit_sha, acceptance_criteria,
                        remediation_review, technical_rationale, rubric_source
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'OPEN',?,?,?,?,?,CURRENT_TIMESTAMP,?,'PASSED',?,?,?,?,?,?)""",
                    (
                        finding_id,
                        project_key,
                        audit_run_id,
                        fp,
                        c["title"],
                        c["category"],
                        c["check_id"],
                        c["subcategory"],
                        evidence_class,
                        advisory_origin,
                        res["verified_severity"],
                        res["verified_confidence"],
                        eff_file_path,
                        eff_symbol,
                        eff_line_start,
                        eff_line_end,
                        eff_evidence,
                        c["impact"],
                        c["recommendation"],
                        ev_hash,
                        blob_hash,
                        audit_run_id,
                        audit_run_id,
                        v_status,
                        exec_eligible,
                        rem_safe_int,
                        verification_run_id,
                        verification_run_id,
                        conv_id,
                        snapshot_info["snapshot_id"],
                        snapshot_info["base_commit_sha"],
                        res["acceptance_criteria"],
                        res["remediation_review"],
                        res["technical_rationale"],
                        rubric_source,
                    ),
                )
                conn.execute(
                    """INSERT INTO finding_history(
                        finding_id, project_key, run_id, from_lifecycle, to_lifecycle,
                        actor, reason, evidence_hash, file_blob_hash
                    ) VALUES(?, ?, ?, NULL, 'OPEN', 'auditor', 'INITIAL_DISCOVERY', ?, ?)""",
                    (finding_id, project_key, audit_run_id, ev_hash, blob_hash),
                )
                promotion_stats["inserted_open"] += 1
            else:
                finding_id = str(existing["finding_id"])
                prev_lifecycle = str(existing["lifecycle"])
                prev_ev_hash = existing["evidence_hash"]
                prev_blob_hash = existing["file_blob_hash"]

                new_lifecycle = prev_lifecycle
                reason = "SEEN_IN_SUBSEQUENT_RUN"

                if prev_lifecycle in ("DISMISSED", "SUPPRESSED"):
                    # A manual dismissal and an automatic suppression reopen by the same rule (ADR 0016 §5): a
                    # material change of the code at the location, or of the evidence, makes it a new finding.
                    blob_changed = (
                        prev_blob_hash is not None
                        and blob_hash is not None
                        and prev_blob_hash != blob_hash
                    )
                    evidence_changed = prev_ev_hash is not None and prev_ev_hash != ev_hash
                    if blob_changed or evidence_changed:
                        new_lifecycle = "OPEN"
                        reason = (
                            "DISMISSED_REOPENED_MATERIAL_CHANGE"
                            if prev_lifecycle == "DISMISSED"
                            else "SUPPRESSED_REOPENED_MATERIAL_CHANGE"
                        )
                        reopened_material_change.add(finding_id)
                        if prev_lifecycle == "DISMISSED":
                            promotion_stats["reopened_dismissed"] += 1
                        else:
                            promotion_stats["reopened_suppressed"] += 1
                    else:
                        new_lifecycle = prev_lifecycle
                        reason = (
                            "DISMISSED_DUPLICATE_SUPPRESSED"
                            if prev_lifecycle == "DISMISSED"
                            else "SUPPRESSED_DUPLICATE_SUPPRESSED"
                        )
                        exec_eligible = 0
                        if prev_lifecycle == "DISMISSED":
                            promotion_stats["suppressed_dismissed"] += 1
                        else:
                            promotion_stats["suppressed_suppressed"] += 1
                elif prev_lifecycle == "RESOLVED":
                    new_lifecycle = "OPEN"
                    reason = "REGRESSION_REOPENED"
                    promotion_stats["reopened_regression"] += 1
                elif prev_lifecycle == "DEFERRED":
                    new_lifecycle = "DEFERRED"
                    reason = "DEFERRED_PRESERVED"
                    promotion_stats["preserved_deferred"] += 1
                elif prev_lifecycle in ("SKIPPED", "STALE", "OPEN", "REJECTED", "ARCHIVED"):
                    new_lifecycle = "OPEN"
                    reason = "ACTIVE_FINDING_UPDATED"
                    promotion_stats["updated_open"] += 1

                # Promotion (ADR 0014 §3): a later run that produces code evidence for an advisory updates the same
                # finding to the new class. The class and execution eligibility follow this result, never the old row,
                # and the history says the finding was promoted from an advisory.
                promoted_from_advisory = (
                    str(existing["evidence_class"] or "") == "E4" and evidence_class != "E4"
                )
                if promoted_from_advisory:
                    reason = "PROMOTED_FROM_ADVISORY"
                    promotion_stats["promoted_from_advisory"] += 1

                # A finding that stays suppressed keeps the rule that suppressed it; one that reopens (a material
                # change, a regression, a human decision) is no longer the rule's (ADR 0016 §5).
                new_suppression_rule_id = (
                    existing["suppression_rule_id"] if new_lifecycle == "SUPPRESSED" else None
                )

                conn.execute(
                    """UPDATE findings SET
                        run_id=?, title=?, category=?, check_id=?, subcategory=?, evidence_class=?,
                        advisory_origin=?,
                        severity=?, confidence=?,
                        file_path=?, symbol=?, line_start=?, line_end=?,
                        evidence=?, impact=?, recommendation=?,
                        evidence_hash=?, file_blob_hash=?,
                        last_seen_run_id=?, lifecycle=?, suppression_rule_id=?,
                        verification_status=?, execution_eligible=?, remediation_safe=?,
                        verification_run_id=?, verified_by_run_id=?, verified_at=CURRENT_TIMESTAMP,
                        verifier_conversation_id=?, evidence_validation_status='PASSED',
                        snapshot_id=?, base_commit_sha=?,
                        acceptance_criteria=?, remediation_review=?, technical_rationale=?,
                        rubric_source=?,
                        updated_at=CURRENT_TIMESTAMP
                    WHERE finding_id=?""",
                    (
                        audit_run_id,
                        c["title"],
                        c["category"],
                        c["check_id"],
                        c["subcategory"],
                        evidence_class,
                        advisory_origin,
                        res["verified_severity"],
                        res["verified_confidence"],
                        eff_file_path,
                        eff_symbol,
                        eff_line_start,
                        eff_line_end,
                        eff_evidence,
                        c["impact"],
                        c["recommendation"],
                        ev_hash,
                        blob_hash,
                        audit_run_id,
                        new_lifecycle,
                        new_suppression_rule_id,
                        v_status,
                        exec_eligible,
                        rem_safe_int,
                        verification_run_id,
                        verification_run_id,
                        conv_id,
                        snapshot_info["snapshot_id"],
                        snapshot_info["base_commit_sha"],
                        res["acceptance_criteria"],
                        res["remediation_review"],
                        res["technical_rationale"],
                        rubric_source,
                        finding_id,
                    ),
                )
                conn.execute(
                    """INSERT INTO finding_history(
                        finding_id, project_key, run_id, from_lifecycle, to_lifecycle,
                        actor, reason, evidence_hash, file_blob_hash
                    ) VALUES(?, ?, ?, ?, ?, 'auditor', ?, ?, ?)""",
                    (
                        finding_id,
                        project_key,
                        audit_run_id,
                        prev_lifecycle,
                        new_lifecycle,
                        reason,
                        ev_hash,
                        blob_hash,
                    ),
                )

            conn.execute(
                "UPDATE candidate_findings SET status=?, canonical_finding_id=?, updated_at=CURRENT_TIMESTAMP WHERE candidate_id=?",
                (verdict, finding_id, c["candidate_id"]),
            )
            conn.execute(
                "UPDATE findings SET model_independent=?, model_independence_level=? WHERE finding_id=?",
                (model_independent, independence_level.value, finding_id),
            )
            canonical_ids.append(finding_id)
            promoted_fid[cid] = finding_id

        merged = _apply_duplicate_merges(
            conn, project_key, audit_run_id, candidates, results_by_id, merge_into, promoted_fid
        )
        promotion_stats["merged_duplicates"] = len(merged)
        if merged or merges_ignored:
            record_event(
                conn,
                "DUPLICATE_FINDINGS_MERGED",
                project_key=project_key,
                run_id=audit_run_id,
                details={"verification_run_id": verification_run_id, "merged": merged, "ignored": merges_ignored},
                jsonl_path=jsonl_path,
            )

        # The noise cap's record (ADR 0014 §3): the run says how many advisories it did not keep, and the report's
        # Scope section shows the count.
        promotion_stats["advisories_kept"] = len(advisory_kept)
        promotion_stats["advisories_capped"] = len(advisory_dropped)
        if advisory_dropped:
            conn.execute(
                "UPDATE audit_runs SET advisories_capped = COALESCE(advisories_capped, 0) + ? WHERE run_id=?",
                (len(advisory_dropped), audit_run_id),
            )
            record_event(
                conn,
                "ADVISORIES_CAPPED",
                project_key=project_key,
                run_id=audit_run_id,
                level="WARNING",
                details={
                    "verification_run_id": verification_run_id,
                    "cap": advisory_cap,
                    "kept": len(advisory_kept),
                    "dropped": len(advisory_dropped),
                    "dropped_candidate_ids": advisory_dropped,
                    "dropped_duplicate_ids": advisory_dropped_duplicates,
                },
                jsonl_path=jsonl_path,
            )

        if not verification_run_id.endswith("-DISC") and _run_runs_program_check(run, "TEST-CI"):
            # Deterministic, model-free check: a GitHub repository without CI gets one canonical finding.
            from agi_maestro.ci_check import upsert_ci_finding

            ci_fid = upsert_ci_finding(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                verification_run_id=verification_run_id,
                repo_path=repo_path,
                snapshot_id=snapshot_info["snapshot_id"],
                base_commit_sha=snapshot_info["base_commit_sha"],
            )
            if ci_fid and ci_fid not in canonical_ids:
                canonical_ids.append(ci_fid)

        if not verification_run_id.endswith("-DISC"):
            # The run's deterministic tool hits become E1 findings (ADR 0014 §4, step 5a). They are recorded with
            # execution_eligible=1, the CI finding's value: the repair loop re-runs the tool on the fixed tree, so a
            # tool finding's fix is verified by the same deterministic check that found it (ADR 0014 §3, step 5c).
            from agi_maestro.tool_runner import upsert_tool_findings

            for tool_fid in upsert_tool_findings(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                verification_run_id=verification_run_id,
                snapshot_id=snapshot_info["snapshot_id"],
                base_commit_sha=snapshot_info["base_commit_sha"],
                resolved_profile=resolved_profile,
            ):
                if tool_fid not in canonical_ids:
                    canonical_ids.append(tool_fid)

            # The run's benchmark measurements become E1 findings (ADR 0017 §3, "Evidence: E1"). A measurement is a
            # deterministic program result, so it is recorded with execution_eligible=1 like a tool's hit: the repair
            # loop may try to fix it, and the recheck measures again. A run that measured nothing has no row, so this
            # is a no-op for every profile that does not list PERF-BENCH.
            from agi_maestro.benchmarks.findings import upsert_benchmark_findings

            for bench_fid in upsert_benchmark_findings(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                verification_run_id=verification_run_id,
                snapshot_id=snapshot_info["snapshot_id"],
                base_commit_sha=snapshot_info["base_commit_sha"],
                resolved_profile=resolved_profile,
            ):
                if bench_fid not in canonical_ids:
                    canonical_ids.append(bench_fid)

            # The run's UI-RUNTIME document becomes E1 findings (ADR 0017 §2, "Evidence: E1"). The check stores its
            # scrubbed document on the run, so the findings are built from exactly what the browser saw. A finding
            # whose hit carries a verified file pointer is execution_eligible=1 and its fix is accepted by the runtime
            # recheck; one without a pointer stays file-less and is never auto-approved. A run whose check was skipped
            # or unavailable has no document, so this is a no-op for every profile that does not list UI-RUNTIME.
            from agi_maestro.runtime_context.ui_findings import upsert_ui_findings

            for ui_fid in upsert_ui_findings(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                verification_run_id=verification_run_id,
                snapshot_id=snapshot_info["snapshot_id"],
                base_commit_sha=snapshot_info["base_commit_sha"],
                resolved_profile=resolved_profile,
            ):
                if ui_fid not in canonical_ids:
                    canonical_ids.append(ui_fid)

        # Cross-source dedup and drifted fingerprints (ADR 0016 §4): after the tool findings were upserted, the run's
        # current findings that are one defect become one finding that keeps every source. The provider is the one the
        # human's answer selects; until the local provider exists, that is the deterministic method.
        from agi_maestro import embedding_settings, finding_merge

        merge_provider, merge_notice = embedding_settings.provider_for_project(
            conn, project_key, home=app_home
        )
        merge_result = finding_merge.merge_run_findings(
            conn,
            project_key=project_key,
            audit_run_id=audit_run_id,
            repo_path=repo_path,
            provider=merge_provider,
            jsonl_path=jsonl_path,
        )
        promotion_stats["merged_cross_source"] = merge_result["count"]
        # A drift merge onto a dismissed or suppressed finding reopens it on a material change, like the
        # exact-fingerprint branch above (ADR 0016 §5): the learning rules never suppress it again on that evidence.
        for reopened_id in merge_result.get("reopened_material_change") or ():
            reopened_material_change.add(str(reopened_id))
        # The run-level field names the provider that matched, never the per-finding `merge_method` (`family`,
        # `similarity` or `fingerprint_drift`): the two are different things and a report shows both. A provider that
        # fell back while it matched (ADR 0021 §5) is named as the one that served, and the reason is recorded next to
        # it, so the report never claims the remote provider matched when the deterministic method did.
        promotion_stats["match_provider"] = merge_result["provider"]
        promotion_stats["match_model"] = merge_result["model"]
        promotion_stats["match_threshold"] = merge_result["threshold"]
        if merge_result.get("fallback_reason"):
            promotion_stats["match_fallback_reason"] = merge_result["fallback_reason"]
        if merge_notice:
            promotion_stats["merge_notice"] = merge_notice
        for entry in merge_result["merged"]:
            # The merged-away row is archived: it is not one of the run's canonical findings any more, so it is
            # dropped from the list the caller and the event report (ADR 0016 §4).
            if entry["merged"] in canonical_ids:
                canonical_ids.remove(entry["merged"])
            if entry["survivor"] not in canonical_ids:
                canonical_ids.append(entry["survivor"])
        if merge_result["count"]:
            record_event(
                conn,
                "CROSS_SOURCE_FINDINGS_MERGED",
                project_key=project_key,
                run_id=audit_run_id,
                details={
                    "verification_run_id": verification_run_id,
                    "provider": merge_result["provider"],
                    "model": merge_result["model"],
                    "threshold": merge_result["threshold"],
                    "fallback_reason": merge_result.get("fallback_reason") or "",
                    "merged": merge_result["merged"],
                },
                jsonl_path=jsonl_path,
            )

        # Learning from decisions (ADR 0016 §5): the patterns are rebuilt from the project's decision history, then
        # the run's findings that match an active rule are suppressed. Both run after the merge, so a suppressed
        # finding is the one the report lists, and inside this transaction, so a failure rolls the whole
        # finalization back. The ranking is applied when the findings are listed and the routing when the repair loop
        # picks its candidates, so neither runs here.
        from agi_maestro import learning

        learning_result = learning.learn_from_decisions(
            conn,
            project_key=project_key,
            provider=merge_provider,
            jsonl_path=jsonl_path,
            app_home=app_home,
        )
        suppression_result = learning.apply_rules(
            conn,
            project_key=project_key,
            audit_run_id=audit_run_id,
            provider=merge_provider,
            jsonl_path=jsonl_path,
            exclude_finding_ids=reopened_material_change,
            app_home=app_home,
        )
        promotion_stats["learning_rules"] = len(learning_result["rules"])
        promotion_stats["learning_rules_created"] = len(learning_result["created"])
        promotion_stats["suppressed_by_learning"] = suppression_result["count"]
        promotion_stats["learning_auto_suppress"] = suppression_result["enabled"]
        promotion_stats["reopened_material_change"] = len(reopened_material_change)
        if suppression_result.get("notice"):
            promotion_stats["learning_notice"] = suppression_result["notice"]

        followup_verification_run_id: str | None = None
        if pending_discovered_candidate_ids and not verification_run_id.endswith("-DISC"):
            disc_vrun_id = f"VRUN-{audit_run_id}-DISC"
            disc_job_id = f"VJOB-{audit_run_id}-DISC"
            existing_disc_vrun = conn.execute(
                "SELECT verification_run_id FROM audit_verification_runs WHERE verification_run_id=?",
                (disc_vrun_id,),
            ).fetchone()
            if not existing_disc_vrun:
                conn.execute(
                    """INSERT INTO audit_verification_runs(
                        verification_run_id, audit_run_id, project_key,
                        snapshot_id, base_commit_sha, idempotency_key, status, dispatch_attempt
                    ) VALUES(?, ?, ?, ?, ?, ?, 'PENDING', 0)""",
                    (
                        disc_vrun_id,
                        audit_run_id,
                        project_key,
                        snapshot_info["snapshot_id"],
                        snapshot_info["base_commit_sha"], f"idem-disc-{audit_run_id}-{verification_run_id}",
                    ),
                )
                conn.execute(
                    """INSERT INTO verification_dispatch_queue(
                        job_id, audit_run_id, verification_run_id, project_key,
                        snapshot_id, idempotency_key, status, attempt_count, max_attempts
                    ) VALUES(?, ?, ?, ?, ?, ?, 'QUEUED', 0, 3)""",
                    (
                        disc_job_id,
                        audit_run_id,
                        disc_vrun_id,
                        project_key,
                        snapshot_info["snapshot_id"],
                        f"idem-q-disc-{audit_run_id}-{verification_run_id}",
                    ),
                )
            followup_verification_run_id = disc_vrun_id

        conn.execute(
            """UPDATE audit_verification_runs
               SET status='FINALIZED', completed_at=CURRENT_TIMESTAMP, error_code=NULL, error_message=NULL,
                   independence_level=?, verifier_family=?, primary_family=?
               WHERE verification_run_id=?""",
            (run_independence_level.value, verifier_family, primary_family, verification_run_id),
        )
        conn.execute(
            """UPDATE verification_dispatch_queue
               SET status='COMPLETED', updated_at=CURRENT_TIMESTAMP, last_error_code=NULL, last_error_message=NULL
               WHERE verification_run_id=?""",
            (verification_run_id,),
        )
        other_pending_vruns = conn.execute(
            """SELECT verification_run_id, status FROM audit_verification_runs
               WHERE audit_run_id=? AND verification_run_id != ?
                 AND status NOT IN ('FINALIZED', 'COMPLETED', 'ARCHIVED')""",
            (audit_run_id, verification_run_id),
        ).fetchall()
        if (pending_discovered_candidate_ids or followup_verification_run_id or other_pending_vruns) and str(
            run["status"]
        ) == "READY_FOR_REVIEW":
            final_audit_status = "READY_FOR_REVIEW"
        elif pending_discovered_candidate_ids or followup_verification_run_id or other_pending_vruns:
            transition_audit_run_status(
                conn,
                audit_run_id,
                "VERIFICATION_PENDING",
                error=None,
                finished=False,
            )
            final_audit_status = "VERIFICATION_PENDING"
        else:
            transition_audit_run_status(conn, audit_run_id, "READY_FOR_REVIEW", finished=True)
            final_audit_status = "READY_FOR_REVIEW"
            open_for_review = conn.execute(
                """SELECT COUNT(*) FROM findings
                   WHERE project_key=? AND (run_id=? OR last_seen_run_id=?) AND lifecycle='OPEN'""",
                (project_key, audit_run_id, audit_run_id),
            ).fetchone()[0]
            if int(open_for_review) == 0:
                # Nothing to decide (clean code, or only rejected / suppressed findings): do not hold the lock.
                transition_audit_run_status(
                    conn, audit_run_id, "COMPLETED", reason="NOTHING_TO_REVIEW", finished=True, jsonl_path=jsonl_path
                )
                conn.execute("UPDATE audit_runs SET completed_by_review=1 WHERE run_id=?", (audit_run_id,))
                final_audit_status = "COMPLETED"

        record_event(
            conn,
            "VERIFIED_REPORT_FINALIZED",
            project_key=project_key,
            run_id=audit_run_id,
            details={
                "verification_run_id": verification_run_id,
                "verifier_conversation_id": conv_id,
                "audit_status": final_audit_status,
                "stats": promotion_stats,
                "canonical_finding_ids": canonical_ids,
                "pending_discovered_candidate_ids": pending_discovered_candidate_ids,
                "followup_verification_run_id": followup_verification_run_id,
            },
            jsonl_path=jsonl_path,
        )
        conn.commit()

    report_path_str = run["report_path"]
    review_md_path: Path | None = None
    if report_path_str:
        r_dir = Path(report_path_str)
        review_md_path = (r_dir / "review-report.md") if r_dir.is_dir() else r_dir
        generate_review_report(
            db_path,
            project_key=project_key,
            run_id=audit_run_id,
            output_path=review_md_path,
        )

    if final_audit_status in ("READY_FOR_REVIEW", "COMPLETED", "PARTIAL"):
        # The report is final now (the owner's review is not needed for it to be published), so a project that
        # publishes its reports queues this run: the setting is read here, which is why a run of a project whose
        # setting was off is never published later (ADR 0020 §6). A publication never changes what finalizing does.
        try:
            from agi_maestro import report_publish

            report_publish.enqueue_after_finalize(db_path, project_key, audit_run_id)
        except Exception:  # noqa: BLE001 - the report is finalized either way
            pass

    if final_audit_status == "READY_FOR_REVIEW" and review_md_path is not None:
        # The report is on disk now, so the link a notification carries is a file the user can open: the event
        # ADR 0015 §6 names (step 7). A notification never changes what finalizing does, so a failure is swallowed.
        try:
            from agi_maestro import notifications

            notifications.notify(
                db_path,
                event=notifications.REPORT_READY,
                project_key=project_key,
                severity=notifications.INFO,
                title=f"The report for {project_key} is ready for review",
                ids={"run_id": audit_run_id},
                link=str(run["report_path"]) if run["report_path"] else None,
            )
        except Exception:  # noqa: BLE001 - the report is finalized either way
            pass

    return {
        "project_key": project_key,
        "audit_run_id": audit_run_id,
        "verification_run_id": verification_run_id,
        "status": final_audit_status,
        "verifier_conversation_id": conv_id,
        "canonical_finding_ids": canonical_ids,
        "pending_discovered_candidate_ids": pending_discovered_candidate_ids,
        "followup_verification_run_id": followup_verification_run_id,
        "stats": promotion_stats,
        "merge": merge_result,
        "quality_metrics": metrics,
        "review_report_path": str(review_md_path) if review_md_path else None,
    }


def recover_stale_verification_leases(
    db_path: Path,
    *,
    project_key: str | None = None,
    now: datetime | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Recover expired verification queue leases and promote ready retryable jobs atomically.

    - A job that crashed in `CLAIMED` (before CLI dispatch) is returned to `QUEUED`
      if within `max_attempts`, or marked `FAILED` if retries are exhausted.
    - A job that crashed in `DISPATCHING` (while verifier conversation dispatch was in flight)
      is marked `DISPATCH_UNCERTAIN` (and the audit run `VERIFICATION_UNCERTAIN`) so it
      never blindly spawns duplicate verifier conversations.
    """
    from agi_maestro.db import _parse_timestamp, connect, record_event

    curr_now = now or datetime.now(timezone.utc)
    requeued_jobs: list[str] = []
    uncertain_jobs: list[str] = []
    failed_jobs: list[str] = []
    recovery_errors: list[dict[str, str]] = []

    conn = connect(db_path)
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        sql = "SELECT * FROM verification_dispatch_queue WHERE status IN ('CLAIMED', 'DISPATCHING', 'RETRYABLE_FAILURE')"
        params: list[Any] = []
        if project_key:
            sql += " AND project_key=?"
            params.append(project_key)
        rows = conn.execute(sql, params).fetchall()

        for idx, row in enumerate(rows):
            job_id = str(row["job_id"])
            vrun_id = str(row["verification_run_id"])
            arun_id = str(row["audit_run_id"])
            pkey = str(row["project_key"])
            st = str(row["status"])
            attempts = int(row["attempt_count"] or 0)
            max_att = int(row["max_attempts"] or 3)
            row_keys = row.keys()
            l_tok = str(row["lease_token"] or "") if "lease_token" in row_keys else ""

            sp_name = f"sp_lease_rec_{idx}"
            conn.execute(f"SAVEPOINT {sp_name}")
            try:
                if st == "RETRYABLE_FAILURE":
                    next_dt = _parse_timestamp(row["next_attempt_at"])
                    if attempts < max_att and (next_dt is None or curr_now >= next_dt):
                        upd = conn.execute(
                            """UPDATE verification_dispatch_queue
                               SET status='QUEUED', lease_owner=NULL, lease_token=NULL,
                                   claimed_at=NULL, lease_expires_at=NULL, updated_at=CURRENT_TIMESTAMP
                               WHERE job_id=? AND status='RETRYABLE_FAILURE'""",
                            (job_id,),
                        )
                        if upd.rowcount == 1:
                            requeued_jobs.append(job_id)
                    elif attempts >= max_att:
                        upd = conn.execute(
                            "UPDATE verification_dispatch_queue SET status='FAILED', lease_owner=NULL, lease_token=NULL, updated_at=CURRENT_TIMESTAMP WHERE job_id=? AND status='RETRYABLE_FAILURE'",
                            (job_id,),
                        )
                        if upd.rowcount == 1:
                            conn.execute(
                                "UPDATE audit_verification_runs SET status='FAILED', error_code='MAX_RETRIES_EXCEEDED', completed_at=CURRENT_TIMESTAMP WHERE verification_run_id=?",
                                (vrun_id,),
                            )
                            _transition_unless_under_review(conn, arun_id, "VERIFICATION_FAILED", error="Verification dispatch retries exhausted.")
                            failed_jobs.append(job_id)
                    conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                    continue

                lease_dt = _parse_timestamp(row["lease_expires_at"])
                if lease_dt is not None and curr_now < lease_dt:
                    conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                    continue

                if st == "CLAIMED":
                    if attempts < max_att:
                        upd = conn.execute(
                            """UPDATE verification_dispatch_queue
                               SET status='QUEUED', lease_owner=NULL, lease_token=NULL,
                                   claimed_at=NULL, lease_expires_at=NULL,
                                   last_error_code='STALE_LEASE_RECOVERED',
                                   last_error_message='Worker lease expired in CLAIMED state prior to CLI dispatch.',
                                   updated_at=CURRENT_TIMESTAMP
                               WHERE job_id=? AND status='CLAIMED' AND COALESCE(lease_token, '')=?""",
                            (job_id, l_tok),
                        )
                        if upd.rowcount == 1:
                            requeued_jobs.append(job_id)
                            record_event(
                                conn,
                                "VERIFICATION_LEASE_REQUEUED",
                                project_key=pkey,
                                run_id=arun_id,
                                level="WARNING",
                                details={"job_id": job_id, "attempt_count": attempts},
                                jsonl_path=jsonl_path,
                            )
                    else:
                        upd = conn.execute(
                            """UPDATE verification_dispatch_queue
                               SET status='FAILED', lease_owner=NULL, lease_token=NULL,
                                   last_error_code='MAX_RETRIES_EXCEEDED',
                                   last_error_message='Stale CLAIMED lease exceeded max_attempts.',
                                   updated_at=CURRENT_TIMESTAMP
                               WHERE job_id=? AND status='CLAIMED' AND COALESCE(lease_token, '')=?""",
                            (job_id, l_tok),
                        )
                        if upd.rowcount == 1:
                            conn.execute(
                                "UPDATE audit_verification_runs SET status='FAILED', error_code='MAX_RETRIES_EXCEEDED', completed_at=CURRENT_TIMESTAMP WHERE verification_run_id=?",
                                (vrun_id,),
                            )
                            _transition_unless_under_review(conn, arun_id, "VERIFICATION_FAILED", error="Verification dispatch max attempts exceeded.")
                            failed_jobs.append(job_id)
                elif st == "DISPATCHING":
                    msg = (
                        "Worker lease expired while in DISPATCHING state; verifier conversation dispatch may have succeeded "
                        "without durable recording. Marked DISPATCH_UNCERTAIN to prevent duplicate conversations."
                    )
                    upd = conn.execute(
                        """UPDATE verification_dispatch_queue
                           SET status='DISPATCH_UNCERTAIN',
                               lease_owner=NULL,
                               lease_token=NULL,
                               last_error_code='CRASH_DURING_DISPATCH',
                               last_error_message=?,
                               updated_at=CURRENT_TIMESTAMP
                           WHERE job_id=? AND status='DISPATCHING' AND COALESCE(lease_token, '')=?""",
                        (msg, job_id, l_tok),
                    )
                    if upd.rowcount == 1:
                        conn.execute(
                            """UPDATE audit_verification_runs
                               SET status='UNCERTAIN', error_code='CRASH_DURING_DISPATCH', error_message=?
                               WHERE verification_run_id=?""",
                            (msg, vrun_id),
                        )
                        _transition_unless_under_review(conn, arun_id, "VERIFICATION_UNCERTAIN", error=msg)
                        uncertain_jobs.append(job_id)
                        record_event(
                            conn,
                            "VERIFICATION_DISPATCH_UNCERTAIN",
                            project_key=pkey,
                            run_id=arun_id,
                            level="ERROR",
                            details={"job_id": job_id, "verification_run_id": vrun_id, "reason": msg},
                            jsonl_path=jsonl_path,
                        )
                conn.execute(f"RELEASE SAVEPOINT {sp_name}")
            except Exception as job_exc:
                conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                recovery_errors.append(
                    {
                        "job_id": job_id,
                        "verification_run_id": vrun_id,
                        "audit_run_id": arun_id,
                        "error": str(job_exc),
                    }
                )
                record_event(
                    conn,
                    "VERIFICATION_LEASE_RECOVERY_SKIPPED_ERROR",
                    project_key=pkey,
                    run_id=arun_id,
                    level="ERROR",
                    details={"job_id": job_id, "verification_run_id": vrun_id, "error": str(job_exc)},
                    jsonl_path=jsonl_path,
                )

        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    return {
        "requeued_jobs": requeued_jobs,
        "uncertain_jobs": uncertain_jobs,
        "failed_jobs": failed_jobs,
        "recovery_errors": recovery_errors,
    }


def claim_next_verification_job(
    db_path: Path,
    *,
    worker_id: str,
    project_key: str | None = None,
    audit_run_id: str | None = None,
    lease_seconds: int = 120,
    now: datetime | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any] | None:
    """Atomically claim one QUEUED verification job with a bounded lease and unique fencing token.

    ``audit_run_id`` limits the claim to one audit run's verification, which is what the ``verification`` Engine job
    passes when it was enqueued for one run (ADR 0015 §3); the queue stays the authoritative lease store.
    """
    from agi_maestro.db import connect

    curr_now = now or datetime.now(timezone.utc)
    recover_stale_verification_leases(
        db_path,
        project_key=project_key,
        now=curr_now,
        jsonl_path=jsonl_path,
    )

    claimed_iso = curr_now.isoformat()
    expires_iso = (curr_now + timedelta(seconds=max(10, int(lease_seconds)))).isoformat()
    lease_token = f"lease-{uuid.uuid4().hex}"

    conn = connect(db_path)
    try:
        conn.isolation_level = None
        conn.execute("BEGIN IMMEDIATE")
        sql = """
            SELECT * FROM verification_dispatch_queue
            WHERE (
                status='QUEUED'
                OR (status='BLOCKED_CONFIGURATION' AND last_error_code='BUDGET_EXHAUSTED')
            ) AND attempt_count < max_attempts
        """
        params: list[Any] = []
        if project_key:
            sql += " AND project_key=?"
            params.append(project_key)
        if audit_run_id:
            sql += " AND audit_run_id=?"
            params.append(audit_run_id)
        sql += " ORDER BY created_at ASC, job_id ASC LIMIT 1"

        row = conn.execute(sql, params).fetchone()
        if not row:
            conn.execute("COMMIT")
            return None

        job_id = str(row["job_id"])
        next_attempt = int(row["attempt_count"] or 0) + 1
        updated = conn.execute(
            """UPDATE verification_dispatch_queue
               SET status='CLAIMED',
                   lease_owner=?,
                   lease_token=?,
                   claimed_at=?,
                   lease_expires_at=?,
                   attempt_count=?,
                   updated_at=CURRENT_TIMESTAMP
               WHERE job_id=? AND (
                   status='QUEUED'
                   OR (status='BLOCKED_CONFIGURATION' AND last_error_code='BUDGET_EXHAUSTED')
               )""",
            (worker_id, lease_token, claimed_iso, expires_iso, next_attempt, job_id),
        )
        if updated.rowcount != 1:
            conn.execute("ROLLBACK")
            return None

        claimed_row = conn.execute(
            "SELECT * FROM verification_dispatch_queue WHERE job_id=?",
            (job_id,),
        ).fetchone()
        conn.execute("COMMIT")
        return dict(claimed_row) if claimed_row else None
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


def ensure_audit_dir_git_excluded(repo_path: Path) -> None:
    """Keep the auditor's in-repo folder out of `git add -A` via the repository's LOCAL exclude file
    (.git/info/exclude; nothing tracked changes)."""
    try:
        res = subprocess.run(["git", "-C", str(repo_path), "rev-parse", "--path-format=absolute", "--git-common-dir"],
                             capture_output=True, text=True, timeout=20)
        common = (res.stdout or "").strip()
        if res.returncode != 0 or not common:
            return
        exclude = Path(common) / "info" / "exclude"
        existing = exclude.read_text(encoding="utf-8", errors="replace") if exclude.is_file() else ""
        if any(line.strip() in ("/.agimaestro/", ".agimaestro/", "/.agimaestro", ".agimaestro")
               for line in existing.splitlines()):
            return
        exclude.parent.mkdir(parents=True, exist_ok=True)
        sep = "" if (not existing or existing.endswith("\n")) else "\n"
        with exclude.open("a", encoding="utf-8") as fh:
            fh.write(f"{sep}# AGI Maestro working files\n/.agimaestro/\n")
    except (OSError, subprocess.SubprocessError):
        pass


# Provider quota refusals without a retry hint wait this long before the job may be dispatched again.
PROVIDER_QUOTA_DEFAULT_WAIT_SECONDS = 3600


# A verification dispatch is one synchronous agy call without a lease heartbeat, so the worker lease must outlive
# agy_adapter.VERIFICATION_TIMEOUT_SECONDS (1800 s) with a margin; otherwise lease recovery reclaims a job that is
# still running and its verdicts are discarded (LEASE_LOST).
VERIFICATION_LEASE_SECONDS = 2400
# A submitted verification is finalized by its worker at once; the sweep (finalize_submitted_verifications) only
# picks up submissions older than this, so it never races an interactive session that finalizes by itself.
SUBMITTED_FINALIZE_GRACE_SECONDS = 600
# Dispatch outcomes a retry cannot fix (ADR 0011 §7): a sign-in, a policy refusal, a verification with no
# independent candidate, and the per-job budget's refusal (ADR 0015 §8: waiting does not lift a limit). Every other
# dispatcher status (FAILED, TIMEOUT, UNAVAILABLE, MODEL_SUBSTITUTED, ...) is retryable: the dispatcher returns
# answers directly, so a timeout is a retryable failure, not an uncertain dispatch.
PERMANENT_DISPATCH_STATUSES = frozenset(
    {"AUTH_REQUIRED", "POLICY_DENIED", "BLOCKED_ATTESTATION"}
)
# The dispatcher's statuses that the worker's existing branches already understand. ``QUOTA_EXHAUSTED`` is not here:
# it becomes the quota parking status only when every candidate was quota-blocked (see
# ``_dispatcher_dispatch_result``); otherwise it stays a retryable failure.
_DISPATCHER_STATUS_MAP = {
    "SCHEMA_INVALID": "STRUCTURED_OUTPUT_INVALID",
}
# The lead-in of the context pack a backend without read-only search tools receives (ADR 0011 §7). It supersedes the
# protocol's `read_file` step: this session has no file tools at all, so the pack is the only evidence it can cite.
CONTEXT_PACK_HEADER = (
    "REPOSITORY CONTEXT PROVIDED BY THE CONTROL PLANE (this session has no read-only search tools: `read_file` is "
    "unavailable here, so ignore the `read_file` instruction in the protocol above and verify each candidate from "
    "the files below, which are the evidence for the candidates above):"
)
# A file this short is packed whole next to the cited lines, so the verifier can read the surrounding code.
CONTEXT_PACK_WHOLE_FILE_LINES = 400
# How much of a file is sniffed for NUL bytes before it is read as text (the same window context_pack uses).
CONTEXT_PACK_BINARY_SNIFF_BYTES = 8192
# The trusted output contract that must always close a verification prompt: untrusted repository content is inserted
# before it, never after it, so it can never get the final word (ADR 0011 §7).
_OUTPUT_CONTRACT_MARKERS = (
    "REQUIRED RESULT CONTRACT (STRUCTURED OUTPUT - NO MCP TOOLS):",
    "REQUIRED SUBMISSION CONTRACT:",
)
_UNDER_REVIEW_STATES = ("READY_FOR_REVIEW", "PENDING_APPROVAL")


@dataclass(frozen=True)
class _DispatcherDispatchResult:
    """The worker's view of a dispatcher outcome: the fields the existing dispatch flow reads.

    ``accepted_ref`` is the candidate the dispatcher accepted (a qualified ref such as ``vibe:glm-5-3``); it is the
    verifier model the run records, because the dispatcher attested it, not the caller.
    """

    ok: bool
    status: str
    requested_model: str | None = None
    observed_model: str | None = None
    accepted_ref: str | None = None
    conversation_id: str | None = None
    response_text: str = ""
    structured_output: Any = None
    input_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    total_tokens: int = 0
    execution_duration: float = 0.0
    error_code: str | None = None
    error_message: str | None = None
    retry_after_seconds: int | None = None
    attestation_status: str = "MODEL_ATTESTATION_INCOMPLETE"
    invocation_mechanism: str = "dispatcher"
    agent_id: str | None = None
    budget_setting: str | None = None
    # The pools a sole-candidate reserve skip named (ADR 0016 §2): the queue item parks for their reset time, and the
    # audit kind reads them to tell a reserve park from a provider quota park.
    reserve_pools: tuple[str, ...] = ()
    # The exact instant a reserve park waits for (``quota_reserve.park_not_before``), so the queue row's
    # ``next_attempt_at`` is that timestamp and not a number of seconds counted from an earlier clock.
    reserve_not_before: str | None = None

    @property
    def model_id(self) -> str | None:
        return self.accepted_ref or self.observed_model or self.requested_model


def _attempt_label(attempt: Any) -> str:
    """One attempt as ``ref (reason)``: the skip reason when it was skipped, else its dispatch status."""
    reason = str(attempt.skipped_reason or "")
    if not reason:
        reason = attempt.status.value if attempt.status is not None else "SKIPPED"
    return f"{attempt.ref} ({reason})"


def _quota_blocked(attempt: Any) -> bool:
    """Whether one attempt was blocked by provider quota: a quota refusal, a ``QUOTA_LOW`` skip or a reserve skip.

    A ``QUOTA_RESERVED`` skip is a quota park like ``QUOTA_LOW`` (ADR 0016 §2): the verification waits for the
    window instead of failing, and the queue item's own park is what the next worker picks up.
    """
    if attempt.status == DispatchStatus.QUOTA_EXHAUSTED:
        return True
    reason = str(attempt.skipped_reason or "")
    return reason.startswith("QUOTA_LOW") or reason.startswith("QUOTA_RESERVED")


def _non_quota_failure(attempt: Any) -> bool:
    """Whether one dispatched candidate failed with a status other than quota (a skip is not a failure)."""
    return attempt.status is not None and attempt.status != DispatchStatus.QUOTA_EXHAUSTED


def _schema_errors_message(outcome: Any) -> str:
    """The validation errors of the last attempt: the dispatcher leaves ``error_message`` empty on ``SCHEMA_INVALID``."""
    from agi_maestro.dispatcher import last_schema_errors

    return last_schema_errors(outcome.attempts)


def _reserve_park_target(db_path: Path | str | None, pools: tuple[str, ...]) -> str | None:
    """The exact instant a reserve park of ``pools`` waits for, or ``None`` when it cannot be read.

    The park is the skipped window's reset time, else :data:`quota_reserve.RESERVE_PARK_SECONDS` (ADR 0016 §2). The
    queue item's ``next_attempt_at`` is written from this very timestamp, so the next worker and the audit job's wake
    read the same instant: a park computed as a number of seconds from a clock read before the dispatch would land
    before the reset and read the pre-reset sample again.
    """
    from agi_maestro import quota_reserve

    try:
        return quota_reserve.park_not_before(db_path, pools=pools)
    except Exception:  # noqa: BLE001 - an unreadable reserve leaves the provider's own wait
        return None


def _seconds_until(target: str) -> int | None:
    """Whole seconds from now until ``target``, rounded up so a park never lands before it, or ``None``."""
    from agi_maestro.engine import jobs

    parsed = jobs.parse_timestamp(target)
    if parsed is None:
        return None
    return max(0, math.ceil((parsed - jobs.utcnow()).total_seconds()))


def _dispatcher_dispatch_result(
    outcome: Any, *, required_independence: IndependenceLevel, db_path: Path | str | None = None
) -> _DispatcherDispatchResult:
    """Map a ``DispatchOutcome`` onto the worker's dispatch result (ADR 0011 §7).

    An accepted answer keeps its session id, tokens and attestation level; an invalid answer becomes the existing
    structured-output status, and every other failure keeps its dispatcher status so the retryable/permanent mapping
    can read it. The quota parking status is returned only when at least one candidate was quota-blocked and no
    candidate failed with a non-quota status: one quota refusal among other failures is a retryable failure, not a
    reason to park the whole job. A sole-candidate reserve skip is a quota park too, and its ``reserve_not_before``
    is the reserve park's own time (the skipped window's reset, else 15 minutes), never the provider's default wait;
    ``retry_after_seconds`` reports the same instant in whole seconds, rounded up.
    """
    result = outcome.result
    if outcome.ok and result is not None and result.session_id:
        return _DispatcherDispatchResult(
            ok=True,
            status="SUCCESS",
            requested_model=outcome.ref,
            observed_model=result.observed_model,
            accepted_ref=outcome.ref,
            conversation_id=result.session_id,
            response_text=result.text,
            structured_output=result.structured_output,
            input_tokens=result.input_tokens,
            output_tokens=result.output_tokens,
            thinking_tokens=result.thinking_tokens,
            total_tokens=result.total_tokens,
            execution_duration=result.duration_seconds,
            retry_after_seconds=result.retry_after_seconds,
            attestation_status=result.attestation.value,
        )
    if outcome.ok:
        # Accepted, but the answer cannot be attributed to a verifier conversation: never submit it.
        return _DispatcherDispatchResult(
            ok=False,
            status="FAILED",
            requested_model=outcome.ref,
            error_code="MISSING_CONVERSATION_ID",
            error_message=(
                "The dispatcher accepted an answer without a session id; the verdicts cannot be attributed to a "
                "verifier conversation."
            ),
        )
    attempts = tuple(outcome.attempts)
    quota_blocked = [attempt for attempt in attempts if _quota_blocked(attempt)]
    if quota_blocked and not any(_non_quota_failure(attempt) for attempt in attempts):
        from agi_maestro import quota_reserve

        reserve_pools = quota_reserve.sole_reserve_skip(outcome)
        retry_after = result.retry_after_seconds if result is not None else None
        reserve_not_before = _reserve_park_target(db_path, reserve_pools) if reserve_pools else None
        if reserve_not_before is not None:
            # The reserve skipped every candidate that could run (ADR 0016 §2): the queue item waits for the skipped
            # window's reset time, else 15 minutes, so an audit job that wakes at that time can claim it again. The
            # exact timestamp is what the row is written with; the seconds are only the reported wait.
            seconds = _seconds_until(reserve_not_before)
            if seconds is not None:
                retry_after = seconds
        return _DispatcherDispatchResult(
            ok=False,
            status="PROVIDER_QUOTA_EXHAUSTED",
            requested_model=quota_blocked[-1].ref,
            error_code="PROVIDER_QUOTA_EXHAUSTED",
            error_message=(
                "Every candidate was blocked by provider quota: "
                + "; ".join(_attempt_label(attempt) for attempt in quota_blocked)
            ),
            retry_after_seconds=retry_after,
            reserve_pools=reserve_pools,
            reserve_not_before=reserve_not_before,
        )
    if result is None:
        skipped = [attempt.skipped_reason for attempt in attempts]
        if skipped and all(reason == "NOT_INDEPENDENT" for reason in skipped):
            return _DispatcherDispatchResult(
                ok=False,
                status="BLOCKED_ATTESTATION",
                error_code="BLOCKED_ATTESTATION",
                error_message=(
                    f"Model independence failed: no candidate is independent of the author of this verification at "
                    f"the required level ({IndependenceLevel(required_independence).value}). {outcome.reason}."
                ),
            )
        return _DispatcherDispatchResult(
            ok=False,
            status="FAILED",
            error_code="NO_CANDIDATE",
            error_message=f"No candidate could be dispatched: {outcome.reason} ({', '.join(skipped) or 'none'}).",
        )
    from agi_maestro import budget

    budget_decision = budget.exhausted_decision(outcome)
    status = _DISPATCHER_STATUS_MAP.get(result.status.value, result.status.value)
    return _DispatcherDispatchResult(
        ok=False,
        status=status,
        requested_model=result.requested_model,
        observed_model=result.observed_model,
        conversation_id=result.session_id,
        response_text=result.text,
        structured_output=result.structured_output,
        input_tokens=result.input_tokens,
        output_tokens=result.output_tokens,
        thinking_tokens=result.thinking_tokens,
        total_tokens=result.total_tokens,
        execution_duration=result.duration_seconds,
        error_code=status,
        error_message=result.error_message or _schema_errors_message(outcome) or outcome.reason,
        retry_after_seconds=result.retry_after_seconds,
        attestation_status=result.attestation.value,
        budget_setting=budget_decision.setting if budget_decision is not None else None,
    )


def _is_short_text_file(path: Path, *, max_lines: int = CONTEXT_PACK_WHOLE_FILE_LINES) -> bool:
    """Whether ``path`` is a text file shorter than ``max_lines``: a binary sniff, then a bounded line count.

    The count stops at ``max_lines``, so a huge file is never read into memory just to learn that it is too long.
    """
    try:
        # A long single line (minified code) has few newlines but many bytes: never count lines in a big file.
        if path.stat().st_size > 512 * 1024:
            return False
        with path.open("rb") as fh:
            head = fh.read(CONTEXT_PACK_BINARY_SNIFF_BYTES)
            if b"\x00" in head:
                return False
            lines = head.count(b"\n")
            if lines >= max_lines:
                return False
            for _line in fh:
                lines += 1
                if lines >= max_lines:
                    return False
    except OSError:
        return False
    return True


def _context_pack_slices(repo_path: Path, claims: list[dict[str, Any]]) -> list[Any]:
    """The file slices a verifier without read-only search needs: each claim's lines, plus short whole files.

    A claim's path is resolved with the same guard the evidence gate uses, so a path outside the repository, a
    secret file or a link is never read here; ``context_pack.build_pack`` validates it again. Each path is read at
    most once (several claims often cite one file), and only a short text file is packed whole.
    """
    from agi_maestro.context_pack import FileSlice

    slices: list[FileSlice] = []
    seen_paths: set[str] = set()
    for claim in claims:
        path = normalize_path_str(claim.get("affected_file"))
        if not path:
            continue
        start = claim.get("line_start")
        end = claim.get("line_end")
        slices.append(FileSlice(path=path, start=start, end=end))
        if path in seen_paths:
            continue
        seen_paths.add(path)
        target = resolve_repo_file_for_reading(repo_path, path)
        if target is not None and _is_short_text_file(target):
            slices.append(FileSlice(path=path))
    return slices


def _insert_before_output_contract(prompt_text: str, block: str) -> str:
    """Insert ``block`` immediately before the prompt's output contract, so the trusted contract closes the prompt.

    The context pack is untrusted repository content: appended after the contract it would get the final position
    and could try to override it. The markers are searched from the end (``rindex``) because the candidate claims
    above may quote them; a prompt without a contract gets the block appended, as before.
    """
    for marker in _OUTPUT_CONTRACT_MARKERS:
        try:
            start = prompt_text.rindex(marker)
        except ValueError:
            continue
        return f"{prompt_text[:start]}{block}\n\n{prompt_text[start:]}"
    return f"{prompt_text}\n\n{block}\n"


def _verifier_submission_metadata(dispatch_res: Any) -> dict[str, Any]:
    """The submission metadata: a dispatcher-attested model is already recorded, so the caller claims none.

    The dispatcher's own invocation mechanism is passed through, so the submission does not overwrite
    ``invocation_mechanism='dispatcher'`` with ``cli``.
    """
    return {"invocation_mechanism": dispatch_res.invocation_mechanism}


def _missing_primary_message(run: Any) -> str:
    """Why a verification cannot be dispatched: the run records no usable primary model to be independent of."""
    keys = set(run.keys()) if run is not None and hasattr(run, "keys") else set()
    raw = str(run["primary_model"] or "").strip() if "primary_model" in keys else ""
    if not raw:
        detail = "the audit run records no primary model (audit_runs.primary_model is empty)"
    else:
        detail = f"the primary model {raw!r} cannot be resolved to a model family and line"
    return (
        f"Model independence cannot be checked: {detail}. A verification is never dispatched without an attested "
        "primary model to be independent of."
    )


def _transition_unless_under_review(conn: sqlite3.Connection, run_id: str, target_status: str, *,
                                    error: str | None = None) -> bool:
    """Move the audit run unless its report is already under review. A follow-up (-DISC) verification runs while
    the report is READY_FOR_REVIEW; its failures concern only that follow-up and must not move (or, through an
    illegal transition, roll back the failure record of) the reviewable report."""
    row = conn.execute("SELECT status FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
    if row is not None and str(row["status"]) in _UNDER_REVIEW_STATES:
        return False
    transition_audit_run_status(conn, run_id, target_status, error=error)
    return True


def _fail_verification_queue(conn: sqlite3.Connection, verification_run_id: str, error_code: str,
                             error_message: str) -> None:
    """A verification that failed finalization must not leave its queue job looking alive."""
    conn.execute(
        """UPDATE verification_dispatch_queue
           SET status='FAILED', last_error_code=?, last_error_message=?, lease_owner=NULL, lease_token=NULL,
               lease_expires_at=NULL, updated_at=CURRENT_TIMESTAMP
           WHERE verification_run_id=? AND status IN ('RUNNING', 'CLAIMED', 'DISPATCHING')""",
        (error_code, error_message[:500], verification_run_id),
    )


def structured_verdicts_problem(payload: dict[str, Any], expected_candidate_ids: list[str]) -> str | None:
    """Why a headless verifier's answer cannot be submitted as a complete verification, or None.

    Checked before the job becomes RUNNING, so an incomplete or unusable answer takes the retryable path and the
    whole verification is asked again, instead of a submission that finalization later refuses."""
    results = payload.get("verification_results") or []
    ids = [str((r or {}).get("candidate_finding_id") or "").strip() for r in results]
    expected = set(expected_candidate_ids)
    missing = sorted(expected - set(ids))
    unexpected = sorted(set(ids) - expected)
    duplicated = sorted({i for i in ids if ids.count(i) > 1})
    if missing or unexpected or duplicated:
        return (f"verdicts must cover exactly the {len(expected)} candidate(s) of this verification: "
                f"missing {missing[:10]}, unexpected {unexpected[:10]}, duplicated {duplicated[:10]}")
    for r, cid in zip(results, ids):
        for key in ("technical_rationale", "remediation_review", "acceptance_criteria"):
            if not str(r.get(key) or "").strip():
                return f"candidate {cid}: empty '{key}'"
        if str(r.get("verdict") or "").strip().upper() == "PARTIALLY_CONFIRMED" and not str(
                r.get("corrected_claim") or "").strip():
            return f"candidate {cid}: PARTIALLY_CONFIRMED without 'corrected_claim'"
        if r.get("source_evidence") is None and str(r.get("verdict") or "").strip().upper() in LOCATION_OPTIONAL_VERDICTS:
            continue  # an advisory may cite no location at all, and NOT_PLAUSIBLE needs no evidence (ADR 0014 §3)
        if not isinstance(r.get("source_evidence"), dict):
            return f"candidate {cid}: missing 'source_evidence'"
    return None


def finalize_submitted_verifications(
    db_path: Path,
    *,
    project_key: str | None = None,
    min_age_seconds: int = SUBMITTED_FINALIZE_GRACE_SECONDS,
    jsonl_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Finalize verifications whose verdicts were submitted but never finalized (a worker that crashed after the
    submission, an interactive session that stopped before finalizing). Without this the run stays
    VERIFICATION_RUNNING, blocks the project's next audits and is later recovered as STALE, losing the verdicts."""
    from agi_maestro.db import connect

    query = """SELECT v.verification_run_id, v.audit_run_id FROM audit_verification_runs v
               JOIN audit_runs r ON r.run_id = v.audit_run_id
               WHERE v.status = 'RUNNING' AND COALESCE(v.submission_count, 0) >= 1
                 AND v.submitted_at IS NOT NULL AND v.submitted_at <= datetime('now', ?)
                 AND r.status IN ('VERIFICATION_RUNNING', 'READY_FOR_REVIEW')"""
    params: list[Any] = [f"-{max(0, int(min_age_seconds))} seconds"]
    if project_key:
        query += " AND r.project_key = ?"
        params.append(project_key)
    with connect(db_path) as conn:
        rows = conn.execute(query + " ORDER BY v.submitted_at", params).fetchall()
    out: list[dict[str, Any]] = []
    for row in rows:
        item: dict[str, Any] = {"audit_run_id": row["audit_run_id"], "verification_run_id": row["verification_run_id"]}
        try:
            fin = finalize_verified_report(db_path, audit_run_id=str(row["audit_run_id"]),
                                           verification_run_id=str(row["verification_run_id"]), jsonl_path=jsonl_path)
            item["status"] = fin.get("status") if isinstance(fin, dict) else "FINALIZED"
        except Exception as exc:  # noqa: BLE001 - finalization records its own failure state
            item["status"] = "FINALIZE_FAILED"
            item["error"] = str(exc)[:500]
        out.append(item)
    return out


class VerificationWorker:
    """Read-only verification worker controller.

    Polls the durable verification queue, claims one job at a time, resolves the
    project's Antigravity Project ID, dispatches a fresh conversation through the backend-agnostic
    ``Dispatcher`` (ADR 0011 §8: there is no agy adapter path), and records the result with strict lease
    and uncertainty guards. A finding found by one backend can be verified by another.
    Never modifies source code and never executes remediation.
    """

    def __init__(
        self,
        db_path: Path,
        *,
        app_home: Path | None = None,
        project_key: str | None = None,
        audit_run_id: str | None = None,
        worker_id: str | None = None,
        # Must outlive one synchronous verification dispatch (see VERIFICATION_LEASE_SECONDS).
        lease_seconds: int = VERIFICATION_LEASE_SECONDS,
        retry_backoff_seconds: int = 30,
        persist_hook: Any | None = None,
        pre_dispatch_hook: Any | None = None,
        jsonl_path: Path | None = None,
        auto_finalize: bool = True,
        backends: Any | None = None,
    ) -> None:
        self.db_path = db_path
        self.app_home = (app_home or db_path.parent.parent).resolve()
        self.project_key = project_key
        # One audit run's verification only, when the caller names it (the `verification` Engine job does).
        self.audit_run_id = audit_run_id
        self.worker_id = worker_id or f"verifier-worker-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.lease_seconds = max(10, int(lease_seconds))
        self.retry_backoff_seconds = max(1, int(retry_backoff_seconds))
        self._persist_hook = persist_hook
        self._pre_dispatch_hook = pre_dispatch_hook
        self.jsonl_path = jsonl_path or (self.app_home / "logs" / "audit-events.jsonl")
        self.auto_finalize = auto_finalize
        # The dispatcher's backends by name; None means the registry's default backends, built on first use.
        self._backends: dict[str, Any] | None = dict(backends) if backends is not None else None
        self._stop_requested = False

    def _dispatcher_backends(self) -> dict[str, Any]:
        """The backends the dispatcher may use, by name (the registry's defaults unless injected)."""
        if self._backends is None:
            from agi_maestro.backends.registry import default_backends

            self._backends = {backend.name: backend for backend in default_backends()}
        return self._backends

    def _allow_reserve_models(self, project_key: str) -> bool:
        """Whether the project lets a verification fall back to a RESERVE model (default: no)."""
        from agi_maestro.db import connect
        from agi_maestro.project_settings import get_settings

        try:
            with connect(self.db_path) as conn:
                return bool(get_settings(conn, project_key).get("allow_reserve_models"))
        except Exception:  # noqa: BLE001 - an unreadable setting never widens the routing
            return False

    def _verification_prompt_for_candidate(
        self,
        prompt_text: str,
        candidate: Any,
        claims: list[dict[str, Any]],
        repo_path: Path,
        backends: dict[str, Any],
        priority_paths: Sequence[str] = (),
        project_key: str = "",
    ) -> str:
        """The prompt of one candidate: a context pack when its backend has no read-only search tools.

        A backend that can list and search the repository reads the code itself; one that cannot (``vibe``) gets
        the cited lines and the short affected files packed into the prompt (ADR 0011 §7). The pack is untrusted
        repository content, so it is inserted immediately before the output contract: the trusted contract always
        closes the prompt.

        ``priority_paths`` are the files the runtime saw failing (ADR 0016 §3, focus): the pack puts them first.
        The project's scrubbed runtime templates are added per candidate, only when its exposure allows this
        candidate to see them, and always as untrusted data before the same contract.
        """
        backend = backends.get(str(candidate.info.backend))
        try:
            has_search = bool(backend is not None and backend.capabilities.read_only_search)
        except Exception:  # noqa: BLE001 - an unreadable capability means "no search": pack the context
            has_search = False
        out = prompt_text
        if not has_search:
            from agi_maestro.context_pack import build_pack

            pack = build_pack(
                repo_path,
                _context_pack_slices(repo_path, claims),
                manifest=True,
                context_lines=40,
                priority_paths=priority_paths,
            )
            if pack.text:
                out = _insert_before_output_contract(prompt_text, f"{CONTEXT_PACK_HEADER}\n{pack.text}")
        if not project_key:
            return out
        from agi_maestro import runtime_signals as runtime_module

        try:
            return runtime_module.usage.prompt_with_templates(
                out,
                self.db_path,
                project_key,
                backend_local=runtime_module.usage.candidate_sees_templates(backend),
                markers=runtime_module.usage.VERIFICATION_CONTRACT_MARKERS,
            )
        except Exception:  # noqa: BLE001 - runtime evidence never fails a verification
            return out

    def _dispatch_through_dispatcher(
        self,
        *,
        task_type: Any,
        prompt_text: str,
        repo_path: Path,
        run: Any,
        decision: Any,
        snapshot: Any,
        claims: list[dict[str, Any]],
        candidates: Any,
        project_key: str,
        audit_run_id: str,
        verification_run_id: str,
        finding_fingerprint: str | None,
    ) -> tuple[Any, Any | None]:
        """Dispatch one verification through the backend-agnostic dispatcher (ADR 0011 §7).

        Returns the worker's dispatch result and the accepted candidate (None when nothing was accepted). The
        independence constraint is the author of each candidate, not the run's primary model (ADR 0011 §3): a
        verifier-discovered finding is re-verified by a model independent of the verifier that discovered it. A run
        whose author cannot be resolved fails closed here, before any candidate is dispatched: the dispatcher treats
        ``primary=None`` as "no independence requirement", so passing it on would accept an unattested verifier.
        """
        from agi_maestro import budget, limits_settings, quota_reserve
        from agi_maestro.dispatch_bridge import (
            candidates_for_task,
            quota_by_pool,
            record_attempt,
        )
        from agi_maestro.dispatcher import Dispatcher, DispatchTask
        from agi_maestro.structured_delivery import VERIFICATION_RESULT_SCHEMA

        authors, problem = candidate_authors(self.db_path, run, candidates)
        if problem:
            return _DispatcherDispatchResult(
                ok=False,
                status="BLOCKED_ATTESTATION",
                error_code="BLOCKED_ATTESTATION",
                error_message=problem,
            ), None

        backends = self._dispatcher_backends()
        ranked = candidates_for_task(self.db_path, decision)
        if len(authors) > 1:
            # A mixed run: the dispatcher enforces independence from one model only, so every candidate must be at
            # least LINE-independent of every author before it is dispatched.
            ranked = _line_independent_of_every_author(ranked, authors, backends)
            if not ranked:
                return _DispatcherDispatchResult(
                    ok=False,
                    status="BLOCKED_ATTESTATION",
                    error_code="BLOCKED_ATTESTATION",
                    error_message=(
                        "Model independence failed: no candidate is independent of every author of this "
                        f"verification at the required level ({IndependenceLevel.LINE.value}). "
                        f"{_authors_label(authors)}"
                    ),
                ), None
        # The files the runtime saw failing are packed first (ADR 0016 §3, focus). A project with no signatures, or
        # an unreadable table, focuses nothing: runtime evidence never fails a verification.
        try:
            from agi_maestro import runtime_signals as runtime_module

            priority_paths = runtime_module.focus_files(self.db_path, project_key)
        except Exception:  # noqa: BLE001 - runtime evidence never fails a verification
            priority_paths = []
        task = DispatchTask(
            task_type=task_type,
            prompt=prompt_text,
            cwd=repo_path if repo_path.is_dir() else self.app_home,
            # `[limits] verification_seconds` (ADR 0025 §2): the code's own 1800 seconds unless the owner set another,
            # or the program tuned one from the verifications that kept stopping there.
            timeout_seconds=limits_settings.limit_seconds(limits_settings.VERIFICATION),
            json_schema=VERIFICATION_RESULT_SCHEMA,
            read_only=True,
            # The dispatcher checks independence from one model only. For a mixed run the filter above is the real
            # constraint; the first author keeps the dispatcher's own pre- and post-dispatch check enabled.
            primary=authors[0],
            required_independence=IndependenceLevel.LINE,
            prefer_family_independence=True,
            allow_reserve=self._allow_reserve_models(project_key),
            # The kind this dispatch counts under is also the kind the reserve reads (ADR 0016 §2).
            budget_kind=budget.KIND_VERIFICATION,
            prompt_for=lambda candidate: self._verification_prompt_for_candidate(
                prompt_text, candidate, claims, repo_path, backends, priority_paths, project_key
            ),
        )

        def _record(task_: Any, candidate: Any, result: Any, attempt: Any) -> None:
            record_attempt(
                self.db_path,
                task=task_,
                candidate=candidate,
                result=result,
                attempt=attempt,
                audit_run_id=audit_run_id,
                verification_run_id=verification_run_id,
                finding_fingerprint=finding_fingerprint,
                task_risk=decision.task_risk.value,
                routing_policy_version=decision.policy_version,
                decision_reason=decision.decision_reason,
                budget_kind=budget.KIND_VERIFICATION,
                project_key=project_key,
            )

        from agi_maestro import model_outcomes

        dispatcher = Dispatcher(
            backends,
            quota=quota_by_pool(snapshot),
            recorder=_record,
            # The verification share of the budget is its own scope (ADR 0014 §5, ADR 0015 §8): an audit that
            # exhausted its discovery budget still verifies the candidates it already found.
            budget=budget.gate(self.db_path, budget.KIND_VERIFICATION, project_key=project_key),
            # The reservation for scarce models (ADR 0016 §2): a pool kept for other kinds skips this verifier's
            # candidates with `QUOTA_RESERVED`, and the queue item parks instead of failing.
            reserve=quota_reserve.gate(self.db_path, budget.KIND_VERIFICATION),
            # Trial fallback (ADR 0024 §4): a model with no real-work success yet moves on to the next candidate
            # on any failure instead of failing the verification job.
            on_trial=model_outcomes.trial_checker(self.db_path),
        )
        outcome = dispatcher.dispatch(task, ranked)
        from agi_maestro.model_withdrawal import report_model_unavailable

        report_model_unavailable(self.db_path, outcome)
        accepted = next((candidate for candidate in ranked if candidate.ref == outcome.ref), None)
        return _dispatcher_dispatch_result(
            outcome, required_independence=task.required_independence, db_path=self.db_path
        ), accepted

    def request_stop(self, *_args: Any) -> None:
        self._stop_requested = True

    def _verify_active_lease(
        self,
        conn: sqlite3.Connection,
        *,
        job_id: str,
        lease_token: str,
        expected_status: str,
        check_expiry: bool = True,
        now: datetime | None = None,
    ) -> bool:
        from agi_maestro.db import _parse_timestamp

        q = conn.execute(
            "SELECT status, lease_owner, lease_token, lease_expires_at FROM verification_dispatch_queue WHERE job_id=?",
            (job_id,),
        ).fetchone()
        if not q:
            return False
        if str(q["status"]) != expected_status:
            return False
        if str(q["lease_owner"] or "") != self.worker_id:
            return False
        if str(q["lease_token"] or "") != lease_token:
            return False
        if check_expiry:
            curr = now or datetime.now(timezone.utc)
            exp_dt = _parse_timestamp(q["lease_expires_at"])
            if exp_dt is not None and curr >= exp_dt:
                return False
        return True

    def _block_for_manual_verification(
        self,
        *,
        job_id: str,
        lease_token: str,
        expected_status: str,
        project_key: str,
        audit_run_id: str,
        verification_run_id: str,
        attempt: int,
        error_code: str,
        error_message: str,
        prompt_file: Path,
        prompt_text: str,
        now: datetime | None,
    ) -> dict[str, Any]:
        """No candidate can be dispatched: keep the job for a human, with the manual verification prompt (ADR 0011 §8).

        The job becomes ``BLOCKED_CONFIGURATION`` with the reason and the prompt path, the verification run
        ``BLOCKED`` and the audit run ``VERIFICATION_BLOCKED``, exactly as the old CLI-unavailable branch did. The
        lease is checked first, so a worker that lost the job never blocks it.
        """
        from agi_maestro.db import connect, record_event

        msg = f"{error_message} Verification job retained; use manual verification prompt at: {prompt_file}"
        with connect(self.db_path) as conn:
            if not self._verify_active_lease(
                conn, job_id=job_id, lease_token=lease_token, expected_status=expected_status, now=now
            ):
                return {"job_id": job_id, "audit_run_id": audit_run_id, "verification_run_id": verification_run_id,
                        "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
            upd = conn.execute(
                """UPDATE verification_dispatch_queue
                   SET status='BLOCKED_CONFIGURATION',
                       last_error_code=?,
                       last_error_message=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE job_id=? AND status=? AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                (error_code, msg, job_id, expected_status, self.worker_id, lease_token),
            )
            if upd.rowcount != 1:
                return {"job_id": job_id, "audit_run_id": audit_run_id, "verification_run_id": verification_run_id,
                        "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
            conn.execute(
                """UPDATE audit_verification_runs
                   SET status='BLOCKED',
                       dispatch_attempt=?,
                       error_code=?,
                       error_message=?
                   WHERE verification_run_id=?""",
                (attempt, error_code, msg, verification_run_id),
            )
            transition_audit_run_status(conn, audit_run_id, "VERIFICATION_BLOCKED", error=msg)
            record_event(
                conn,
                "VERIFICATION_MANUAL_PROMPT_REQUIRED",
                project_key=project_key,
                run_id=audit_run_id,
                level="WARNING",
                details={
                    "job_id": job_id,
                    "verification_run_id": verification_run_id,
                    "error_code": error_code,
                    "manual_prompt_path": str(prompt_file),
                },
                jsonl_path=self.jsonl_path,
            )
            conn.commit()
        return {
            "job_id": job_id,
            "audit_run_id": audit_run_id,
            "verification_run_id": verification_run_id,
            "status": "BLOCKED_CONFIGURATION",
            "error_code": error_code,
            "error_message": msg,
            "manual_prompt_path": str(prompt_file),
            "manual_prompt": prompt_text,
        }

    def _submit_structured_verdicts(
        self,
        *,
        job_id: str,
        project_key: str,
        audit_run_id: str,
        verification_run_id: str,
        dispatch_res: Any,
        payload: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Submit structured verdicts through the same handler as agimaestro_submit_verification. Never raises:
        a rejected submission marks the job and run failed explicitly instead of leaving them RUNNING."""
        from agi_maestro.db import connect, record_event

        if payload is None:
            return {"structured_submission": "NOT_APPLICABLE"}
        try:
            submitted = submit_verification_results(
                self.db_path,
                audit_run_id=audit_run_id,
                verification_run_id=verification_run_id,
                verifier_conversation_id=str(dispatch_res.conversation_id),
                verifier_metadata=_verifier_submission_metadata(dispatch_res),
                verification_results=payload["verification_results"],
                verifier_discovered_findings=payload.get("verifier_discovered_findings") or None,
                jsonl_path=self.jsonl_path,
            )
            return {"structured_submission": "SUBMITTED", "submission": submitted}
        except Exception as exc:  # noqa: BLE001 - surfaced as an explicit failure state
            message = f"Structured verdict submission rejected: {exc}"[:500]
            with connect(self.db_path) as conn:
                conn.execute(
                    """UPDATE verification_dispatch_queue SET status='FAILED', last_error_code='STRUCTURED_SUBMIT_REJECTED',
                           last_error_message=?, updated_at=CURRENT_TIMESTAMP WHERE job_id=? AND status='RUNNING'""",
                    (message, job_id),
                )
                conn.execute(
                    """UPDATE audit_verification_runs SET status='FAILED', error_code='STRUCTURED_SUBMIT_REJECTED',
                           error_message=? WHERE verification_run_id=?""",
                    (message, verification_run_id),
                )
                try:
                    transition_audit_run_status(conn, audit_run_id, "VERIFICATION_FAILED", error=message)
                except Exception:  # noqa: BLE001 - keep the explicit job/vrun failure even if the run moved on
                    pass
                record_event(conn, "VERIFICATION_STRUCTURED_SUBMIT_REJECTED", project_key=project_key,
                             run_id=audit_run_id, level="ERROR",
                             details={"job_id": job_id, "verification_run_id": verification_run_id, "error": message},
                             jsonl_path=self.jsonl_path)
                conn.commit()
            return {"structured_submission": "REJECTED", "error": message}

    def _finalize_after_submission(self, audit_run_id: str, verification_run_id: str) -> dict[str, Any]:
        """Finalize right after a complete structured submission, so no caller can leave it RUNNING."""
        try:
            return {"finalize": finalize_verified_report(
                self.db_path, audit_run_id=audit_run_id, verification_run_id=verification_run_id,
                jsonl_path=self.jsonl_path, app_home=self.app_home,
            )}
        except Exception as exc:  # noqa: BLE001 - finalization records its own failure state
            return {"finalize_error": str(exc)[:500]}

    def _requeue_after_rejection(self, project_key: str, audit_run_id: str) -> dict[str, Any]:
        """A rejected submission is retried as a whole new verification (fresh conversation), not left FAILED."""
        try:
            res = recover_verification_job(self.db_path, project_key=project_key, audit_run_id=audit_run_id,
                                           action="requeue", jsonl_path=self.jsonl_path)
            return {"requeued_job_id": res.get("job_id"), "requeued_verification_run_id": res.get("verification_run_id")}
        except Exception as exc:  # noqa: BLE001 - the run stays FAILED; manual recovery remains possible
            return {"requeue_error": str(exc)[:500]}

    def process_one_job(self, *, now: datetime | None = None) -> dict[str, Any] | None:
        """Claim and process at most one verification queue job with strict lease fencing."""
        from agi_maestro.db import connect, record_event

        curr_now = now or datetime.now(timezone.utc)
        job = claim_next_verification_job(
            self.db_path,
            worker_id=self.worker_id,
            project_key=self.project_key,
            audit_run_id=self.audit_run_id,
            lease_seconds=self.lease_seconds,
            now=curr_now,
            jsonl_path=self.jsonl_path,
        )
        if job is None:
            return None
        try:
            return self._process_claimed_job(job, curr_now=curr_now, now=now)
        except Exception as exc:  # noqa: BLE001 - the claimed job must not stay leased after a crash
            return self._release_job_after_exception(job, exc, curr_now=curr_now)

    def _release_job_after_exception(
        self, job: dict[str, Any], exc: Exception, *, curr_now: datetime
    ) -> dict[str, Any]:
        """Unexpected exception while processing a claimed job: release the lease (fenced by lease token) as
        RETRYABLE_FAILURE, or FAILED when no attempts remain, and return the audit run to a consistent state."""
        from agi_maestro.db import connect

        job_id = str(job["job_id"])
        vrun_id = str(job["verification_run_id"])
        arun_id = str(job["audit_run_id"])
        attempt = int(job["attempt_count"])
        max_attempts = int(job["max_attempts"])
        lease_token = str(job.get("lease_token") or "")
        message = f"{type(exc).__name__}: {exc}"[:500]
        retryable = attempt < max_attempts
        next_at = (curr_now + timedelta(seconds=self.retry_backoff_seconds * max(1, attempt))).isoformat()
        with connect(self.db_path) as conn:
            q = conn.execute(
                "SELECT status FROM verification_dispatch_queue WHERE job_id=? AND COALESCE(lease_token, '')=?",
                (job_id, lease_token),
            ).fetchone()
            q_status = str(q["status"]) if q else ""
            run = conn.execute("SELECT status FROM audit_runs WHERE run_id=?", (arun_id,)).fetchone()
            run_status = str(run["status"]) if run else ""
            if q_status == "DISPATCHING":
                # The backend may already have created a verifier conversation: never retry blindly (duplicate
                # conversation); same handling as a crash during dispatch.
                new_status, vrun_status, audit_target = "DISPATCH_UNCERTAIN", "UNCERTAIN", "VERIFICATION_UNCERTAIN"
            elif retryable:
                new_status, vrun_status, audit_target = "RETRYABLE_FAILURE", "PENDING", "VERIFICATION_PENDING"
            else:
                new_status, vrun_status, audit_target = "FAILED", "FAILED", "VERIFICATION_FAILED"
            upd = conn.execute(
                """UPDATE verification_dispatch_queue
                   SET status=?, lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL,
                       next_attempt_at=?, last_error_code='WORKER_EXCEPTION', last_error_message=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE job_id=? AND status IN ('CLAIMED', 'DISPATCHING') AND COALESCE(lease_token, '')=?""",
                (new_status, next_at, message, job_id, lease_token),
            )
            if upd.rowcount == 1:
                conn.execute(
                    "UPDATE audit_verification_runs SET status=?, error_code='WORKER_EXCEPTION', error_message=? WHERE verification_run_id=?",
                    (vrun_status, message, vrun_id),
                )
                if run_status in ("VERIFICATION_PENDING", "VERIFICATION_DISPATCHING") and run_status != audit_target:
                    transition_audit_run_status(conn, arun_id, audit_target, error=message)
            conn.commit()
        return {
            "job_id": job_id,
            "audit_run_id": arun_id,
            "verification_run_id": vrun_id,
            "status": new_status,
            "error_code": "WORKER_EXCEPTION",
            "error_message": message,
        }

    def _process_claimed_job(
        self, job: dict[str, Any], *, curr_now: datetime, now: datetime | None
    ) -> dict[str, Any] | None:
        from agi_maestro.db import connect, record_event

        job_id = str(job["job_id"])
        vrun_id = str(job["verification_run_id"])
        arun_id = str(job["audit_run_id"])
        pkey = str(job["project_key"])
        attempt = int(job["attempt_count"])
        max_attempts = int(job["max_attempts"])
        lease_token = str(job.get("lease_token") or "")

        if self._pre_dispatch_hook is not None:
            self._pre_dispatch_hook(job)

        with connect(self.db_path) as conn:
            proj = conn.execute("SELECT * FROM projects WHERE project_key=?", (pkey,)).fetchone()
            run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (arun_id,)).fetchone()

        if not proj or not run:
            with connect(self.db_path) as conn:
                conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='FAILED', last_error_code='MISSING_PROJECT_OR_RUN', updated_at=CURRENT_TIMESTAMP
                       WHERE job_id=? AND status='CLAIMED' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                    (job_id, self.worker_id, lease_token),
                )
                conn.commit()
            return {"job_id": job_id, "status": "FAILED", "error_code": "MISSING_PROJECT_OR_RUN"}

        repo_path = Path(proj["repo_path"])

        # Every verification goes through the backend-agnostic dispatcher (ADR 0011 §8): without a discovery
        # snapshot and an active v2 routing table there is nothing measured to route to, and the job is kept for a
        # human with the manual prompt instead of falling back to the agy adapter.
        from agi_maestro.dispatch_bridge import DispatcherUnavailable, require_dispatcher

        prompt_text = build_verification_prompt(
            self.db_path,
            audit_run_id=arun_id,
            verification_run_id=vrun_id,
            app_home=self.app_home,
        )
        prompt_file = self._write_manual_prompt_file(repo_path, arun_id, prompt_text)
        # The manual prompt file keeps MCP submission (for an interactive Antigravity session); the headless
        # dispatch cannot use MCP, so it returns verdicts as structured JSON (structured_delivery.py). The
        # dispatcher always asks for the JSON schema, whatever backend it picks.
        from agi_maestro.structured_delivery import adapt_verification_prompt_for_structured_delivery

        prompt_text = adapt_verification_prompt_for_structured_delivery(prompt_text, arun_id, vrun_id)

        try:
            snapshot, _routing_table = require_dispatcher(self.db_path)
        except DispatcherUnavailable as exc:
            return self._block_for_manual_verification(
                job_id=job_id,
                lease_token=lease_token,
                expected_status="CLAIMED",
                project_key=pkey,
                audit_run_id=arun_id,
                verification_run_id=vrun_id,
                attempt=attempt,
                error_code="DISPATCHER_UNAVAILABLE",
                error_message=str(exc),
                prompt_file=prompt_file,
                prompt_text=prompt_text,
                now=now,
            )

        # Step 2.5: Evaluate candidate finding and deterministic model routing
        with connect(self.db_path) as conn:
            candidates = _select_candidates_for_verification_run(conn, arun_id, vrun_id)
            snap_row = conn.execute("SELECT * FROM audit_snapshots WHERE run_id=?", (arun_id,)).fetchone()

        # Route by the most severe candidate whose cited evidence matches the snapshot: CRITICAL -> CATASTROPHIC
        # tier, HIGH -> CRITICAL tier (model_policy.route_model). A candidate whose evidence does not match (often a
        # false positive) never blocks the run: it is verified like every other candidate, it just cannot raise
        # the tier. With no validated HIGH/CRITICAL candidate the run is routine verification.
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

        def _sev(c: Any) -> str:
            return str(c["severity"] or "MEDIUM").upper()

        ordered = sorted(candidates, key=lambda c: -sev_rank.get(_sev(c), 0))
        snapshot_info: dict[str, Any] | None = None
        if snap_row:
            snap_keys = set(snap_row.keys()) if hasattr(snap_row, "keys") else set()
            snapshot_info = {
                "snapshot_id": str(snap_row["snapshot_id"]),
                "base_commit_sha": str(snap_row["base_commit_sha"]),
                "working_tree_hash": str(snap_row["working_tree_hash"]),
                "file_hashes": json.loads(str(snap_row["file_hashes_json"] or "{}")),
                "snapshot_complete": (
                    bool(int(snap_row["snapshot_complete"]))
                    if ("snapshot_complete" in snap_keys and snap_row["snapshot_complete"] is not None)
                    else True
                ),
                "incomplete_reason": snap_row["incomplete_reason"] if "incomplete_reason" in snap_keys else None,
            }
        top_cand = None
        evidence_gate_status = "UNCHECKED"
        for c in ordered:
            if sev_rank.get(_sev(c), 0) < sev_rank["HIGH"] or snapshot_info is None:
                break
            ev_test = validate_single_finding_evidence(
                repo_path=repo_path,
                snapshot_info=snapshot_info,
                candidate=dict(c),
                source_evidence={
                    "file_path": c["file_path"],
                    "line_start": c["line_start"],
                    "line_end": c["line_end"],
                    "symbol": c["symbol"],
                },
                _allow_candidate_excerpt_fallback=True,
            )
            if ev_test["passed"]:
                top_cand, evidence_gate_status = c, "PASSED"
                break
        if top_cand is None:
            top_cand = ordered[0] if ordered else None
            cand_sev = "MEDIUM" if top_cand is None or sev_rank.get(_sev(top_cand), 0) >= sev_rank["HIGH"] else _sev(top_cand)
        else:
            cand_sev = _sev(top_cand)
        cand_cat = str(top_cand["category"] or "GENERAL").upper() if top_cand else "GENERAL"
        cand_fingerprint = str(top_cand["fingerprint"]) if top_cand else None

        from agi_maestro.model_policy import ExecutionIntent, ModelRoutingRequest, TaskType, route_model
        from agi_maestro.model_registry import RoutingTier
        from agi_maestro.model_budget import build_minimized_evidence_package

        primary_model = (str(run["primary_model"] or "").strip() if "primary_model" in run.keys() else "") or None

        # A run with any HIGH/CRITICAL candidate stays critical verification (its verifier may use the
        # CRITICAL model to leave the primary's line); only the tier escalation needs a validated candidate.
        has_high = bool(ordered) and sev_rank.get(_sev(ordered[0]), 0) >= sev_rank["HIGH"]
        task_type = TaskType.CRITICAL_VERIFICATION if has_high else TaskType.ROUTINE_VERIFICATION
        req = ModelRoutingRequest(
            task_type=task_type,
            severity=cand_sev,
            finding_category=cand_cat,
            evidence_gate_status=evidence_gate_status,
            execution_intent=ExecutionIntent.REQUIRED_CRITICAL_VERIFICATION,
            audit_run_id=arun_id,
            finding_fingerprint=cand_fingerprint,
            primary_model=primary_model,
        )
        decision = route_model(req, db_path=self.db_path)

        # Check if routing is blocked (e.g. unvalidated evidence blocks critical verification)
        if decision.is_blocked:
            block_code = decision.routing_status.value
            block_msg = decision.blocked_reason or decision.decision_reason
            with connect(self.db_path) as conn:
                if not self._verify_active_lease(conn, job_id=job_id, lease_token=lease_token, expected_status="CLAIMED", now=now):
                    return {"job_id": job_id, "audit_run_id": arun_id, "verification_run_id": vrun_id, "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
                upd = conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='BLOCKED_CONFIGURATION',
                           last_error_code=?,
                           last_error_message=?,
                           updated_at=CURRENT_TIMESTAMP
                       WHERE job_id=? AND status='CLAIMED' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                    (block_code, block_msg, job_id, self.worker_id, lease_token),
                )
                if upd.rowcount != 1:
                    return {"job_id": job_id, "audit_run_id": arun_id, "verification_run_id": vrun_id, "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='BLOCKED',
                           dispatch_attempt=?,
                           error_code=?,
                           error_message=?
                       WHERE verification_run_id=?""",
                    (attempt, block_code, block_msg, vrun_id),
                )
                transition_audit_run_status(conn, arun_id, "VERIFICATION_BLOCKED", error=block_msg)
                record_event(
                    conn,
                    "VERIFICATION_ROUTING_BLOCKED",
                    project_key=pkey,
                    run_id=arun_id,
                    level="WARNING",
                    details={
                        "job_id": job_id,
                        "verification_run_id": vrun_id,
                        "routing_status": block_code,
                        "error_message": block_msg,
                    },
                    jsonl_path=self.jsonl_path,
                )
                conn.commit()
            return {
                "job_id": job_id,
                "audit_run_id": arun_id,
                "verification_run_id": vrun_id,
                "status": "BLOCKED",
                "error_code": block_code,
                "error_message": block_msg,
            }

        if decision.routing_tier in (RoutingTier.CRITICAL, RoutingTier.CATASTROPHIC) and top_cand:
            min_pkg = build_minimized_evidence_package(
                finding=dict(top_cand),
                evidence_gate_status=evidence_gate_status,
            )
            prompt_text = prompt_text + "\n\n" + min_pkg.to_prompt_text()

        # Step 3: Atomic lease check + durable transition to DISPATCHING before the model call
        conn = connect(self.db_path)
        conn.isolation_level = None
        try:
            conn.execute("BEGIN IMMEDIATE")
            if not self._verify_active_lease(
                conn,
                job_id=job_id,
                lease_token=lease_token,
                expected_status="CLAIMED",
                check_expiry=True,
                now=now,
            ):
                conn.execute("ROLLBACK")
                return {
                    "job_id": job_id,
                    "audit_run_id": arun_id,
                    "verification_run_id": vrun_id,
                    "status": "LEASE_LOST",
                    "error_code": "STALE_WORKER_FENCED",
                    "error_message": "Worker lease expired or was reassigned before dispatch; aborting the model call.",
                }
            upd = conn.execute(
                """UPDATE verification_dispatch_queue
                   SET status='DISPATCHING', updated_at=CURRENT_TIMESTAMP
                   WHERE job_id=? AND status='CLAIMED' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                (job_id, self.worker_id, lease_token),
            )
            if upd.rowcount != 1:
                conn.execute("ROLLBACK")
                return {
                    "job_id": job_id,
                    "audit_run_id": arun_id,
                    "verification_run_id": vrun_id,
                    "status": "LEASE_LOST",
                    "error_code": "STALE_WORKER_FENCED",
                }
            conn.execute(
                """UPDATE audit_verification_runs
                   SET status='DISPATCHING', dispatch_attempt=?, started_at=COALESCE(started_at, CURRENT_TIMESTAMP)
                   WHERE verification_run_id=?""",
                (attempt, vrun_id),
            )
            if str(run["status"]) != "READY_FOR_REVIEW":
                transition_audit_run_status(conn, arun_id, "VERIFICATION_DISPATCHING")
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

        # Step 4: Dispatch through the backend-agnostic dispatcher, with the routed model and context minimization
        dispatch_res, accepted_candidate = self._dispatch_through_dispatcher(
            task_type=req.task_type,
            prompt_text=prompt_text,
            repo_path=repo_path,
            run=run,
            decision=decision,
            snapshot=snapshot,
            claims=[
                {"affected_file": c["file_path"], "line_start": c["line_start"], "line_end": c["line_end"]}
                for c in candidates
            ],
            candidates=candidates,
            project_key=pkey,
            audit_run_id=arun_id,
            verification_run_id=vrun_id,
            finding_fingerprint=cand_fingerprint,
        )
        if dispatch_res.error_code == "NO_CANDIDATE":
            # Nothing could be dispatched: keep the job for a human with the manual verification prompt.
            return self._block_for_manual_verification(
                job_id=job_id,
                lease_token=lease_token,
                expected_status="DISPATCHING",
                project_key=pkey,
                audit_run_id=arun_id,
                verification_run_id=vrun_id,
                attempt=attempt,
                error_code="NO_CANDIDATE",
                error_message=str(dispatch_res.error_message or "No candidate could be dispatched."),
                prompt_file=prompt_file,
                prompt_text=prompt_text,
                now=now,
            )

        # Step 4b: Structured delivery - validate the verdict payload BEFORE the job becomes RUNNING, so an
        # unusable answer takes the normal retryable-failure path instead of stranding the run.
        structured_payload: dict[str, Any] | None = None
        if dispatch_res.ok and dispatch_res.conversation_id:
            from dataclasses import replace as _dc_replace

            from agi_maestro.structured_delivery import (
                VERIFICATION_RESULT_SCHEMA,
                StructuredDeliveryError,
                agent_result_payload,
                parse_structured_result,
            )

            # The dispatcher already validated the schema; the agy adapter's answer is parsed from its events.
            raw_payload = getattr(dispatch_res, "structured_output", None)
            try:
                structured_payload = parse_structured_result(
                    raw_payload if raw_payload is not None else agent_result_payload(dispatch_res),
                    VERIFICATION_RESULT_SCHEMA,
                )
            except StructuredDeliveryError as exc:
                dispatch_res = _dc_replace(
                    dispatch_res, ok=False, status="STRUCTURED_OUTPUT_INVALID",
                    error_code="STRUCTURED_OUTPUT_INVALID", error_message=str(exc)[:500],
                )
            if structured_payload is not None:
                problem = structured_verdicts_problem(
                    structured_payload, [str(c["candidate_finding_id"]) for c in candidates]
                )
                if problem:
                    structured_payload = None
                    dispatch_res = _dc_replace(
                        dispatch_res, ok=False, status="STRUCTURED_OUTPUT_INCOMPLETE",
                        error_code="STRUCTURED_OUTPUT_INCOMPLETE", error_message=problem[:500],
                    )

        # Step 5: Persist dispatch outcome with lease fencing and uncertainty guard on persistence failure
        if dispatch_res.ok and dispatch_res.conversation_id:
            try:
                if self._persist_hook is not None:
                    self._persist_hook(job_id, dispatch_res)
                conn = connect(self.db_path)
                conn.isolation_level = None
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    upd = conn.execute(
                        """UPDATE verification_dispatch_queue
                           SET status='RUNNING',
                               verifier_conversation_id=?,
                               last_error_code=NULL,
                               last_error_message=NULL,
                               updated_at=CURRENT_TIMESTAMP
                           WHERE job_id=? AND status='DISPATCHING' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                        (dispatch_res.conversation_id, job_id, self.worker_id, lease_token),
                    )
                    if upd.rowcount != 1:
                        conn.execute("ROLLBACK")
                        return {
                            "job_id": job_id,
                            "audit_run_id": arun_id,
                            "verification_run_id": vrun_id,
                            "status": "LEASE_LOST",
                            "error_code": "STALE_WORKER_FENCED",
                        }
                    attest_status = getattr(dispatch_res, "attestation_status", "MODEL_ATTESTATION_INCOMPLETE")
                    # The dispatcher attested the model itself: the run records that, not a caller claim.
                    m_source = "DISPATCHER"
                    verifier_backend = (
                        str(accepted_candidate.info.backend) if accepted_candidate is not None else None
                    )
                    verifier_family = (
                        str(accepted_candidate.info.family) if accepted_candidate is not None else None
                    )
                    conn.execute(
                        """UPDATE audit_verification_runs
                           SET status='RUNNING',
                               verifier_conversation_id=?,
                               verifier_model_id=?,
                               verifier_model_source=?,
                               verifier_attestation_status=?,
                               verifier_agent_id=?,
                               invocation_mechanism=?,
                               requested_model=?,
                               observed_model=?,
                               input_tokens=?,
                               output_tokens=?,
                               thinking_tokens=?,
                               total_tokens=?,
                               execution_duration=?,
                               verifier_backend=COALESCE(?, verifier_backend),
                               verifier_family=COALESCE(?, verifier_family),
                               error_code=NULL,
                               error_message=NULL
                           WHERE verification_run_id=?""",
                        (
                            dispatch_res.conversation_id,
                            dispatch_res.model_id,
                            m_source,
                            attest_status,
                            dispatch_res.agent_id,
                            dispatch_res.invocation_mechanism,
                            getattr(dispatch_res, "requested_model", None),
                            getattr(dispatch_res, "observed_model", None),
                            int(getattr(dispatch_res, "input_tokens", 0) or 0),
                            int(getattr(dispatch_res, "output_tokens", 0) or 0),
                            int(getattr(dispatch_res, "thinking_tokens", 0) or 0),
                            int(getattr(dispatch_res, "total_tokens", 0) or 0),
                            float(getattr(dispatch_res, "execution_duration", 0.0) or 0.0),
                            verifier_backend,
                            verifier_family,
                            vrun_id,
                        ),
                    )
                    if str(run["status"]) != "READY_FOR_REVIEW":
                        transition_audit_run_status(conn, arun_id, "VERIFICATION_RUNNING")
                    record_event(
                        conn,
                        "VERIFICATION_CONVERSATION_DISPATCHED",
                        project_key=pkey,
                        run_id=arun_id,
                        details={
                            "job_id": job_id,
                            "verification_run_id": vrun_id,
                            "verifier_conversation_id": dispatch_res.conversation_id,
                            "verifier_model_id": dispatch_res.model_id,
                            "verifier_agent_id": dispatch_res.agent_id,
                            "attempt": attempt,
                        },
                        jsonl_path=self.jsonl_path,
                    )
                    conn.execute("COMMIT")
                finally:
                    conn.close()
                # The conversation id is durably recorded (RUNNING) at this point: a failure while submitting the
                # verdicts must not be reported as a conversation-id persistence failure below.
                try:
                    submission = self._submit_structured_verdicts(
                        job_id=job_id, project_key=pkey, audit_run_id=arun_id, verification_run_id=vrun_id,
                        dispatch_res=dispatch_res, payload=structured_payload,
                    )
                except Exception as submit_exc:  # noqa: BLE001 - reported; the run stays RUNNING for manual review
                    submission = {
                        "structured_submission": "ERROR",
                        "structured_error": f"{type(submit_exc).__name__}: {submit_exc}"[:500],
                    }
                outcome = {
                    "job_id": job_id,
                    "audit_run_id": arun_id,
                    "verification_run_id": vrun_id,
                    "status": "RUNNING",
                    "verifier_conversation_id": dispatch_res.conversation_id,
                    "verifier_model_id": dispatch_res.model_id,
                    "verifier_agent_id": dispatch_res.agent_id,
                    **submission,
                }
                if submission.get("structured_submission") == "SUBMITTED" and self.auto_finalize:
                    outcome.update(self._finalize_after_submission(arun_id, vrun_id))
                elif submission.get("structured_submission") == "REJECTED" and attempt < max_attempts:
                    outcome.update(self._requeue_after_rejection(pkey, arun_id))
                return outcome
            except Exception as persist_exc:
                err_msg = (
                    f"Verifier conversation was created, but persisting conversation ID failed: {persist_exc}. "
                    "Marked DISPATCH_UNCERTAIN to prevent duplicate conversations."
                )
                with connect(self.db_path) as conn:
                    upd = conn.execute(
                        """UPDATE verification_dispatch_queue
                           SET status='DISPATCH_UNCERTAIN',
                               last_error_code='CONVERSATION_ID_PERSISTENCE_FAILED',
                               last_error_message=?,
                               updated_at=CURRENT_TIMESTAMP
                           WHERE job_id=? AND status='DISPATCHING' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                        (err_msg, job_id, self.worker_id, lease_token),
                    )
                    if upd.rowcount == 1:
                        conn.execute(
                            """UPDATE audit_verification_runs
                               SET status='UNCERTAIN',
                                   error_code='CONVERSATION_ID_PERSISTENCE_FAILED',
                                   error_message=?
                               WHERE verification_run_id=?""",
                            (err_msg, vrun_id),
                        )
                        if str(run["status"]) != "READY_FOR_REVIEW":
                            transition_audit_run_status(conn, arun_id, "VERIFICATION_UNCERTAIN", error=err_msg)
                        record_event(
                            conn,
                            "VERIFICATION_DISPATCH_UNCERTAIN",
                            project_key=pkey,
                            run_id=arun_id,
                            level="ERROR",
                            details={
                                "job_id": job_id,
                                "verification_run_id": vrun_id,
                                "error_code": "CONVERSATION_ID_PERSISTENCE_FAILED",
                                "error_message": err_msg,
                            },
                            jsonl_path=self.jsonl_path,
                        )
                        conn.commit()
                return {
                    "job_id": job_id,
                    "audit_run_id": arun_id,
                    "verification_run_id": vrun_id,
                    "status": "DISPATCH_UNCERTAIN",
                    "error_code": "CONVERSATION_ID_PERSISTENCE_FAILED",
                    "error_message": err_msg,
                }

        if dispatch_res.status == "PROVIDER_QUOTA_EXHAUSTED":
            # The provider refused (quota / rate limit). Park the job until the quota is likely back WITHOUT
            # spending one of its attempts; the next worker / weekly run picks it up after next_attempt_at. A reserve
            # skip already answered the skipped window's exact reset time (ADR 0016 §2), so the row is written with
            # that timestamp: no "now" captured before the dispatch and no truncation may move it before the reset.
            if dispatch_res.reserve_not_before:
                next_at = dispatch_res.reserve_not_before
            else:
                wait_s = int(dispatch_res.retry_after_seconds or PROVIDER_QUOTA_DEFAULT_WAIT_SECONDS)
                wait_s = max(60, min(wait_s, 7 * 86400))
                next_at = (curr_now + timedelta(seconds=wait_s)).isoformat()
            with connect(self.db_path) as conn:
                upd = conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='RETRYABLE_FAILURE',
                           attempt_count=MAX(0, attempt_count - 1),
                           lease_owner=NULL,
                           lease_token=NULL,
                           lease_expires_at=NULL,
                           next_attempt_at=?,
                           last_error_code='PROVIDER_QUOTA_EXHAUSTED',
                           last_error_message=?,
                           updated_at=CURRENT_TIMESTAMP
                       WHERE job_id=? AND status='DISPATCHING' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                    (next_at, dispatch_res.error_message, job_id, self.worker_id, lease_token),
                )
                if upd.rowcount != 1:
                    return {"job_id": job_id, "audit_run_id": arun_id, "verification_run_id": vrun_id, "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='PENDING', error_code='PROVIDER_QUOTA_EXHAUSTED', error_message=?
                       WHERE verification_run_id=?""",
                    (dispatch_res.error_message, vrun_id),
                )
                if str(run["status"]) != "READY_FOR_REVIEW":
                    transition_audit_run_status(
                        conn, arun_id, "VERIFICATION_PENDING", error=dispatch_res.error_message
                    )
                record_event(
                    conn,
                    "VERIFICATION_WAITING_PROVIDER_QUOTA",
                    project_key=pkey,
                    run_id=arun_id,
                    level="WARNING",
                    details={"job_id": job_id, "verification_run_id": vrun_id, "retry_at": next_at,
                             "model": dispatch_res.requested_model, "error_message": dispatch_res.error_message},
                    jsonl_path=self.jsonl_path,
                )
                conn.commit()
            return {
                "job_id": job_id,
                "audit_run_id": arun_id,
                "verification_run_id": vrun_id,
                "status": "WAITING_PROVIDER_QUOTA",
                "retry_at": next_at,
                "error_code": "PROVIDER_QUOTA_EXHAUSTED",
                "error_message": dispatch_res.error_message,
                # The pools the reserve skipped, so the audit kind tells a reserve park from a provider quota park.
                "reserve_pools": list(dispatch_res.reserve_pools),
            }

        if dispatch_res.status == "BUDGET_EXHAUSTED":
            # A per-job budget refusal parks the verification instead of failing it (ADR 0015 §8): raising the
            # limit and running verification again claims and resumes this row without burning an attempt.
            with connect(self.db_path) as conn:
                upd = conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='BLOCKED_CONFIGURATION',
                           attempt_count=MAX(0, attempt_count - 1),
                           lease_owner=NULL,
                           lease_token=NULL,
                           lease_expires_at=NULL,
                           last_error_code='BUDGET_EXHAUSTED',
                           last_error_message=?,
                           updated_at=CURRENT_TIMESTAMP
                       WHERE job_id=? AND status='DISPATCHING' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                    (dispatch_res.error_message, job_id, self.worker_id, lease_token),
                )
                if upd.rowcount != 1:
                    return {"job_id": job_id, "audit_run_id": arun_id, "verification_run_id": vrun_id, "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='BLOCKED',
                           error_code='BUDGET_EXHAUSTED',
                           error_message=?
                       WHERE verification_run_id=?""",
                    (dispatch_res.error_message, vrun_id),
                )
                if str(run["status"]) != "READY_FOR_REVIEW":
                    transition_audit_run_status(
                        conn, arun_id, "VERIFICATION_BLOCKED", error=dispatch_res.error_message
                    )
                record_event(
                    conn,
                    "VERIFICATION_BLOCKED_BUDGET",
                    project_key=pkey,
                    run_id=arun_id,
                    level="WARNING",
                    details={
                        "job_id": job_id,
                        "verification_run_id": vrun_id,
                        "error_code": "BUDGET_EXHAUSTED",
                        "error_message": dispatch_res.error_message,
                    },
                    jsonl_path=self.jsonl_path,
                )
                conn.commit()
            budget_payload: dict[str, Any] = {
                "job_id": job_id,
                "audit_run_id": arun_id,
                "verification_run_id": vrun_id,
                "status": "BLOCKED",
                "error_code": "BUDGET_EXHAUSTED",
                "error_message": dispatch_res.error_message,
            }
            if dispatch_res.budget_setting:
                budget_payload["budget_setting"] = dispatch_res.budget_setting
            return budget_payload

        # A full concurrency slot is transient: it takes the retry path below, not BLOCKED_CONFIGURATION.
        if dispatch_res.status == "BLOCKED_BUDGET" and dispatch_res.error_code != "REJECTED_CONCURRENCY":
            with connect(self.db_path) as conn:
                upd = conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='BLOCKED_CONFIGURATION',
                           last_error_code=?,
                           last_error_message=?,
                           updated_at=CURRENT_TIMESTAMP
                       WHERE job_id=? AND status='DISPATCHING' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                    (dispatch_res.error_code, dispatch_res.error_message, job_id, self.worker_id, lease_token),
                )
                if upd.rowcount != 1:
                    return {"job_id": job_id, "audit_run_id": arun_id, "verification_run_id": vrun_id, "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='BLOCKED',
                           error_code=?,
                           error_message=?
                       WHERE verification_run_id=?""",
                    (dispatch_res.error_code, dispatch_res.error_message, vrun_id),
                )
                if str(run["status"]) != "READY_FOR_REVIEW":
                    transition_audit_run_status(
                        conn, arun_id, "VERIFICATION_BLOCKED", error=dispatch_res.error_message
                    )
                record_event(
                    conn,
                    "VERIFICATION_BLOCKED_BUDGET",
                    project_key=pkey,
                    run_id=arun_id,
                    level="WARNING",
                    details={
                        "job_id": job_id,
                        "verification_run_id": vrun_id,
                        "error_code": dispatch_res.error_code,
                        "error_message": dispatch_res.error_message,
                    },
                    jsonl_path=self.jsonl_path,
                )
                conn.commit()
            return {
                "job_id": job_id,
                "audit_run_id": arun_id,
                "verification_run_id": vrun_id,
                "status": "BLOCKED",
                "error_code": dispatch_res.error_code,
                "error_message": dispatch_res.error_message,
            }

        # Failure -> retryable if attempts remain, unless a retry cannot fix it (sign-in, policy, routing gates)
        if (
            attempt < max_attempts
            and dispatch_res.status not in PERMANENT_DISPATCH_STATUSES
        ):
            next_at = (curr_now + timedelta(seconds=self.retry_backoff_seconds * attempt)).isoformat()
            with connect(self.db_path) as conn:
                upd = conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='RETRYABLE_FAILURE',
                           lease_owner=NULL,
                           lease_token=NULL,
                           lease_expires_at=NULL,
                           next_attempt_at=?,
                           last_error_code=?,
                           last_error_message=?,
                           updated_at=CURRENT_TIMESTAMP
                       WHERE job_id=? AND status='DISPATCHING' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                    (next_at, dispatch_res.error_code, dispatch_res.error_message, job_id, self.worker_id, lease_token),
                )
                if upd.rowcount != 1:
                    return {"job_id": job_id, "audit_run_id": arun_id, "verification_run_id": vrun_id, "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='PENDING',
                           error_code=?,
                           error_message=?
                       WHERE verification_run_id=?""",
                    (dispatch_res.error_code, dispatch_res.error_message, vrun_id),
                )
                if str(run["status"]) != "READY_FOR_REVIEW":
                    transition_audit_run_status(
                        conn, arun_id, "VERIFICATION_PENDING", error=dispatch_res.error_message
                    )
                conn.commit()
            return {
                "job_id": job_id,
                "audit_run_id": arun_id,
                "verification_run_id": vrun_id,
                "status": "RETRYABLE_FAILURE",
                "attempt": attempt,
                "max_attempts": max_attempts,
                "error_code": dispatch_res.error_code,
                "error_message": dispatch_res.error_message,
            }

        with connect(self.db_path) as conn:
            upd = conn.execute(
                """UPDATE verification_dispatch_queue
                   SET status='FAILED',
                       lease_owner=NULL,
                       lease_token=NULL,
                       last_error_code=?,
                       last_error_message=?,
                       updated_at=CURRENT_TIMESTAMP
                   WHERE job_id=? AND status='DISPATCHING' AND lease_owner=? AND COALESCE(lease_token, '')=?""",
                (dispatch_res.error_code, dispatch_res.error_message, job_id, self.worker_id, lease_token),
            )
            if upd.rowcount != 1:
                return {"job_id": job_id, "audit_run_id": arun_id, "verification_run_id": vrun_id, "status": "LEASE_LOST", "error_code": "STALE_WORKER_FENCED"}
            conn.execute(
                """UPDATE audit_verification_runs
                   SET status='FAILED',
                       error_code=?,
                       error_message=?,
                       completed_at=CURRENT_TIMESTAMP
                   WHERE verification_run_id=?""",
                (dispatch_res.error_code, dispatch_res.error_message, vrun_id),
            )
            if str(run["status"]) != "READY_FOR_REVIEW":
                transition_audit_run_status(
                    conn, arun_id, "VERIFICATION_FAILED", error=dispatch_res.error_message
                )
            conn.commit()
        res_payload: dict[str, Any] = {
            "job_id": job_id,
            "audit_run_id": arun_id,
            "verification_run_id": vrun_id,
            "status": "FAILED",
            "attempt": attempt,
            "max_attempts": max_attempts,
            "error_code": dispatch_res.error_code,
            "error_message": dispatch_res.error_message,
        }
        if dispatch_res.budget_setting:
            res_payload["budget_setting"] = dispatch_res.budget_setting
        return res_payload

    def run_loop(
        self,
        *,
        once: bool = False,
        poll_interval_seconds: float = 5.0,
        max_iterations: int | None = None,
    ) -> list[dict[str, Any]]:
        """Run the persistent verifier worker loop with clean signal shutdown."""
        try:
            signal.signal(signal.SIGINT, self.request_stop)
            signal.signal(signal.SIGTERM, self.request_stop)
        except (ValueError, OSError):
            pass

        processed: list[dict[str, Any]] = []
        iterations = 0
        while not self._stop_requested:
            iterations += 1
            res = self.process_one_job()
            if res is not None:
                processed.append(res)
                if str(res.get("error_code") or "") == "BUDGET_EXHAUSTED":
                    break
            if once:
                break
            if max_iterations is not None and iterations >= max_iterations:
                break
            if res is None and not self._stop_requested:
                time.sleep(max(0.05, float(poll_interval_seconds)))
        return processed

    def _write_manual_prompt_file(self, repo_path: Path, audit_run_id: str, prompt_text: str) -> Path:
        """Write the manual verification prompt into the data directory's reports, never into the audited repository.

        The audited repository is read-only to the program: a folder the operating system protects (Windows'
        Controlled Folder Access on Documents, for one) refuses a new directory there, and that refusal used to fail
        every verification before it was dispatched. ``repo_path`` is kept in the signature for the callers.
        """
        from agi_maestro.redaction import redact_report_text

        del repo_path  # the prompt never goes into the repository
        target = paths.reports_dir(self.app_home) / audit_run_id / "manual-verification-prompt.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(redact_report_text(prompt_text), encoding="utf-8")
        return target


def _release_engine_job(conn: Any, run: Any, audit_run_id: str) -> None:
    """Clear ``audit_runs.engine_job_id``: the run is handed to another worker, so the ended job no longer owns it.

    Only a run whose job no longer holds it is handed over: a job that is ``QUEUED``, ``RUNNING``, ``WAITING`` or
    ``NEEDS_ATTENTION`` still owns its run, and a run under review (``READY_FOR_REVIEW``, ``PENDING_APPROVAL``) is a
    finished report that no handover may take away from its job. A database that predates migration 26 has no column,
    and nothing is written for it.
    """
    from agi_maestro.db import ENGINE_HELD_JOB_STATES

    if "engine_job_id" not in run.keys():
        return
    if str(run["status"]) in _UNDER_REVIEW_STATES:
        return
    job_id = run["engine_job_id"]
    if job_id:
        try:
            job = conn.execute("SELECT state FROM engine_jobs WHERE job_id=?", (str(job_id),)).fetchone()
        except sqlite3.Error:
            job = None
        if job is not None and str(job["state"]) in ENGINE_HELD_JOB_STATES:
            return
    conn.execute("UPDATE audit_runs SET engine_job_id=NULL WHERE run_id=?", (audit_run_id,))


def recover_verification_job(
    db_path: Path,
    *,
    project_key: str,
    audit_run_id: str,
    action: str,
    verifier_conversation_id: str | None = None,
    candidate_finding_id: str | None = None,
    now: datetime | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Deterministically recover blocked, uncertain, failed, or unverifiable verification states.

    Supported actions:
    - `attach-conversation`: Attach a known verifier conversation ID to a `DISPATCH_UNCERTAIN` or `BLOCKED_CONFIGURATION` job and move to `RUNNING`.
    - `requeue`: Explicitly reset a `BLOCKED_CONFIGURATION`, `DISPATCH_UNCERTAIN`, `RETRYABLE_FAILURE`, or `FAILED` job (or expired lease) to `QUEUED` for fresh dispatch while preserving prior attempt and conversation history.
    - `archive-unverifiable`: Explicitly archive an `UNVERIFIABLE` candidate finding under recovery policy so remaining verified findings can finalize.
    - `archive-run`: Archive the entire audit run when superseded or abandoned.
    """
    from agi_maestro.db import _parse_timestamp, connect, record_event

    curr_now = now or datetime.now(timezone.utc)
    conn = connect(db_path)
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        run = conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
            (audit_run_id, project_key),
        ).fetchone()
        if not run:
            raise RuntimeError(f"Audit run '{audit_run_id}' not found for project '{project_key}'.")
        vrun = conn.execute(
            "SELECT * FROM audit_verification_runs WHERE audit_run_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (audit_run_id,),
        ).fetchone()
        if not vrun:
            raise RuntimeError(f"No verification run exists for audit run '{audit_run_id}'.")
        vrun_id = str(vrun["verification_run_id"])
        q_row = conn.execute(
            "SELECT * FROM verification_dispatch_queue WHERE verification_run_id=?",
            (vrun_id,),
        ).fetchone()

        if action == "attach-conversation":
            if not is_valid_conversation_id(verifier_conversation_id):
                raise ValueError("Valid --conversation-id is required for action 'attach-conversation'.")
            cid = str(verifier_conversation_id).strip()
            if run["agent_conversation_id"] and str(run["agent_conversation_id"]).strip().lower() == cid.lower():
                raise RuntimeError("verifier_conversation_id cannot match primary audit conversation.")
            if q_row is not None and str(q_row["status"]) in ("CLAIMED", "DISPATCHING"):
                lease_dt = _parse_timestamp(q_row["lease_expires_at"])
                if lease_dt is None or curr_now < lease_dt:
                    raise RuntimeError(
                        f"Cannot attach conversation while job '{q_row['job_id']}' holds an active non-expired "
                        f"{q_row['status']} lease owned by '{q_row['lease_owner']}'."
                    )
            conn.execute(
                """UPDATE verification_dispatch_queue
                   SET status='RUNNING', verifier_conversation_id=?,
                       lease_owner=NULL, lease_token=NULL,
                       last_error_code=NULL, last_error_message=NULL, updated_at=CURRENT_TIMESTAMP
                   WHERE verification_run_id=?""",
                (cid, vrun_id),
            )
            conn.execute(
                """UPDATE audit_verification_runs
                   SET status='RUNNING', verifier_conversation_id=?,
                       error_code=NULL, error_message=NULL, started_at=COALESCE(started_at, CURRENT_TIMESTAMP)
                   WHERE verification_run_id=?""",
                (cid, vrun_id),
            )
            transition_audit_run_status(conn, audit_run_id, "VERIFICATION_RUNNING", error="")
            record_event(
                conn,
                "VERIFICATION_JOB_RECOVERED_ATTACHED",
                project_key=project_key,
                run_id=audit_run_id,
                details={"verification_run_id": vrun_id, "verifier_conversation_id": cid},
                jsonl_path=jsonl_path,
            )
            _release_engine_job(conn, run, audit_run_id)
            conn.execute("COMMIT")
            return {
                "audit_run_id": audit_run_id,
                "verification_run_id": vrun_id,
                "action": action,
                "status": "VERIFICATION_RUNNING",
                "verifier_conversation_id": cid,
            }

        if action == "requeue":
            if q_row is not None:
                q_status = str(q_row["status"])
                if q_status in ("CLAIMED", "DISPATCHING"):
                    lease_dt = _parse_timestamp(q_row["lease_expires_at"])
                    if lease_dt is None or curr_now < lease_dt:
                        raise RuntimeError(
                            f"Cannot manually requeue job '{q_row['job_id']}': worker '{q_row['lease_owner']}' "
                            f"holds an active non-expired {q_status} lease until {q_row['lease_expires_at']}."
                        )
                elif q_status not in ("BLOCKED_CONFIGURATION", "DISPATCH_UNCERTAIN", "RETRYABLE_FAILURE", "FAILED"):
                    if str(vrun["status"]) not in ("FAILED", "BLOCKED", "UNCERTAIN", "STALE"):
                        raise RuntimeError(
                            f"Cannot manually requeue job '{q_row['job_id']}' in queue state '{q_status}' "
                            f"(verification run state '{vrun['status']}')."
                        )

            if str(run["status"]) not in _UNDER_REVIEW_STATES:
                # A -DISC follow-up runs under a reviewable report: requeueing it must not move that report.
                transition_audit_run_status(conn, audit_run_id, "RECOVERABLE")
                transition_audit_run_status(conn, audit_run_id, "VERIFICATION_PENDING", error="")
            existing_sub_count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM finding_verification_results WHERE verification_run_id=?",
                    (vrun_id,),
                ).fetchone()[0]
                or 0
            )
            vrun_keys = vrun.keys()
            prior_sub_count = int(vrun["submission_count"] or 0) if "submission_count" in vrun_keys else 0
            prior_attempts = int(q_row["attempt_count"] or 0) if q_row else int(vrun["dispatch_attempt"] or 0)
            prior_conv = str(vrun["verifier_conversation_id"] or (q_row["verifier_conversation_id"] if q_row else "") or "").strip()

            if prior_sub_count >= 1 or existing_sub_count > 0 or prior_attempts > 0 or bool(prior_conv):
                conn.execute(
                    "UPDATE audit_verification_runs SET status='ARCHIVED', completed_at=CURRENT_TIMESTAMP WHERE verification_run_id=?",
                    (vrun_id,),
                )
                conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='FAILED', lease_owner=NULL, lease_token=NULL,
                           last_error_code='SUPERSEDED_BY_REQUEUE', updated_at=CURRENT_TIMESTAMP
                       WHERE verification_run_id=?""",
                    (vrun_id,),
                )
                # A -DISC follow-up only re-verifies discovered findings: primary candidates it never covered
                # (e.g. ones rejected by the primary verification) keep their status.
                disc_only = " AND source_origin='VERIFIER_DISCOVERED'" if vrun_id.endswith("-DISC") else ""
                conn.execute(
                    """UPDATE candidate_findings
                       SET status='CANDIDATE', updated_at=CURRENT_TIMESTAMP
                       WHERE run_id=? AND status != 'ARCHIVED' AND canonical_finding_id IS NULL""" + disc_only,
                    (audit_run_id,),
                )
                suffix = uuid.uuid4().hex[:6]
                disc_suffix = "-DISC" if vrun_id.endswith("-DISC") else ""
                new_vrun_id = f"VRUN-{audit_run_id}-R{suffix}{disc_suffix}"
                new_job_id = f"VJOB-{audit_run_id}-R{suffix}{disc_suffix}"
                next_max_attempts = max(int(q_row["max_attempts"] or 3) if q_row else 3, prior_attempts + 1)
                conn.execute(
                    """INSERT INTO audit_verification_runs(
                        verification_run_id, audit_run_id, project_key,
                        snapshot_id, base_commit_sha, idempotency_key, status, dispatch_attempt
                    ) VALUES(?, ?, ?, ?, ?, ?, 'PENDING', ?)""",
                    (
                        new_vrun_id,
                        audit_run_id,
                        project_key,
                        vrun["snapshot_id"],
                        vrun["base_commit_sha"],
                        f"idem-requeue-{audit_run_id}-{suffix}",
                        prior_attempts,
                    ),
                )
                conn.execute(
                    """INSERT INTO verification_dispatch_queue(
                        job_id, audit_run_id, verification_run_id, project_key,
                        snapshot_id, idempotency_key, status, attempt_count, max_attempts
                    ) VALUES(?, ?, ?, ?, ?, ?, 'QUEUED', ?, ?)""",
                    (
                        new_job_id,
                        audit_run_id,
                        new_vrun_id,
                        project_key,
                        vrun["snapshot_id"],
                        f"idem-q-requeue-{audit_run_id}-{suffix}",
                        prior_attempts,
                        next_max_attempts,
                    ),
                )
                superseded_vrun_id = vrun_id
                vrun_id = new_vrun_id
                job_id_out: str | None = new_job_id
            else:
                superseded_vrun_id = None
                conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='QUEUED',
                           lease_owner=NULL,
                           lease_token=NULL,
                           claimed_at=NULL,
                           lease_expires_at=NULL,
                           next_attempt_at=NULL,
                           last_error_code=NULL,
                           last_error_message=NULL,
                           updated_at=CURRENT_TIMESTAMP
                       WHERE verification_run_id=?""",
                    (vrun_id,),
                )
                conn.execute(
                    """UPDATE audit_verification_runs
                       SET status='PENDING', error_code=NULL, error_message=NULL
                       WHERE verification_run_id=?""",
                    (vrun_id,),
                )
                job_id_out = str(q_row["job_id"]) if q_row else None
            record_event(
                conn,
                "VERIFICATION_JOB_REQUEUED",
                project_key=project_key,
                run_id=audit_run_id,
                details={
                    "verification_run_id": vrun_id,
                    "superseded_verification_run_id": superseded_vrun_id,
                    "prior_attempts": prior_attempts,
                    "prior_conversation_id": prior_conv or None,
                    "job_id": job_id_out,
                },
                jsonl_path=jsonl_path,
            )
            _release_engine_job(conn, run, audit_run_id)
            conn.execute("COMMIT")
            return {
                "audit_run_id": audit_run_id,
                "verification_run_id": vrun_id,
                "superseded_verification_run_id": superseded_vrun_id,
                "preserved_attempt_count": prior_attempts,
                "preserved_verifier_conversation_id": prior_conv or None,
                "job_id": job_id_out,
                "action": action,
                "status": "VERIFICATION_PENDING",
                "queue_status": "QUEUED",
            }

        if action == "archive-unverifiable":
            if not candidate_finding_id:
                raise ValueError("--candidate-id is required for action 'archive-unverifiable'.")
            cand = conn.execute(
                "SELECT * FROM candidate_findings WHERE run_id=? AND candidate_finding_id=?",
                (audit_run_id, candidate_finding_id),
            ).fetchone()
            if not cand:
                raise RuntimeError(f"Candidate finding '{candidate_finding_id}' not found in run '{audit_run_id}'.")
            conn.execute(
                "UPDATE candidate_findings SET status='ARCHIVED', updated_at=CURRENT_TIMESTAMP WHERE candidate_id=?",
                (cand["candidate_id"],),
            )
            if run["status"] == "VERIFICATION_FAILED":
                transition_audit_run_status(conn, audit_run_id, "VERIFICATION_RUNNING", error="")
                conn.execute(
                    "UPDATE audit_verification_runs SET status='RUNNING', error_code=NULL, error_message=NULL WHERE verification_run_id=?",
                    (vrun_id,),
                )
            record_event(
                conn,
                "UNVERIFIABLE_CANDIDATE_ARCHIVED",
                project_key=project_key,
                run_id=audit_run_id,
                details={"candidate_finding_id": candidate_finding_id, "verification_run_id": vrun_id},
                jsonl_path=jsonl_path,
            )
            _release_engine_job(conn, run, audit_run_id)
            conn.execute("COMMIT")
            return {
                "audit_run_id": audit_run_id,
                "verification_run_id": vrun_id,
                "action": action,
                "archived_candidate_finding_id": candidate_finding_id,
            }

        if action == "archive-run":
            transition_audit_run_status(conn, audit_run_id, "ARCHIVED", finished=True)
            conn.execute(
                "UPDATE audit_verification_runs SET status='ARCHIVED', completed_at=CURRENT_TIMESTAMP WHERE verification_run_id=?",
                (vrun_id,),
            )
            conn.execute(
                "UPDATE verification_dispatch_queue SET status='FAILED', last_error_code='RUN_ARCHIVED', updated_at=CURRENT_TIMESTAMP WHERE verification_run_id=?",
                (vrun_id,),
            )
            conn.execute("COMMIT")
            return {
                "audit_run_id": audit_run_id,
                "verification_run_id": vrun_id,
                "action": action,
                "status": "ARCHIVED",
            }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()

    raise ValueError(f"Unsupported recovery action: '{action}'")


def get_verifier_worker_status(
    db_path: Path,
    *,
    project_key: str | None = None,
) -> dict[str, Any]:
    """Inspect verification worker queue status."""
    from agi_maestro.db import connect

    with connect(db_path) as conn:
        if project_key:
            p_rows = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchall()
            q_rows = conn.execute(
                "SELECT * FROM verification_dispatch_queue WHERE project_key=? ORDER BY created_at DESC, rowid DESC LIMIT 50",
                (project_key,),
            ).fetchall()
        else:
            p_rows = conn.execute("SELECT * FROM projects ORDER BY project_key").fetchall()
            q_rows = conn.execute(
                "SELECT * FROM verification_dispatch_queue ORDER BY created_at DESC, rowid DESC LIMIT 50"
            ).fetchall()

    projects_info: list[dict[str, Any]] = [
        {
            "project_key": str(p["project_key"]),
            "antigravity_project_id": p["antigravity_project_id"],
        }
        for p in p_rows
    ]

    counts_by_status: dict[str, int] = {st: 0 for st in ALLOWED_QUEUE_STATUSES}
    for q in q_rows:
        st = str(q["status"])
        counts_by_status[st] = counts_by_status.get(st, 0) + 1

    return {
        "projects": projects_info,
        "queue_counts": counts_by_status,
        "jobs": [dict(q) for q in q_rows],
    }


def get_quality_report(
    db_path: Path,
    *,
    project_key: str | None = None,
    audit_run_id: str | None = None,
) -> dict[str, Any]:
    """Return Phase 8 audit quality metrics and historical comparisons."""
    from agi_maestro.db import connect

    with connect(db_path) as conn:
        sql = "SELECT * FROM audit_quality_metrics WHERE 1=1"
        params: list[Any] = []
        if project_key:
            sql += " AND project_key=?"
            params.append(project_key)
        if audit_run_id:
            sql += " AND audit_run_id=?"
            params.append(audit_run_id)
        sql += " ORDER BY metric_id DESC LIMIT 100"
        rows = [dict(r) for r in conn.execute(sql, params).fetchall()]

    if not rows:
        return {
            "run_count": 0,
            "summary": {
                "total_primary_candidates": 0,
                "confirmed_findings": 0,
                "partially_confirmed_findings": 0,
                "rejected_findings": 0,
                "unverifiable_findings": 0,
                "evidence_validation_failures": 0,
                "fabricated_reference_detections": 0,
                "severity_changes": 0,
                "confidence_changes": 0,
                "remediation_proposals_rejected": 0,
                "dispatch_failures": 0,
                "actual_subagent_invocations": 0,
                "avg_finding_precision": None,
                "avg_evidence_accuracy": None,
                "avg_false_positive_rate": None,
                "avg_severity_calibration_rate": None,
                "avg_remediation_safety_rate": None,
            },
            "history": [],
        }

    n = len(rows)
    summary = {
        "total_primary_candidates": sum(int(r["total_primary_candidates"]) for r in rows),
        "verifier_discovered_candidates": sum(int(r["verifier_discovered_candidates"]) for r in rows),
        "confirmed_findings": sum(int(r["confirmed_findings"]) for r in rows),
        "partially_confirmed_findings": sum(int(r["partially_confirmed_findings"]) for r in rows),
        "rejected_findings": sum(int(r["rejected_findings"]) for r in rows),
        "unverifiable_findings": sum(int(r["unverifiable_findings"]) for r in rows),
        "evidence_validation_failures": sum(int(r["evidence_validation_failures"]) for r in rows),
        "fabricated_reference_detections": sum(int(r["fabricated_reference_detections"]) for r in rows),
        "severity_changes": sum(int(r["severity_changes"]) for r in rows),
        "confidence_changes": sum(int(r["confidence_changes"]) for r in rows),
        "remediation_proposals_rejected": sum(int(r["remediation_proposals_rejected"]) for r in rows),
        "dispatch_failures": sum(int(r["dispatch_failures"]) for r in rows),
        "actual_subagent_invocations": sum(int(r["actual_subagent_invocations"]) for r in rows),
        "avg_finding_precision": round(sum(float(r["finding_precision"] or 0.0) for r in rows) / n, 4),
        "avg_evidence_accuracy": round(sum(float(r["evidence_accuracy"] or 0.0) for r in rows) / n, 4),
        "avg_false_positive_rate": round(sum(float(r["false_positive_rate"] or 0.0) for r in rows) / n, 4),
        "avg_severity_calibration_rate": round(sum(float(r["severity_calibration_rate"] or 0.0) for r in rows) / n, 4),
        "avg_remediation_safety_rate": round(sum(float(r["remediation_safety_rate"] or 0.0) for r in rows) / n, 4),
    }
    return {
        "run_count": n,
        "summary": summary,
        "history": rows,
    }
