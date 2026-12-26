from __future__ import annotations

import errno
import hashlib
import json
import re
import secrets
import shutil
import sqlite3
import tempfile
import time
import os
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agi_maestro.redaction import sanitize_exception
from agi_maestro.telemetry import StructuredAuditLogger
from agi_maestro.verification import (
    ALLOWED_AUDIT_RUN_STATUSES,
    ALLOWED_CONFIDENCES,
    ALLOWED_EVIDENCE_STATUSES,
    ALLOWED_QUEUE_STATUSES,
    ALLOWED_SEVERITIES,
    ALLOWED_VERDICTS,
    ALLOWED_VERIFICATION_STATUSES,
    compute_source_excerpt_sha_for_candidate,
    create_or_get_audit_snapshot,
    recover_stale_verification_leases,
    resolve_repo_file_for_reading,
    stream_file_sha256,
    transition_audit_run_status,
    verify_snapshot_consistency,
)

ALLOWED_LIFECYCLES = (
    "OPEN",
    "DEFERRED",
    "DISMISSED",
    "SKIPPED",
    "RESOLVED",
    "STALE",
    "ARCHIVED",
    "REJECTED",
    # A finding an active learning rule suppressed (ADR 0016 §5): still created, still listed, never a defect.
    "SUPPRESSED",
)
ALLOWED_DECISIONS = ("APPLY", "DEFER", "DISMISS", "SKIP")

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS projects (
    project_key TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    repo_path TEXT NOT NULL UNIQUE,
    antigravity_project_id TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
    schedule_cron TEXT NOT NULL DEFAULT '0 4 * * 1',
    repo_fingerprint TEXT,
    last_known_commit TEXT,
    health_status TEXT NOT NULL DEFAULT 'HEALTHY' CHECK(health_status IN ('HEALTHY','MOVED_OR_MISSING','DEGRADED','PENDING_PROJECT_ID','BLOCKED_CONFIGURATION')),
    stale_timeout_seconds INTEGER NOT NULL DEFAULT 3600,
    max_retries INTEGER NOT NULL DEFAULT 2,
    max_run_retries INTEGER NOT NULL DEFAULT 2,
    min_free_mb INTEGER NOT NULL DEFAULT 500,
    allow_reserve_models INTEGER NOT NULL DEFAULT 0,
    test_isolation TEXT NOT NULL DEFAULT 'auto',
    test_image TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_runs (
    run_id TEXT PRIMARY KEY,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    trigger_source TEXT NOT NULL DEFAULT 'scheduled',
    status TEXT NOT NULL CHECK(status IN (
        'IDLE','PREFLIGHT','PRIMARY_AUDIT_RUNNING','DISPATCHED','ANALYZING',
        'VERIFICATION_PENDING','VERIFICATION_DISPATCHING','VERIFICATION_RUNNING',
        'EVIDENCE_VALIDATION','READY_FOR_REVIEW','PENDING_APPROVAL',
        'VERIFICATION_FAILED','VERIFICATION_BLOCKED','VERIFICATION_STALE','VERIFICATION_UNCERTAIN',
        'RECOVERABLE','FAILED','STALE','COMPLETED','PARTIAL','ARCHIVED',
        'INGESTED','APPROVED','EXECUTING','ROLLED_BACK','QUARANTINED','RECOVERED','SKIPPED'
    )),
    snapshot_id TEXT,
    base_commit TEXT,
    working_tree_hash TEXT,
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 2,
    heartbeat_at TEXT,
    superseded_by TEXT,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    agent_conversation_id TEXT,
    primary_model TEXT,
    primary_model_attestation TEXT,
    report_path TEXT,
    summary_json TEXT,
    error TEXT,
    profile TEXT,
    profile_hash TEXT,
    advisories_capped INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_active_audit_per_project
ON audit_runs(project_key) WHERE status IN (
    'PREFLIGHT','PRIMARY_AUDIT_RUNNING','DISPATCHED','ANALYZING',
    'VERIFICATION_PENDING','VERIFICATION_DISPATCHING','VERIFICATION_RUNNING',
    'EVIDENCE_VALIDATION','READY_FOR_REVIEW','PENDING_APPROVAL'
);
CREATE TABLE IF NOT EXISTS audit_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL UNIQUE REFERENCES audit_runs(run_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    repo_path TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    working_tree_hash TEXT NOT NULL,
    file_hashes_json TEXT NOT NULL DEFAULT '{}',
    snapshot_complete INTEGER NOT NULL DEFAULT 1 CHECK(snapshot_complete IN (0,1)),
    incomplete_reason TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS candidate_findings (
    candidate_id TEXT PRIMARY KEY,
    candidate_finding_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    snapshot_id TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    check_id TEXT NOT NULL DEFAULT 'LEGACY',
    subcategory TEXT,
    evidence_class TEXT NOT NULL DEFAULT 'E2',
    severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    confidence TEXT NOT NULL CHECK(confidence IN ('CONFIRMED','LIKELY','SPECULATIVE')),
    file_path TEXT,
    symbol TEXT,
    line_start INTEGER,
    line_end INTEGER,
    evidence TEXT NOT NULL,
    impact TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    file_sha256 TEXT,
    evidence_sha256 TEXT,
    source_origin TEXT NOT NULL DEFAULT 'PRIMARY' CHECK(source_origin IN ('PRIMARY','VERIFIER_DISCOVERED')),
    discovered_by_conversation_id TEXT,
    discovered_in_verification_run_id TEXT,
    status TEXT NOT NULL DEFAULT 'CANDIDATE' CHECK(status IN ('CANDIDATE','CONFIRMED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','STALE','ARCHIVED','ADVISORY','PLAUSIBLE','NOT_PLAUSIBLE')),
    canonical_finding_id TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(run_id, candidate_finding_id),
    UNIQUE(run_id, fingerprint)
);
CREATE TABLE IF NOT EXISTS audit_verification_runs (
    verification_run_id TEXT PRIMARY KEY,
    audit_run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    snapshot_id TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'PENDING','DISPATCHING','RUNNING','EVIDENCE_VALIDATION',
        'FINALIZED','COMPLETED','FAILED','BLOCKED','STALE','UNCERTAIN','ARCHIVED'
    )),
    verifier_conversation_id TEXT,
    verifier_model_id TEXT,
    verifier_model_source TEXT NOT NULL DEFAULT 'UNVERIFIED',
    verifier_agent_id TEXT,
    invocation_mechanism TEXT,
    subagent_invocations INTEGER NOT NULL DEFAULT 0,
    dispatch_attempt INTEGER NOT NULL DEFAULT 0,
    submission_count INTEGER NOT NULL DEFAULT 0,
    submitted_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at TEXT,
    completed_at TEXT,
    error_code TEXT,
    error_message TEXT,
    idempotency_key TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS finding_verification_results (
    result_id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_finding_id TEXT NOT NULL,
    verification_run_id TEXT NOT NULL REFERENCES audit_verification_runs(verification_run_id),
    audit_run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    verdict TEXT NOT NULL CHECK(verdict IN ('CONFIRMED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','ADVISORY','PLAUSIBLE','NOT_PLAUSIBLE')),
    verified_severity TEXT NOT NULL CHECK(verified_severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    verified_confidence TEXT NOT NULL CHECK(verified_confidence IN ('CONFIRMED','LIKELY','SPECULATIVE')),
    technical_rationale TEXT NOT NULL,
    corrected_claim TEXT,
    source_evidence_json TEXT NOT NULL,
    remediation_review TEXT NOT NULL,
    remediation_safe INTEGER NOT NULL DEFAULT 1 CHECK(remediation_safe IN (0,1)),
    acceptance_criteria TEXT NOT NULL,
    evidence_validation_status TEXT NOT NULL DEFAULT 'PENDING' CHECK(evidence_validation_status IN ('PENDING','PASSED','VALID','FAILED','INVALID','UNVERIFIABLE','STALE','FABRICATED_REFERENCE')),
    evidence_validation_details_json TEXT NOT NULL DEFAULT '{}',
    reviewed_file_hashes_json TEXT NOT NULL DEFAULT '{}',
    duplicate_of TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(verification_run_id, candidate_finding_id)
);
CREATE TABLE IF NOT EXISTS verification_dispatch_queue (
    job_id TEXT PRIMARY KEY,
    verification_run_id TEXT NOT NULL UNIQUE REFERENCES audit_verification_runs(verification_run_id),
    audit_run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    snapshot_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'QUEUED','CLAIMED','DISPATCHING','RUNNING','COMPLETED',
        'RETRYABLE_FAILURE','BLOCKED_CONFIGURATION','DISPATCH_UNCERTAIN','FAILED'
    )),
    idempotency_key TEXT NOT NULL UNIQUE,
    lease_owner TEXT,
    lease_token TEXT,
    claimed_at TEXT,
    lease_expires_at TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    next_attempt_at TEXT,
    verifier_conversation_id TEXT,
    last_error_code TEXT,
    last_error_message TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_quality_metrics (
    metric_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    audit_run_id TEXT NOT NULL UNIQUE REFERENCES audit_runs(run_id),
    verification_run_id TEXT REFERENCES audit_verification_runs(verification_run_id),
    primary_model_id TEXT,
    verifier_model_id TEXT,
    skill_version_hash TEXT,
    total_primary_candidates INTEGER NOT NULL DEFAULT 0,
    verifier_discovered_candidates INTEGER NOT NULL DEFAULT 0,
    confirmed_findings INTEGER NOT NULL DEFAULT 0,
    partially_confirmed_findings INTEGER NOT NULL DEFAULT 0,
    rejected_findings INTEGER NOT NULL DEFAULT 0,
    unverifiable_findings INTEGER NOT NULL DEFAULT 0,
    evidence_validation_failures INTEGER NOT NULL DEFAULT 0,
    fabricated_reference_detections INTEGER NOT NULL DEFAULT 0,
    severity_changes INTEGER NOT NULL DEFAULT 0,
    confidence_changes INTEGER NOT NULL DEFAULT 0,
    remediation_proposals_rejected INTEGER NOT NULL DEFAULT 0,
    dispatch_failures INTEGER NOT NULL DEFAULT 0,
    verification_duration_seconds REAL,
    actual_subagent_invocations INTEGER NOT NULL DEFAULT 0,
    finding_precision REAL,
    evidence_accuracy REAL,
    false_positive_rate REAL,
    severity_calibration_rate REAL,
    remediation_safety_rate REAL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    fingerprint TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    check_id TEXT NOT NULL DEFAULT 'LEGACY',
    subcategory TEXT,
    evidence_class TEXT NOT NULL DEFAULT 'E2',
    advisory_origin TEXT,
    issue_url TEXT,
    severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    confidence TEXT NOT NULL CHECK(confidence IN ('CONFIRMED','LIKELY','SPECULATIVE')),
    file_path TEXT,
    symbol TEXT,
    line_start INTEGER,
    line_end INTEGER,
    evidence TEXT NOT NULL,
    impact TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    evidence_hash TEXT,
    file_blob_hash TEXT,
    first_seen_run_id TEXT,
    last_seen_run_id TEXT,
    lifecycle TEXT NOT NULL DEFAULT 'OPEN' CHECK(lifecycle IN ('OPEN','DEFERRED','DISMISSED','SKIPPED','RESOLVED','STALE','ARCHIVED','REJECTED','APPROVED','SUPPRESSED')),
    dismissed_reason TEXT,
    dismissed_evidence_hash TEXT,
    dismissed_file_blob_hash TEXT,
    verification_status TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED' CHECK(verification_status IN ('CANDIDATE','VERIFIED','CONFIRMED','PARTIALLY_VERIFIED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','LEGACY_UNVERIFIED','STALE')),
    execution_eligible INTEGER NOT NULL DEFAULT 0 CHECK(execution_eligible IN (0,1)),
    remediation_safe INTEGER NOT NULL DEFAULT 1 CHECK(remediation_safe IN (0,1)),
    verification_run_id TEXT,
    verified_by_run_id TEXT,
    verified_at TEXT,
    verifier_conversation_id TEXT,
    evidence_validation_status TEXT NOT NULL DEFAULT 'UNCHECKED',
    snapshot_id TEXT,
    base_commit_sha TEXT,
    acceptance_criteria TEXT,
    remediation_review TEXT,
    technical_rationale TEXT,
    tool_evidence_json TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(project_key, fingerprint)
);
CREATE TABLE IF NOT EXISTS tool_runs (
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    tool TEXT NOT NULL,
    check_id TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('RAN','NOT_AVAILABLE','NOT_APPLICABLE','TIMEOUT','ERROR')),
    mode TEXT CHECK(mode IN ('container','path')),
    version TEXT,
    image TEXT,
    config_hash TEXT,
    duration_seconds REAL NOT NULL DEFAULT 0.0,
    hits_json TEXT NOT NULL DEFAULT '[]',
    base_fingerprints_json TEXT,
    suppressed_json TEXT NOT NULL DEFAULT '[]',
    ignored_configs_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (run_id, tool)
);
CREATE TABLE IF NOT EXISTS finding_history (
    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT REFERENCES audit_runs(run_id),
    from_lifecycle TEXT,
    to_lifecycle TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT 'system',
    reason TEXT,
    evidence_hash TEXT,
    file_blob_hash TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS decisions (
    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    run_id TEXT,
    decision TEXT NOT NULL CHECK(decision IN ('APPLY','DEFER','DISMISS','SKIP')),
    note TEXT,
    actor TEXT NOT NULL DEFAULT 'user',
    superseded INTEGER NOT NULL DEFAULT 0 CHECK(superseded IN (0,1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS execution_approvals (
    approval_id TEXT PRIMARY KEY,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    approval_token TEXT NOT NULL UNIQUE,
    approved_finding_ids TEXT NOT NULL,
    base_commit TEXT NOT NULL,
    working_tree_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'AUTHORIZED' CHECK(status IN ('AUTHORIZED','CONSUMED','REVOKED','EXPIRED')),
    authorized_by TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS execution_runs (
    exec_id TEXT PRIMARY KEY,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    approval_id TEXT NOT NULL REFERENCES execution_approvals(approval_id),
    status TEXT NOT NULL CHECK(status IN ('PREFLIGHT','RUNNING','VERIFYING','COMPLETED','PARTIAL','FAILED','QUARANTINED','STALE','ROLLED_BACK')),
    worktree_path TEXT,
    branch_name TEXT,
    base_commit TEXT NOT NULL,
    working_tree_hash TEXT NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 2,
    integration_test_passed INTEGER,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    error TEXT
);
CREATE TABLE IF NOT EXISTS execution_worktree_ops (
    op_id TEXT PRIMARY KEY,
    exec_id TEXT NOT NULL UNIQUE,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
    approval_id TEXT NOT NULL REFERENCES execution_approvals(approval_id),
    repo_path TEXT NOT NULL,
    worktree_path TEXT NOT NULL,
    branch_name TEXT,
    base_commit TEXT,
    worktree_existed_before INTEGER NOT NULL DEFAULT 0 CHECK(worktree_existed_before IN (0,1)),
    branch_existed_before INTEGER NOT NULL DEFAULT 0 CHECK(branch_existed_before IN (0,1)),
    status TEXT NOT NULL CHECK(status IN ('PREPARING','INTENT_RECORDED','WORKTREE_CREATED','COMMITTED','COMPENSATED','COMPENSATION_FAILED')),
    error TEXT,
    cleanup_error TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS finding_executions (
    finding_exec_id TEXT PRIMARY KEY,
    exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    status TEXT NOT NULL CHECK(status IN ('PENDING','REVALIDATED','IN_PROGRESS','VERIFIED','ROLLED_BACK','SKIPPED_RECONCILIATION','FAILED')),
    checkpoint_id TEXT,
    checkpoint_path TEXT,
    repair_attempts INTEGER NOT NULL DEFAULT 0 CHECK(repair_attempts >= 0 AND repair_attempts <= 2),
    happy_test_passed INTEGER,
    adversarial_test_passed INTEGER,
    red_team_passed INTEGER,
    red_team_notes TEXT,
    diff_summary TEXT,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT,
    error TEXT,
    UNIQUE(exec_id, finding_id)
);
CREATE TABLE IF NOT EXISTS quarantined_worktrees (
    quarantine_id TEXT PRIMARY KEY,
    project_key TEXT NOT NULL REFERENCES projects(project_key),
    exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
    worktree_path TEXT NOT NULL,
    reason TEXT NOT NULL,
    preserved_diff_path TEXT,
    status TEXT NOT NULL DEFAULT 'QUARANTINED' CHECK(status IN ('QUARANTINED','CLEANED')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    cleaned_at TEXT
);
CREATE TABLE IF NOT EXISTS skill_inventory (
    scope TEXT NOT NULL,
    skill_name TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    description TEXT,
    discovered_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(scope, path)
);
CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_key TEXT,
    run_id TEXT,
    event_type TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS notification_outbox (
    notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_key TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS model_dispatches (
    dispatch_id TEXT PRIMARY KEY,
    audit_run_id TEXT REFERENCES audit_runs(run_id),
    verification_run_id TEXT REFERENCES audit_verification_runs(verification_run_id),
    finding_fingerprint TEXT,
    task_type TEXT NOT NULL,
    task_risk TEXT NOT NULL,
    requested_model TEXT NOT NULL,
    observed_model TEXT,
    reasoning_level TEXT,
    model_identity_source TEXT NOT NULL DEFAULT 'UNVERIFIED',
    model_attestation_status TEXT NOT NULL DEFAULT 'MODEL_ATTESTATION_INCOMPLETE',
    routing_policy_version TEXT NOT NULL,
    conversation_id TEXT,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    thinking_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    execution_duration REAL NOT NULL DEFAULT 0.0,
    fallback_reason TEXT,
    error_code TEXT,
    error_message TEXT,
    permission_capability_status TEXT NOT NULL DEFAULT 'READ_ONLY_UNVERIFIED',
    dispatch_status TEXT NOT NULL,
    decision_reason TEXT,
    idempotency_key TEXT UNIQUE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS model_budget_usage (
    usage_id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_run_id TEXT,
    model_id TEXT NOT NULL,
    task_type TEXT NOT NULL,
    finding_fingerprint TEXT,
    tokens_consumed INTEGER NOT NULL DEFAULT 0,
    request_count INTEGER NOT NULL DEFAULT 1,
    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS model_budget_reservations (
    reservation_id TEXT PRIMARY KEY,
    audit_run_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    finding_fingerprint TEXT,
    task_type TEXT NOT NULL,
    estimated_tokens INTEGER NOT NULL DEFAULT 0,
    reserved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    lease_expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_budget_res_run ON model_budget_reservations(audit_run_id, model_id);
"""


class ClosingConnection(sqlite3.Connection):
    """``sqlite3.Connection`` whose context manager also closes the connection.

    The stdlib ``with conn:`` only commits or rolls back; the handle (and its WAL/SHM locks on Windows)
    then stays open until garbage collection. Every ``with connect(...) as conn:`` block owns its
    connection, so closing on exit is the intended lifetime.
    """

    def __exit__(self, exc_type, exc, tb):  # type: ignore[override]
        try:
            return super().__exit__(exc_type, exc, tb)
        finally:
            self.close()


def connect(db_path: Path) -> sqlite3.Connection:
    """A row-mapping connection in WAL mode; one whose first PRAGMA fails is closed, never left holding the file.

    A file that is not an SQLite database makes ``PRAGMA journal_mode=WAL`` raise, and a handle dropped without
    ``close()`` keeps that file locked on Windows — which is exactly the file `agimaestro restore` has to replace.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30, factory=ClosingConnection)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
    except BaseException:
        conn.close()
        raise
    return conn


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    return {str(row["name"]) for row in rows}


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    if column not in _table_columns(conn, table):
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _table_sql(conn: sqlite3.Connection, table_name: str) -> str:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return str(row[0] or "") if row else ""


def _strip_leading_sql_comments(sql_text: str) -> str:
    """Strip leading whitespace, '--' line comments, and '/*...*/' block comments."""
    idx = 0
    n = len(sql_text)
    while idx < n:
        while idx < n and sql_text[idx].isspace():
            idx += 1
        if idx < n and sql_text[idx : idx + 2] == "--":
            nl = sql_text.find("\n", idx + 2)
            idx = n if nl == -1 else nl + 1
            continue
        if idx < n and sql_text[idx : idx + 2] == "/*":
            end_c = sql_text.find("*/", idx + 2)
            idx = n if end_c == -1 else end_c + 2
            continue
        break
    return sql_text[idx:].strip()


def _split_sql_statements(script: str) -> list[str]:
    """Split a multi-statement SQL script into individual statements using a lexical state machine.

    Correctly handles:
    - Semicolons inside single-quoted string literals ('...' with '' escapes)
    - Semicolons inside double-quoted, backtick, or bracketed identifiers ("...", `...`, [...])
    - Semicolons inside '--' line comments and '/* ... */' block comments
    - Multi-statement CREATE TRIGGER ... BEGIN ...; END; blocks (including nested CASE ... END)
    """
    statements: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(script)

    in_single = False
    in_double = False
    in_backtick = False
    in_bracket = False
    in_line_comment = False
    in_block_comment = False

    in_trigger_header = False
    trigger_begin_depth = 0
    case_depth = 0
    prev_word = ""
    current_word_chars: list[str] = []

    def _flush_word() -> None:
        nonlocal in_trigger_header, trigger_begin_depth, case_depth, prev_word
        if not current_word_chars:
            return
        word = "".join(current_word_chars).upper()
        current_word_chars.clear()
        if word == "TRIGGER" and prev_word in ("CREATE", "TEMP", "TEMPORARY"):
            in_trigger_header = True
        elif in_trigger_header and word == "BEGIN":
            trigger_begin_depth = 1
            in_trigger_header = False
        elif trigger_begin_depth > 0:
            if word == "BEGIN":
                trigger_begin_depth += 1
            elif word == "CASE":
                case_depth += 1
            elif word == "END":
                if case_depth > 0:
                    case_depth -= 1
                else:
                    trigger_begin_depth -= 1
        if word not in ("TEMP", "TEMPORARY"):
            prev_word = word
        elif prev_word == "CREATE":
            prev_word = "TEMP"

    def _emit_statement(append_semicolon: bool = False) -> None:
        nonlocal in_trigger_header, trigger_begin_depth, case_depth, prev_word
        raw_stmt = "".join(buf).strip()
        buf.clear()
        in_trigger_header = False
        trigger_begin_depth = 0
        case_depth = 0
        prev_word = ""
        current_word_chars.clear()
        if not raw_stmt:
            return
        effective = _strip_leading_sql_comments(raw_stmt)
        if not effective:
            return
        if effective.upper().startswith("PRAGMA FOREIGN_KEYS"):
            return
        if append_semicolon and not raw_stmt.endswith(";"):
            raw_stmt = raw_stmt + ";"
        statements.append(raw_stmt)

    while i < n:
        ch = script[i]
        nxt = script[i + 1] if i + 1 < n else ""

        if in_line_comment:
            buf.append(ch)
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                buf.append("*/")
                in_block_comment = False
                i += 2
            else:
                buf.append(ch)
                i += 1
            continue

        if in_single:
            buf.append(ch)
            if ch == "'":
                if nxt == "'":
                    buf.append(nxt)
                    i += 2
                    continue
                in_single = False
            i += 1
            continue

        if in_double:
            buf.append(ch)
            if ch == '"':
                if nxt == '"':
                    buf.append(nxt)
                    i += 2
                    continue
                in_double = False
            i += 1
            continue

        if in_backtick:
            buf.append(ch)
            if ch == "`":
                if nxt == "`":
                    buf.append(nxt)
                    i += 2
                    continue
                in_backtick = False
            i += 1
            continue

        if in_bracket:
            buf.append(ch)
            if ch == "]":
                in_bracket = False
            i += 1
            continue

        # Normal state
        if ch == "-" and nxt == "-":
            _flush_word()
            buf.append("--")
            in_line_comment = True
            i += 2
            continue

        if ch == "/" and nxt == "*":
            _flush_word()
            buf.append("/*")
            in_block_comment = True
            i += 2
            continue

        if ch == "'":
            _flush_word()
            buf.append(ch)
            in_single = True
            i += 1
            continue

        if ch == '"':
            _flush_word()
            buf.append(ch)
            in_double = True
            i += 1
            continue

        if ch == "`":
            _flush_word()
            buf.append(ch)
            in_backtick = True
            i += 1
            continue

        if ch == "[":
            _flush_word()
            buf.append(ch)
            in_bracket = True
            i += 1
            continue

        if ch.isalnum() or ch == "_":
            current_word_chars.append(ch)
            buf.append(ch)
            i += 1
            continue

        _flush_word()

        if ch == ";":
            if trigger_begin_depth > 0:
                buf.append(ch)
            else:
                # If this semicolon closes a CREATE TRIGGER ... END; statement, preserve the trailing ';'
                effective_so_far = _strip_leading_sql_comments("".join(buf)).upper()
                is_trigger_stmt = bool(
                    re.match(r"^CREATE\s+(?:TEMP(?:ORARY)?\s+)?TRIGGER\b", effective_so_far)
                )
                _emit_statement(append_semicolon=is_trigger_stmt)
            i += 1
            continue

        buf.append(ch)
        i += 1

    _flush_word()
    _emit_statement(append_semicolon=False)
    return statements


# A verification independence level (ADR 0011 §3): NULL for a row written before migration 4, else one of the three.
_INDEPENDENCE_LEVEL_COLUMN = "TEXT CHECK({column} IS NULL OR {column} IN ('NONE','LINE','FAMILY'))"

# Columns that initialize() adds with _ensure_column *before* the legacy CHECK-constraint rebuild. The v3
# rebuild schemas predate them, so they are re-added to the rebuilt table instead of aborting the upgrade.
_POST_V3_REBUILD_COLUMNS: dict[str, dict[str, str]] = {
    "audit_runs": {
        "primary_model": "TEXT",
        "primary_model_attestation": "TEXT",
        "completed_by_review": "INTEGER NOT NULL DEFAULT 0",
        "evidence_anomaly_json": "TEXT",
    },
    "findings": {
        "model_independent": "INTEGER NOT NULL DEFAULT 0",
        "model_independence_level": _INDEPENDENCE_LEVEL_COLUMN.format(column="model_independence_level"),
    },
    "execution_runs": {
        "review_branch": "TEXT",
        "review_commit": "TEXT",
        "heartbeat_at": "TEXT",
        "tests_json": "TEXT",
        "delivery_json": "TEXT",
        "baseline_tests_json": "TEXT",
        "engine_job_id": "TEXT",
    },
    "projects": {
        "approval_mode": "TEXT NOT NULL DEFAULT 'simple'",
        "delivery_mode": "TEXT NOT NULL DEFAULT 'local'",
        "test_command": "TEXT",
        "test_timeout_seconds": "INTEGER",
        "allow_reserve_models": "INTEGER NOT NULL DEFAULT 0",
        "test_isolation": "TEXT NOT NULL DEFAULT 'auto'",
        "test_image": "TEXT",
        "fix_mode": "TEXT NOT NULL DEFAULT 'headless'",
    },
    "finding_executions": {
        "commit_sha": "TEXT",
        "repro_pending_json": "TEXT",
        "repro_base_checkpoint": "TEXT",
    },
    "audit_verification_runs": {
        "verifier_model_source": "TEXT NOT NULL DEFAULT 'UNVERIFIED'",
        "submission_count": "INTEGER NOT NULL DEFAULT 0",
        "submitted_at": "TEXT",
        "requested_model": "TEXT",
        "observed_model": "TEXT",
        "verifier_attestation_status": "TEXT NOT NULL DEFAULT 'MODEL_ATTESTATION_INCOMPLETE'",
        "input_tokens": "INTEGER NOT NULL DEFAULT 0",
        "output_tokens": "INTEGER NOT NULL DEFAULT 0",
        "thinking_tokens": "INTEGER NOT NULL DEFAULT 0",
        "total_tokens": "INTEGER NOT NULL DEFAULT 0",
        "execution_duration": "REAL NOT NULL DEFAULT 0.0",
        "permission_capability_status": "TEXT NOT NULL DEFAULT 'READ_ONLY_UNVERIFIED'",
        "independence_level": _INDEPENDENCE_LEVEL_COLUMN.format(column="independence_level"),
        "verifier_backend": "TEXT",
        "verifier_family": "TEXT",
        "primary_family": "TEXT",
    },
    "verification_dispatch_queue": {
        "lease_token": "TEXT",
    },
}


def _verify_and_copy_table_rebuild(
    conn: sqlite3.Connection,
    old_table: str,
    new_table: str,
) -> None:
    """Compare existing table columns with target rebuild schema; abort if any column would be dropped.

    Known post-v3 columns (``_POST_V3_REBUILD_COLUMNS``) are added to the target first; any other extra
    column still aborts the migration."""
    old_cols = _table_columns(conn, old_table)
    new_cols = _table_columns(conn, new_table)
    for col, definition in _POST_V3_REBUILD_COLUMNS.get(old_table, {}).items():
        if col in old_cols and col not in new_cols:
            conn.execute(f'ALTER TABLE {new_table} ADD COLUMN "{col}" {definition}')
            new_cols.add(col)
    unmigrated = sorted(old_cols - new_cols)
    if unmigrated:
        raise RuntimeError(
            f"Refusing to rebuild table '{old_table}': existing column(s) {unmigrated} are absent from "
            f"target schema '{new_table}'. Aborting migration to prevent silent column/data loss."
        )
    new_info = {
        str(r["name"]): r
        for r in conn.execute(f"PRAGMA table_info({new_table})").fetchall()
    }
    ordered_cols = [
        str(r["name"])
        for r in conn.execute(f"PRAGMA table_info({old_table})").fetchall()
        if str(r["name"]) in new_cols
    ]
    cols_csv = ", ".join(f'"{c}"' for c in ordered_cols)
    select_exprs: list[str] = []
    for c in ordered_cols:
        col_meta = new_info.get(c)
        if col_meta is not None and int(col_meta["notnull"] or 0) == 1 and col_meta["dflt_value"] is not None:
            select_exprs.append(f'COALESCE("{c}", {col_meta["dflt_value"]})')
        else:
            select_exprs.append(f'"{c}"')
    select_csv = ", ".join(select_exprs)
    conn.execute(f"INSERT INTO {new_table}({cols_csv}) SELECT {select_csv} FROM {old_table}")
    conn.execute(f"DROP TABLE {old_table}")
    conn.execute(f"ALTER TABLE {new_table} RENAME TO {old_table}")


def _upgrade_legacy_check_constraints_in_tx(conn: sqlite3.Connection) -> None:
    """Rebuild legacy tables inside the active migration transaction so SQLite CHECK/UNIQUE
    constraints allow v3 two-pass states, LEGACY_UNVERIFIED classification, and multi-attempt dispatch,
    while preserving all v1/v2 columns and values.
    """
    audit_runs_sql = _table_sql(conn, "audit_runs")
    findings_sql = _table_sql(conn, "findings")
    queue_sql = _table_sql(conn, "verification_dispatch_queue")
    vruns_sql = _table_sql(conn, "audit_verification_runs")

    needs_audit_runs_rebuild = bool(audit_runs_sql) and (
        "VERIFICATION_PENDING" not in audit_runs_sql
        or "INGESTED" not in audit_runs_sql
        or "trigger_source" not in audit_runs_sql
        or "summary_json" not in audit_runs_sql
    )
    needs_findings_rebuild = bool(findings_sql) and (
        "LEGACY_UNVERIFIED" not in findings_sql
        or "remediation_safe" not in findings_sql
        or "dismissed_reason" not in findings_sql
        # lifecycle values added later; an older CHECK list would reject transitions to them
        or "'APPROVED'" not in findings_sql
        or "'SUPPRESSED'" not in findings_sql
    )
    needs_queue_rebuild = bool(queue_sql) and "audit_run_id TEXT NOT NULL UNIQUE" in queue_sql
    needs_vruns_rebuild = bool(vruns_sql) and "'COMPLETED'" not in vruns_sql

    if needs_audit_runs_rebuild:
        conn.execute("DROP INDEX IF EXISTS ux_active_audit_per_project")
        conn.execute(
            """CREATE TABLE audit_runs_v3_new (
                run_id TEXT PRIMARY KEY,
                project_key TEXT NOT NULL REFERENCES projects(project_key),
                trigger_source TEXT NOT NULL DEFAULT 'scheduled',
                status TEXT NOT NULL CHECK(status IN (
                    'IDLE','PREFLIGHT','PRIMARY_AUDIT_RUNNING','DISPATCHED','ANALYZING',
                    'VERIFICATION_PENDING','VERIFICATION_DISPATCHING','VERIFICATION_RUNNING',
                    'EVIDENCE_VALIDATION','READY_FOR_REVIEW','PENDING_APPROVAL',
                    'VERIFICATION_FAILED','VERIFICATION_BLOCKED','VERIFICATION_STALE','VERIFICATION_UNCERTAIN',
                    'RECOVERABLE','FAILED','STALE','COMPLETED','PARTIAL','ARCHIVED',
                    'INGESTED','APPROVED','EXECUTING','ROLLED_BACK','QUARANTINED','RECOVERED','SKIPPED'
                )),
                snapshot_id TEXT,
                base_commit TEXT,
                working_tree_hash TEXT,
                retry_count INTEGER NOT NULL DEFAULT 0,
                max_retries INTEGER NOT NULL DEFAULT 2,
                heartbeat_at TEXT,
                superseded_by TEXT,
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                finished_at TEXT,
                agent_conversation_id TEXT,
                primary_model TEXT,
                primary_model_attestation TEXT,
                report_path TEXT,
                summary_json TEXT,
                error TEXT,
                profile TEXT,
                profile_hash TEXT
            )"""
        )
        _verify_and_copy_table_rebuild(conn, "audit_runs", "audit_runs_v3_new")

    if needs_findings_rebuild:
        conn.execute(
            """CREATE TABLE findings_v3_new (
                finding_id TEXT PRIMARY KEY,
                project_key TEXT NOT NULL REFERENCES projects(project_key),
                run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
                fingerprint TEXT NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                check_id TEXT NOT NULL DEFAULT 'LEGACY',
                subcategory TEXT,
                evidence_class TEXT NOT NULL DEFAULT 'E2',
                severity TEXT NOT NULL CHECK(severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
                confidence TEXT NOT NULL CHECK(confidence IN ('CONFIRMED','LIKELY','SPECULATIVE')),
                file_path TEXT,
                symbol TEXT,
                line_start INTEGER,
                line_end INTEGER,
                evidence TEXT NOT NULL,
                impact TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                evidence_hash TEXT,
                file_blob_hash TEXT,
                first_seen_run_id TEXT,
                last_seen_run_id TEXT,
                lifecycle TEXT NOT NULL DEFAULT 'OPEN' CHECK(lifecycle IN ('OPEN','DEFERRED','DISMISSED','SKIPPED','RESOLVED','STALE','ARCHIVED','REJECTED','APPROVED','SUPPRESSED')),
                dismissed_reason TEXT,
                dismissed_evidence_hash TEXT,
                dismissed_file_blob_hash TEXT,
                verification_status TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED' CHECK(verification_status IN ('CANDIDATE','VERIFIED','CONFIRMED','PARTIALLY_VERIFIED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','LEGACY_UNVERIFIED','STALE')),
                execution_eligible INTEGER NOT NULL DEFAULT 0 CHECK(execution_eligible IN (0,1)),
                remediation_safe INTEGER NOT NULL DEFAULT 1 CHECK(remediation_safe IN (0,1)),
                verification_run_id TEXT,
                verified_by_run_id TEXT,
                verified_at TEXT,
                verifier_conversation_id TEXT,
                evidence_validation_status TEXT NOT NULL DEFAULT 'UNCHECKED',
                snapshot_id TEXT,
                base_commit_sha TEXT,
                acceptance_criteria TEXT,
                remediation_review TEXT,
                technical_rationale TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(project_key, fingerprint)
            )"""
        )
        _verify_and_copy_table_rebuild(conn, "findings", "findings_v3_new")

    if needs_vruns_rebuild:
        conn.execute(
            """CREATE TABLE audit_verification_runs_v3_new (
                verification_run_id TEXT PRIMARY KEY,
                audit_run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
                project_key TEXT NOT NULL REFERENCES projects(project_key),
                snapshot_id TEXT NOT NULL,
                base_commit_sha TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'PENDING','DISPATCHING','RUNNING','EVIDENCE_VALIDATION',
                    'FINALIZED','COMPLETED','FAILED','BLOCKED','STALE','UNCERTAIN','ARCHIVED'
                )),
                verifier_conversation_id TEXT,
                verifier_model_id TEXT,
                verifier_model_source TEXT NOT NULL DEFAULT 'UNVERIFIED',
                verifier_agent_id TEXT,
                invocation_mechanism TEXT,
                subagent_invocations INTEGER NOT NULL DEFAULT 0,
                dispatch_attempt INTEGER NOT NULL DEFAULT 0,
                submission_count INTEGER NOT NULL DEFAULT 0,
                submitted_at TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                started_at TEXT,
                completed_at TEXT,
                error_code TEXT,
                error_message TEXT,
                idempotency_key TEXT NOT NULL UNIQUE
            )"""
        )
        _verify_and_copy_table_rebuild(conn, "audit_verification_runs", "audit_verification_runs_v3_new")

    if needs_queue_rebuild:
        conn.execute(
            """CREATE TABLE verification_dispatch_queue_v3_new (
                job_id TEXT PRIMARY KEY,
                verification_run_id TEXT NOT NULL UNIQUE REFERENCES audit_verification_runs(verification_run_id),
                audit_run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
                project_key TEXT NOT NULL REFERENCES projects(project_key),
                snapshot_id TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN (
                    'QUEUED','CLAIMED','DISPATCHING','RUNNING','COMPLETED',
                    'RETRYABLE_FAILURE','BLOCKED_CONFIGURATION','DISPATCH_UNCERTAIN','FAILED'
                )),
                idempotency_key TEXT NOT NULL UNIQUE,
                lease_owner TEXT,
                lease_token TEXT,
                claimed_at TEXT,
                lease_expires_at TEXT,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 3,
                next_attempt_at TEXT,
                verifier_conversation_id TEXT,
                last_error_code TEXT,
                last_error_message TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        _verify_and_copy_table_rebuild(conn, "verification_dispatch_queue", "verification_dispatch_queue_v3_new")


def _upgrade_legacy_check_constraints(db_path: Path) -> None:
    """Standalone wrapper for legacy check constraint upgrades."""
    conn = connect(db_path)
    try:
        conn.isolation_level = None
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("BEGIN IMMEDIATE")
        _upgrade_legacy_check_constraints_in_tx(conn)
        fk_rows = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fk_rows:
            raise RuntimeError(
                f"Foreign key check failed after table rebuild: {[dict(r) for r in fk_rows]}"
            )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        try:
            conn.execute("PRAGMA foreign_keys=ON")
        except sqlite3.Error:
            pass
        conn.close()


def _apply_migration_005_governance_broker_schema(conn: sqlite3.Connection) -> None:
    """Additive schema migration 5: Governance Broker CBEAT, leases, checkpoints, and audit hash chaining."""
    # 1. execution_approvals additive columns
    cols_approvals = {
        row["name"] for row in conn.execute("PRAGMA table_info(execution_approvals)").fetchall()
    }
    if "single_use_nonce" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN single_use_nonce TEXT")
    if "consumed_at" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN consumed_at TEXT")
    if "cbeat_payload" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN cbeat_payload TEXT")
    if "cbeat_signature" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN cbeat_signature TEXT")
    if "allowed_scope_digest" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN allowed_scope_digest TEXT")
    if "evidence_digest" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN evidence_digest TEXT")
    if "test_policy_digest" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN test_policy_digest TEXT")
    if "max_repair_attempts" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN max_repair_attempts INTEGER DEFAULT 2")
    if "execution_id" not in cols_approvals:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN execution_id TEXT")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_execution_approvals_nonce ON execution_approvals(single_use_nonce)"
    )

    # 2. audit_events additive columns
    cols_events = {
        row["name"] for row in conn.execute("PRAGMA table_info(audit_events)").fetchall()
    }
    for col_name, col_type in [
        ("actor", "TEXT DEFAULT 'system'"),
        ("broker_id", "TEXT DEFAULT 'broker-local'"),
        ("exec_id", "TEXT"),
        ("approval_id", "TEXT"),
        ("request_id", "TEXT"),
        ("before_state_digest", "TEXT"),
        ("after_state_digest", "TEXT"),
        ("auth_ref", "TEXT"),
        ("payload_digest", "TEXT"),
        ("prev_event_hash", "TEXT"),
        ("event_hash", "TEXT"),
        ("result", "TEXT DEFAULT 'SUCCESS'"),
    ]:
        if col_name not in cols_events:
            conn.execute(f"ALTER TABLE audit_events ADD COLUMN {col_name} {col_type}")

    # 3. execution_leases table
    conn.execute(
        """CREATE TABLE IF NOT EXISTS execution_leases (
            lease_id TEXT PRIMARY KEY,
            exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
            worker_id TEXT NOT NULL,
            fencing_token INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL CHECK(status IN ('ACTIVE', 'EXPIRED', 'RELEASED', 'REVOKED')),
            acquired_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            expires_at TEXT NOT NULL,
            last_heartbeat_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            lease_ttl_seconds INTEGER NOT NULL DEFAULT 300
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_execution_leases_exec_worker ON execution_leases(exec_id, worker_id)"
    )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_execution_leases_active_exec ON execution_leases(exec_id) WHERE status = 'ACTIVE'"
    )

    # 4. finding_checkpoints table
    conn.execute(
        """CREATE TABLE IF NOT EXISTS finding_checkpoints (
            checkpoint_id TEXT PRIMARY KEY,
            exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
            finding_id TEXT NOT NULL REFERENCES findings(finding_id),
            base_commit TEXT NOT NULL,
            scope_digest TEXT NOT NULL,
            manifest_hash TEXT NOT NULL,
            checkpoint_path TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(status IN ('ACTIVE', 'QUARANTINED', 'RESTORED')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            quarantine_reason TEXT
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_finding_checkpoints_exec_finding ON finding_checkpoints(exec_id, finding_id)"
    )


def _apply_migration_006_entitlement_capability_router_schema(conn: sqlite3.Connection) -> None:
    """Additive schema migration 6: NEXT-22B User-Aware Entitlement, Capability, Effort, Quota & Routing Plan tables."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS account_profiles (
            user_profile_id TEXT PRIMARY KEY,
            label TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS application_instances (
            application_instance_id TEXT PRIMARY KEY,
            user_profile_id TEXT NOT NULL REFERENCES account_profiles(user_profile_id),
            application_id TEXT NOT NULL,
            installation_state TEXT NOT NULL,
            packaging_mode TEXT NOT NULL DEFAULT 'unknown',
            version TEXT,
            executable_basename TEXT,
            evidence_ref TEXT,
            observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_app_instances_user ON application_instances(user_profile_id, application_id)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS application_account_contexts (
            account_context_id TEXT PRIMARY KEY,
            user_profile_id TEXT NOT NULL REFERENCES account_profiles(user_profile_id),
            application_instance_id TEXT NOT NULL REFERENCES application_instances(application_instance_id),
            application_id TEXT NOT NULL,
            provider TEXT NOT NULL,
            authentication_mode TEXT NOT NULL CHECK(authentication_mode IN (
                'SUBSCRIPTION','OAUTH_SUBSCRIPTION','API_KEY','ENTERPRISE',
                'ORGANIZATION_MANAGED','LOCAL_ONLY','UNKNOWN'
            )),
            account_scope TEXT NOT NULL DEFAULT 'USER_ACCOUNT',
            workspace_scope TEXT,
            subscription_tier TEXT,
            subscription_source TEXT NOT NULL DEFAULT 'UNKNOWN' CHECK(subscription_source IN (
                'APPLICATION_RUNTIME','OFFICIAL_READ_ONLY_INTERFACE',
                'USER_DECLARED','ADMIN_POLICY','UNKNOWN'
            )),
            entitlement_state TEXT NOT NULL DEFAULT 'UNKNOWN',
            metadata_json TEXT NOT NULL DEFAULT '{}',
            observed_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_acct_ctx_user_app ON application_account_contexts(user_profile_id, application_id)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_entitlement_observations (
            observation_id TEXT PRIMARY KEY,
            account_context_id TEXT NOT NULL REFERENCES application_account_contexts(account_context_id),
            application_instance_id TEXT NOT NULL REFERENCES application_instances(application_instance_id),
            application_id TEXT NOT NULL,
            model_id TEXT NOT NULL,
            entitlement_state TEXT NOT NULL CHECK(entitlement_state IN (
                'DOCUMENTED_ONLY','BUNDLED_CATALOG','CONFIGURED','RUNTIME_OBSERVED',
                'ACCOUNT_ENUMERATED','USER_DECLARED','USER_CONFIRMED_SELECTABLE',
                'SELECTABLE_VERIFIED','INVOCATION_OBSERVED','TEMPORARILY_UNAVAILABLE',
                'QUOTA_EXHAUSTED','POLICY_BLOCKED','NOT_SUPPORTED','UNKNOWN','ERROR'
            )),
            provenance TEXT NOT NULL,
            confidence TEXT NOT NULL DEFAULT 'UNKNOWN',
            evidence_ref TEXT NOT NULL,
            notes TEXT,
            observed_at TEXT NOT NULL,
            expires_at TEXT,
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_ent_obs_acct_model ON model_entitlement_observations(account_context_id, model_id, observed_at)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_capability_profiles (
            capability_profile_id TEXT PRIMARY KEY,
            application_id TEXT NOT NULL,
            application_model_id TEXT NOT NULL,
            provider TEXT NOT NULL DEFAULT 'unknown',
            canonical_model_id TEXT,
            model_version TEXT,
            model_family TEXT NOT NULL DEFAULT 'UNKNOWN',
            variant TEXT,
            reasoning_effort_variant TEXT,
            is_orchestrator_wrapper INTEGER NOT NULL DEFAULT 0 CHECK(is_orchestrator_wrapper IN (0,1)),
            orchestrator_wrapper_identity TEXT,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(application_id, application_model_id)
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_capability_evidence (
            evidence_row_id TEXT PRIMARY KEY,
            capability_profile_id TEXT NOT NULL REFERENCES model_capability_profiles(capability_profile_id),
            dimension TEXT NOT NULL CHECK(dimension IN (
                'REASONING','ARCHITECTURE','CODING','DEBUGGING','TOOL_CALLING',
                'STRUCTURED_OUTPUT','LONG_CONTEXT','MULTIMODAL',
                'PARALLEL_AGENT_COORDINATION','ADVERSARIAL_VERIFICATION'
            )),
            status TEXT NOT NULL CHECK(status IN (
                'VERIFIED','DOCUMENTED','USER_REPORTED','EXPERIMENTAL','UNKNOWN','NOT_SUPPORTED'
            )),
            evidence_source TEXT NOT NULL,
            confidence TEXT NOT NULL DEFAULT 'UNKNOWN',
            model_version TEXT,
            evidence_ref TEXT,
            notes TEXT,
            observed_at TEXT NOT NULL,
            expires_at TEXT,
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cap_ev_profile_dim ON model_capability_evidence(capability_profile_id, dimension)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_effort_profiles (
            effort_profile_id TEXT PRIMARY KEY,
            application_id TEXT NOT NULL,
            application_model_id TEXT NOT NULL,
            account_context_id TEXT REFERENCES application_account_contexts(account_context_id),
            supported_efforts_json TEXT NOT NULL DEFAULT '[]',
            raw_supported_efforts_json TEXT NOT NULL DEFAULT '[]',
            default_effort TEXT NOT NULL DEFAULT 'UNKNOWN',
            raw_default_effort TEXT,
            selected_effort TEXT,
            independently_configurable INTEGER NOT NULL DEFAULT 0 CHECK(independently_configurable IN (0,1)),
            managed_by_orchestrator INTEGER NOT NULL DEFAULT 0 CHECK(managed_by_orchestrator IN (0,1)),
            orchestrator_structure_json TEXT,
            provenance TEXT NOT NULL DEFAULT 'UNKNOWN',
            evidence_ref TEXT,
            observed_at TEXT NOT NULL,
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_effort_app_model ON model_effort_profiles(application_id, application_model_id, account_context_id)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS quota_observations (
            quota_observation_id TEXT PRIMARY KEY,
            account_context_id TEXT NOT NULL REFERENCES application_account_contexts(account_context_id),
            model_id TEXT,
            usage_category TEXT NOT NULL,
            quota_state TEXT NOT NULL CHECK(quota_state IN (
                'AVAILABLE','LOW','RATE_LIMITED','EXHAUSTED','UNKNOWN','NOT_EXPOSED','ERROR'
            )),
            remaining_quantity REAL,
            remaining_percentage REAL,
            reset_at TEXT,
            rate_limited INTEGER NOT NULL DEFAULT 0 CHECK(rate_limited IN (0,1)),
            source TEXT NOT NULL,
            evidence_ref TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            expires_at TEXT,
            recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_quota_obs_acct_model ON quota_observations(account_context_id, model_id, observed_at)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS user_routing_preferences (
            policy_id TEXT PRIMARY KEY,
            user_profile_id TEXT NOT NULL UNIQUE REFERENCES account_profiles(user_profile_id),
            policy_json TEXT NOT NULL,
            schema_version TEXT NOT NULL DEFAULT '1.0.0',
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS routing_decisions (
            decision_id TEXT PRIMARY KEY,
            user_profile_id TEXT NOT NULL REFERENCES account_profiles(user_profile_id),
            task_profile_id TEXT NOT NULL,
            risk TEXT NOT NULL,
            status TEXT NOT NULL,
            plan_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS routing_candidate_explanations (
            explanation_id INTEGER PRIMARY KEY AUTOINCREMENT,
            decision_id TEXT NOT NULL REFERENCES routing_decisions(decision_id),
            role TEXT NOT NULL,
            application_id TEXT NOT NULL,
            account_context_id TEXT NOT NULL,
            model_id TEXT NOT NULL,
            eligibility TEXT NOT NULL CHECK(eligibility IN ('ACCEPTED','REJECTED','CONDITIONAL','UNKNOWN')),
            reason_codes_json TEXT NOT NULL,
            explanation_text TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_route_cand_dec ON routing_candidate_explanations(decision_id, role)"
    )


def _apply_migration_007_model_catalog_schema(conn: sqlite3.Connection) -> None:
    """Additive schema migration 7: dispatch-backend model catalogue snapshots and sync state.

    A snapshot row is written only when the backend's model list changes (or on first sync);
    ``model_catalog_state`` records every check so staleness and errors are visible.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_catalog_snapshots (
            snapshot_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            catalog_sha256 TEXT NOT NULL,
            model_count INTEGER NOT NULL,
            models_json TEXT NOT NULL,
            diff_json TEXT NOT NULL DEFAULT '{}',
            observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_catalog_snapshots_backend ON model_catalog_snapshots(backend, observed_at)"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_catalog_state (
            backend TEXT PRIMARY KEY,
            last_checked_at TEXT NOT NULL,
            last_status TEXT NOT NULL CHECK(last_status IN ('INITIAL','UNCHANGED','CHANGED','ERROR')),
            last_snapshot_id TEXT REFERENCES model_catalog_snapshots(snapshot_id),
            last_error TEXT,
            consecutive_errors INTEGER NOT NULL DEFAULT 0
        )"""
    )


def _apply_migration_008_model_probe_schema(conn: sqlite3.Connection) -> None:
    """Additive schema migration 8: model probe runs (deterministic capability measurements)."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_probe_runs (
            probe_run_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            model_slug TEXT NOT NULL,
            suite_version TEXT NOT NULL,
            catalog_snapshot_id TEXT,
            status TEXT NOT NULL CHECK(status IN ('PASSED','DEGRADED','FAILED','ERROR','ATTESTATION_FAILED')),
            score REAL,
            metrics_json TEXT NOT NULL DEFAULT '{}',
            conversation_id TEXT,
            attestation_status TEXT,
            error TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_probe_runs_model ON model_probe_runs(backend, model_slug, suite_version)"
    )


def _apply_migration_009_model_research_schema(conn: sqlite3.Connection) -> None:
    """Additive schema migration 9: web research reports about model lines (untrusted evidence)."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_research_reports (
            report_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            researcher_model TEXT NOT NULL,
            catalog_snapshot_id TEXT,
            target_lines_json TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('COMPLETED','NO_WEB_EVIDENCE','INVALID_OUTPUT','ERROR','ATTESTATION_FAILED')),
            report_json TEXT NOT NULL DEFAULT '{}',
            web_tool_calls INTEGER NOT NULL DEFAULT 0,
            issues_json TEXT NOT NULL DEFAULT '[]',
            conversation_id TEXT,
            attestation_status TEXT,
            error TEXT,
            created_at TEXT NOT NULL
        )"""
    )


def _apply_migration_010_routing_table_versions(conn: sqlite3.Connection) -> None:
    """Additive schema migration 10: user-approved routing tables and proposals (one ACTIVE and at most one
    PROPOSED table per host, enforced by partial unique indexes)."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS routing_table_versions (
            version_id TEXT PRIMARY KEY,
            host TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('PROPOSED','ACTIVE','SUPERSEDED','REJECTED','WITHDRAWN')),
            assignments_json TEXT NOT NULL,
            rationale_json TEXT NOT NULL DEFAULT '[]',
            evidence_json TEXT NOT NULL DEFAULT '{}',
            base_version TEXT,
            created_at TEXT NOT NULL,
            decided_at TEXT,
            decided_by TEXT,
            decision_note TEXT
        )"""
    )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_routing_table_active_per_host ON routing_table_versions(host) WHERE status='ACTIVE'"
    )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_routing_table_proposed_per_host ON routing_table_versions(host) WHERE status='PROPOSED'"
    )


def _apply_migration_011_model_benchmark_runs(conn: sqlite3.Connection) -> None:
    """Additive schema migration 11: tier measurements (accuracy, tokens, latency per model and suite)."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_benchmark_runs (
            run_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            model_slug TEXT NOT NULL,
            bench_version TEXT NOT NULL,
            bench_sha256 TEXT NOT NULL,
            suite TEXT NOT NULL,
            rep INTEGER NOT NULL DEFAULT 1,
            status TEXT NOT NULL CHECK(status IN ('OK','INVALID_OUTPUT','ERROR','ATTESTATION_FAILED')),
            score REAL,
            metrics_json TEXT NOT NULL DEFAULT '{}',
            total_tokens INTEGER,
            latency_seconds REAL,
            conversation_id TEXT,
            error TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_benchmark_runs_model ON model_benchmark_runs(backend, bench_sha256, model_slug)"
    )


def _apply_migration_012_model_evidence_reports(conn: sqlite3.Connection) -> None:
    """Additive schema migration 12: published benchmark numbers found by web research and verified on their pages."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_evidence_reports (
            report_id TEXT PRIMARY KEY,
            backend TEXT NOT NULL,
            researcher_model TEXT NOT NULL,
            catalog_snapshot_id TEXT,
            target_lines_json TEXT NOT NULL DEFAULT '{}',
            status TEXT NOT NULL CHECK(status IN ('COMPLETED','NO_VERIFIED_SCORES','NO_WEB_EVIDENCE','INVALID_OUTPUT','ERROR','ATTESTATION_FAILED')),
            scores_json TEXT NOT NULL DEFAULT '[]',
            rejected_json TEXT NOT NULL DEFAULT '[]',
            web_tool_calls INTEGER NOT NULL DEFAULT 0,
            issues_json TEXT NOT NULL DEFAULT '[]',
            conversation_id TEXT,
            attestation_status TEXT,
            error TEXT,
            created_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_evidence_reports_backend ON model_evidence_reports(backend, created_at)"
    )


def check_constraints(table_sql: str) -> list[str]:
    """The CHECK(...) expressions of a CREATE TABLE statement, normalized (whitespace, case) and sorted."""
    out: list[str] = []
    i = 0
    while True:
        m = re.search(r"CHECK\s*\(", table_sql[i:], re.I)
        if not m:
            return sorted(out)
        start = i + m.end()
        depth, j = 1, start
        while depth and j < len(table_sql):
            depth += {"(": 1, ")": -1}.get(table_sql[j], 0)
            j += 1
        out.append(" ".join(table_sql[start:j - 1].split()).lower())
        i = j


def _schema_table_sql(table: str) -> str:
    m = re.search(rf"CREATE TABLE IF NOT EXISTS {re.escape(table)} \((.*?)\n\);", SCHEMA, re.S)
    if not m:
        raise RuntimeError(f"Table {table!r} is not in SCHEMA.")
    return m.group(0)


def _align_table_checks_to_schema(conn: sqlite3.Connection, table: str) -> None:
    """Rebuild `table` with the canonical SCHEMA definition when its CHECK constraints differ (older databases), keeping
    every column and row. Rows that violate a constraint make the migration fail and roll back; nothing is lost."""
    row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    canonical = _schema_table_sql(table)
    if row is None or check_constraints(str(row[0])) == check_constraints(canonical):
        return
    new_table = f"{table}__canonical"
    conn.execute(canonical.replace(f"CREATE TABLE IF NOT EXISTS {table} (", f"CREATE TABLE {new_table} (", 1))
    new_cols = _table_columns(conn, new_table)
    for info in conn.execute(f"PRAGMA table_info({table})").fetchall():  # columns added after the original DDL
        name = str(info["name"])
        if name in new_cols:
            continue
        definition = str(info["type"] or "")
        if info["dflt_value"] is not None:
            definition += f" {'NOT NULL ' if int(info['notnull'] or 0) else ''}DEFAULT {info['dflt_value']}"
        conn.execute(f'ALTER TABLE {new_table} ADD COLUMN "{name}" {definition}')
    _verify_and_copy_table_rebuild(conn, table, new_table)


def _migration_001_v1_schema(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 1: the complete schema of the Antigravity Auditor (v1), including every column, legacy CHECK-constraint
    rebuild and the v1 migrations 005-012 (recorded as 1-12 in schema_migrations). Idempotent, so it brings both a
    fresh database and an imported v1 database to the same schema (ADR 0005)."""
    for stmt in _split_sql_statements(SCHEMA):
        conn.execute(stmt)

    # Ensure existing v1/v2 starter databases gain all v2 & v3 columns safely
    _ensure_column(conn, "projects", "repo_fingerprint", "TEXT")
    _ensure_column(conn, "projects", "last_known_commit", "TEXT")
    _ensure_column(conn, "projects", "health_status", "TEXT NOT NULL DEFAULT 'HEALTHY'")
    _ensure_column(conn, "projects", "stale_timeout_seconds", "INTEGER NOT NULL DEFAULT 3600")
    _ensure_column(conn, "projects", "max_retries", "INTEGER NOT NULL DEFAULT 2")
    _ensure_column(conn, "projects", "max_run_retries", "INTEGER NOT NULL DEFAULT 2")
    _ensure_column(conn, "projects", "min_free_mb", "INTEGER NOT NULL DEFAULT 500")
    _ensure_column(conn, "projects", "created_at", "TEXT")
    _ensure_column(conn, "projects", "updated_at", "TEXT")

    _ensure_column(conn, "audit_runs", "trigger_source", "TEXT NOT NULL DEFAULT 'scheduled'")
    _ensure_column(conn, "audit_runs", "snapshot_id", "TEXT")
    _ensure_column(conn, "audit_runs", "base_commit", "TEXT")
    _ensure_column(conn, "audit_runs", "working_tree_hash", "TEXT")
    _ensure_column(conn, "audit_runs", "retry_count", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_runs", "max_retries", "INTEGER NOT NULL DEFAULT 2")
    _ensure_column(conn, "audit_runs", "heartbeat_at", "TEXT")
    _ensure_column(conn, "audit_runs", "superseded_by", "TEXT")
    _ensure_column(conn, "audit_runs", "started_at", "TEXT")
    _ensure_column(conn, "audit_runs", "finished_at", "TEXT")
    _ensure_column(conn, "audit_runs", "agent_conversation_id", "TEXT")
    _ensure_column(conn, "audit_runs", "report_path", "TEXT")
    _ensure_column(conn, "audit_runs", "summary_json", "TEXT")
    _ensure_column(conn, "audit_runs", "error", "TEXT")

    _ensure_column(conn, "audit_snapshots", "snapshot_complete", "INTEGER NOT NULL DEFAULT 1")
    _ensure_column(conn, "audit_snapshots", "incomplete_reason", "TEXT")

    _ensure_column(conn, "findings", "file_path", "TEXT")
    _ensure_column(conn, "findings", "symbol", "TEXT")
    _ensure_column(conn, "findings", "line_start", "INTEGER")
    _ensure_column(conn, "findings", "line_end", "INTEGER")
    _ensure_column(conn, "findings", "evidence_hash", "TEXT")
    _ensure_column(conn, "findings", "file_blob_hash", "TEXT")
    _ensure_column(conn, "findings", "first_seen_run_id", "TEXT")
    _ensure_column(conn, "findings", "last_seen_run_id", "TEXT")
    _ensure_column(conn, "findings", "lifecycle", "TEXT NOT NULL DEFAULT 'OPEN'")
    _ensure_column(conn, "findings", "dismissed_reason", "TEXT")
    _ensure_column(conn, "findings", "dismissed_evidence_hash", "TEXT")
    _ensure_column(conn, "findings", "dismissed_file_blob_hash", "TEXT")
    _ensure_column(conn, "findings", "created_at", "TEXT")
    _ensure_column(conn, "findings", "updated_at", "TEXT")
    _ensure_column(conn, "findings", "verification_status", "TEXT NOT NULL DEFAULT 'LEGACY_UNVERIFIED'")
    _ensure_column(conn, "findings", "execution_eligible", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "findings", "remediation_safe", "INTEGER NOT NULL DEFAULT 1")
    _ensure_column(conn, "findings", "verification_run_id", "TEXT")
    _ensure_column(conn, "findings", "verified_by_run_id", "TEXT")
    _ensure_column(conn, "findings", "verified_at", "TEXT")
    _ensure_column(conn, "findings", "verifier_conversation_id", "TEXT")
    _ensure_column(conn, "findings", "evidence_validation_status", "TEXT NOT NULL DEFAULT 'UNCHECKED'")
    _ensure_column(conn, "findings", "snapshot_id", "TEXT")
    _ensure_column(conn, "findings", "base_commit_sha", "TEXT")
    _ensure_column(conn, "findings", "acceptance_criteria", "TEXT")
    _ensure_column(conn, "findings", "remediation_review", "TEXT")
    _ensure_column(conn, "findings", "technical_rationale", "TEXT")

    _ensure_column(conn, "decisions", "run_id", "TEXT")
    _ensure_column(conn, "decisions", "note", "TEXT")
    _ensure_column(conn, "decisions", "actor", "TEXT NOT NULL DEFAULT 'user'")
    _ensure_column(conn, "decisions", "superseded", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "decisions", "created_at", "TEXT")

    _ensure_column(conn, "candidate_findings", "discovered_by_conversation_id", "TEXT")
    _ensure_column(conn, "candidate_findings", "discovered_in_verification_run_id", "TEXT")
    _ensure_column(conn, "finding_verification_results", "duplicate_of", "TEXT")
    _ensure_column(conn, "audit_verification_runs", "verifier_model_source", "TEXT NOT NULL DEFAULT 'UNVERIFIED'")
    _ensure_column(conn, "audit_verification_runs", "submission_count", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_verification_runs", "submitted_at", "TEXT")
    _ensure_column(conn, "verification_dispatch_queue", "lease_token", "TEXT")

    _ensure_column(conn, "execution_runs", "review_branch", "TEXT")
    _ensure_column(conn, "execution_runs", "heartbeat_at", "TEXT")
    _ensure_column(conn, "findings", "model_independent", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_runs", "evidence_anomaly_json", "TEXT")
    _ensure_column(conn, "audit_runs", "completed_by_review", "INTEGER NOT NULL DEFAULT 0")
    # How fixes are approved ('simple': the user's yes in the agent chat; 'strict': a terminal approval),
    # and the command the control plane runs itself after a fix (NULL: detected from the repository).
    _ensure_column(conn, "projects", "approval_mode", "TEXT NOT NULL DEFAULT 'simple'")
    _ensure_column(conn, "projects", "test_command", "TEXT")
    _ensure_column(conn, "projects", "test_timeout_seconds", "INTEGER")
    # How the control plane isolates the project's tests ('auto': a container when Docker is reachable, 'process':
    # always as the user) and the image they run in (NULL: a language image with the project's dependencies).
    _ensure_column(conn, "projects", "test_isolation", "TEXT NOT NULL DEFAULT 'auto'")
    _ensure_column(conn, "projects", "test_image", "TEXT")
    _ensure_column(conn, "finding_executions", "commit_sha", "TEXT")
    _ensure_column(conn, "execution_runs", "tests_json", "TEXT")
    # 'local' (default): the review branch stays local. 'auto_merge': the control plane pushes it, opens a PR
    # and merges it when every gate passes (see auto_delivery.py); the outcome is kept in delivery_json.
    _ensure_column(conn, "projects", "delivery_mode", "TEXT NOT NULL DEFAULT 'local'")
    _ensure_column(conn, "execution_runs", "delivery_json", "TEXT")
    from agi_maestro.apply_policy import ensure_schema as _ensure_apply_policy_schema

    _ensure_apply_policy_schema(conn)  # apply_policies table + execution_approvals.policy_snapshot
    _ensure_column(conn, "execution_runs", "review_commit", "TEXT")
    _ensure_column(conn, "audit_runs", "primary_model", "TEXT")
    _ensure_column(conn, "audit_runs", "primary_model_attestation", "TEXT")
    _ensure_column(conn, "audit_verification_runs", "requested_model", "TEXT")
    _ensure_column(conn, "audit_verification_runs", "observed_model", "TEXT")
    _ensure_column(conn, "audit_verification_runs", "verifier_attestation_status", "TEXT NOT NULL DEFAULT 'MODEL_ATTESTATION_INCOMPLETE'")
    _ensure_column(conn, "audit_verification_runs", "input_tokens", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_verification_runs", "output_tokens", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_verification_runs", "thinking_tokens", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_verification_runs", "total_tokens", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_verification_runs", "execution_duration", "REAL NOT NULL DEFAULT 0.0")
    _ensure_column(conn, "audit_verification_runs", "permission_capability_status", "TEXT NOT NULL DEFAULT 'READ_ONLY_UNVERIFIED'")

    _ensure_column(conn, "audit_quality_metrics", "requested_model", "TEXT")
    _ensure_column(conn, "audit_quality_metrics", "observed_model", "TEXT")
    _ensure_column(conn, "audit_quality_metrics", "model_attestation_status", "TEXT")
    _ensure_column(conn, "audit_quality_metrics", "total_tokens", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_quality_metrics", "cross_model_verified", "INTEGER NOT NULL DEFAULT 0")

    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "after_columns")

    _upgrade_legacy_check_constraints_in_tx(conn)
    for _table in ("projects", "decisions"):  # v1 databases lack CHECKs added to these tables later
        _align_table_checks_to_schema(conn, _table)
    for _stmt in _split_sql_statements(SCHEMA):  # indexes dropped with a rebuilt table come back
        if _stmt.lstrip().upper().startswith(("CREATE INDEX", "CREATE UNIQUE INDEX")):
            conn.execute(_stmt)

    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "after_rebuild")

    # Ensure active audit unique index covers all two-pass active states
    conn.execute("DROP INDEX IF EXISTS ux_active_audit_per_project")
    conn.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS ux_active_audit_per_project
           ON audit_runs(project_key) WHERE status IN (
               'PREFLIGHT','PRIMARY_AUDIT_RUNNING','DISPATCHED','ANALYZING',
               'VERIFICATION_PENDING','VERIFICATION_DISPATCHING','VERIFICATION_RUNNING',
               'EVIDENCE_VALIDATION','READY_FOR_REVIEW','PENDING_APPROVAL'
           )"""
    )
    # Classify any legacy findings lacking verification_run_id as LEGACY_UNVERIFIED and non-eligible
    conn.execute(
        """UPDATE findings
           SET verification_status='LEGACY_UNVERIFIED', execution_eligible=0
           WHERE verification_run_id IS NULL AND verification_status NOT IN ('CANDIDATE')"""
    )

    _apply_migration_005_governance_broker_schema(conn)
    _apply_migration_006_entitlement_capability_router_schema(conn)
    _apply_migration_007_model_catalog_schema(conn)
    _apply_migration_008_model_probe_schema(conn)
    _apply_migration_009_model_research_schema(conn)
    _apply_migration_010_routing_table_versions(conn)
    _apply_migration_011_model_benchmark_runs(conn)
    _apply_migration_012_model_evidence_reports(conn)

    applied = {
        int(row["version"])
        for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
    }
    migrations = [
        (1, "001_initial_starter_schema"),
        (2, "002_deterministic_lifecycle_approvals_executor_recovery"),
        (3, "003_mandatory_second_pass_verification_and_quality_metrics"),
        (4, "004_task_based_model_router_and_independent_attestation"),
        (5, "005_governance_broker_cbeat_and_audit_schema"),
        (6, "006_user_entitlement_capability_router_schema"),
        (7, "007_model_catalog_snapshots"),
        (8, "008_model_probe_runs"),
        (9, "009_model_research_reports"),
        (10, "010_routing_table_versions"),
        (11, "011_model_benchmark_runs"),
        (12, "012_model_evidence_reports"),
    ]
    for version, name in migrations:
        if version not in applied:
            conn.execute(
                "INSERT INTO schema_migrations(version, name) VALUES(?, ?)",
                (version, name),
            )

    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_002_discovery_snapshots(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 2: discovery snapshots (ADR 0011 §5).

    One snapshot records what every agent CLI offered at one moment: the host, each backend's discovery, its models,
    its quota readings and the eligibility table computed from them. The newest 20 snapshots are kept
    (``discovery.MAX_SNAPSHOTS``); a snapshot's rows go with it.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS discovery_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            taken_at TEXT NOT NULL,
            host_json TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS discovery_backends (
            snapshot_id INTEGER NOT NULL REFERENCES discovery_snapshots(id) ON DELETE CASCADE,
            backend TEXT NOT NULL,
            installed INTEGER NOT NULL CHECK(installed IN (0,1)),
            executable TEXT,
            version TEXT,
            logged_in INTEGER CHECK(logged_in IN (0,1)),
            plan TEXT,
            features_json TEXT NOT NULL DEFAULT '[]',
            notes_json TEXT NOT NULL DEFAULT '[]',
            capabilities_json TEXT NOT NULL DEFAULT '{}',
            PRIMARY KEY(snapshot_id, backend)
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS discovery_models (
            snapshot_id INTEGER NOT NULL REFERENCES discovery_snapshots(id) ON DELETE CASCADE,
            ref TEXT NOT NULL,
            backend TEXT NOT NULL,
            provider_model_id TEXT NOT NULL,
            family TEXT NOT NULL,
            line TEXT NOT NULL,
            effort TEXT,
            context_tokens INTEGER,
            price_in REAL,
            price_out REAL,
            quota_pool TEXT,
            PRIMARY KEY(snapshot_id, ref)
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS discovery_quota (
            snapshot_id INTEGER NOT NULL REFERENCES discovery_snapshots(id) ON DELETE CASCADE,
            backend TEXT NOT NULL,
            pool TEXT NOT NULL,
            percent_left REAL CHECK(percent_left IS NULL OR (percent_left >= 0.0 AND percent_left <= 100.0)),
            resets_at TEXT,
            source TEXT NOT NULL DEFAULT ''
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_eligibility (
            snapshot_id INTEGER NOT NULL REFERENCES discovery_snapshots(id) ON DELETE CASCADE,
            ref TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('ACTIVE','RESERVE','EXCLUDED')),
            reason TEXT,
            detail TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(snapshot_id, ref)
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_discovery_snapshots_taken_at ON discovery_snapshots(taken_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_discovery_models_backend ON discovery_models(snapshot_id, backend)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_discovery_quota_backend ON discovery_quota(snapshot_id, backend)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_model_eligibility_state ON model_eligibility(snapshot_id, state)")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_003_no_host_routing_tables(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 3: the routing table belongs to the installation, not to the client that calls it (ADR 0011 §4).

    Every ``antigravity`` row becomes the installation's row, whatever its status, so the pre-upgrade history stays
    visible to ``table_history`` and ``was_ever_approved_model``. The rows of every other host keep their host and
    become history: an ACTIVE table is ``SUPERSEDED`` and a pending PROPOSED one is ``WITHDRAWN`` (never restorable as
    an approved table), so no other client's table can be activated.

    The partial unique indexes allow one ACTIVE and one PROPOSED table per host, so a database that already holds an
    ``agimaestro`` row (written by a newer version) keeps it and the ``antigravity`` row of the same status becomes
    history instead of being renamed.
    """
    for status, replacement, note in (
        ("ACTIVE", "SUPERSEDED", "Superseded by the installation's ACTIVE table (migration 3)."),
        ("PROPOSED", "WITHDRAWN", "Withdrawn: the installation already has a pending table (migration 3)."),
    ):
        conn.execute(
            "UPDATE routing_table_versions SET status=?, decision_note=? "
            "WHERE host='antigravity' AND status=? AND EXISTS ("
            "  SELECT 1 FROM routing_table_versions WHERE host='agimaestro' AND status=?)",
            (replacement, note, status, status),
        )
    conn.execute("UPDATE routing_table_versions SET host='agimaestro' WHERE host='antigravity'")
    conn.execute(
        "UPDATE routing_table_versions SET status='SUPERSEDED', decision_note=? "
        "WHERE host NOT IN ('antigravity','agimaestro') AND status='ACTIVE'",
        ("Superseded: the routing table belongs to the installation, not to a client (migration 3).",),
    )
    conn.execute(
        "UPDATE routing_table_versions SET status='WITHDRAWN', decision_note=? "
        "WHERE host NOT IN ('antigravity','agimaestro') AND status='PROPOSED'",
        ("Withdrawn: the routing table belongs to the installation, not to a client (migration 3).",),
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_004_independence_levels(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 4: verification independence by attestation level and family (ADR 0011 §3).

    A finding records how independent its verifier was (``NONE``, another model line ``LINE`` or another model
    family ``FAMILY``); the verification run records the same level with both families, and a dispatch record can
    carry the backend, family, attestation level and cost of the call. Every column is nullable and old rows stay
    NULL: a row written before this migration keeps its ``model_independent`` flag and gains no level.
    """
    level_check = _INDEPENDENCE_LEVEL_COLUMN
    _ensure_column(conn, "findings", "model_independence_level",
                   level_check.format(column="model_independence_level"))
    _ensure_column(conn, "audit_verification_runs", "independence_level",
                   level_check.format(column="independence_level"))
    _ensure_column(conn, "audit_verification_runs", "verifier_backend", "TEXT")
    _ensure_column(conn, "audit_verification_runs", "verifier_family", "TEXT")
    _ensure_column(conn, "audit_verification_runs", "primary_family", "TEXT")
    _ensure_column(conn, "model_dispatches", "backend", "TEXT")
    _ensure_column(conn, "model_dispatches", "family", "TEXT")
    _ensure_column(conn, "model_dispatches", "attestation_level", "TEXT")
    _ensure_column(conn, "model_dispatches", "cost_usd", "REAL")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_005_project_allow_reserve_models(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 5: the project setting that lets a verification fall back to a RESERVE model (ADR 0011 §5).

    ``allow_reserve_models`` defaults to 0, so an existing project keeps phase 1 behaviour: only the routing
    table's ``ACTIVE`` candidates are dispatched. The setting is read and written through ``project_settings``.
    """
    _ensure_column(conn, "projects", "allow_reserve_models", "INTEGER NOT NULL DEFAULT 0")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_006_project_test_isolation(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 6: the project settings of the container test runner (ADR 0012 §5).

    ``test_isolation`` defaults to ``auto``: an existing project's tests run in a container as soon as Docker is
    reachable, and as the user otherwise. ``test_image`` is NULL until the user names the project's own image. Both
    are read and written through ``project_settings``.
    """
    _ensure_column(conn, "projects", "test_isolation", "TEXT NOT NULL DEFAULT 'auto'")
    _ensure_column(conn, "projects", "test_image", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_007_repair_loop(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 7: the repair loop's records and the project setting that chooses who fixes a finding (ADR 0012 §1, §9).

    ``projects.fix_mode`` defaults to ``headless``: an approved execution is fixed by the repair loop, with no chat
    agent. ``chat`` keeps the chat-agent flow (``agimaestro_update_finding_execution`` over MCP). An unknown stored value
    is read as ``chat`` (fail closed: no model writes without an explicit setting).

    ``execution_runs.baseline_tests_json`` holds the project's tests on the untouched worktree, taken once per
    execution before the first finding, so a test that already failed is never blamed on a fix.
    ``finding_repair_records`` holds one row per finding: every attempt with its model, outcome and reason, the final
    writer, the test isolation and the baseline/after comparison. Both are read and written by ``repair.py``.
    """
    _ensure_column(conn, "projects", "fix_mode", "TEXT NOT NULL DEFAULT 'headless'")
    _ensure_column(conn, "execution_runs", "baseline_tests_json", "TEXT")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS finding_repair_records (
            record_id INTEGER PRIMARY KEY AUTOINCREMENT,
            exec_id TEXT NOT NULL REFERENCES execution_runs(exec_id),
            finding_id TEXT NOT NULL REFERENCES findings(finding_id),
            status TEXT NOT NULL,
            attempts_json TEXT NOT NULL DEFAULT '[]',
            final_writer TEXT,
            test_isolation TEXT,
            baseline_json TEXT,
            after_json TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(exec_id, finding_id)
        )"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_008_diff_review(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 8: the cross-family diff review's record on the finding's repair row (ADR 0012 §6, §9).

    ``reviewer`` is the model that reviewed the fix, ``review_verdict`` its answer (``approve``, ``changes`` or
    ``reject``, or ``unavailable`` when no independent model could review the fix), ``review_issues_json`` the
    file:line issues it raised and ``review_independence`` the independence the review reached (``FAMILY`` or
    ``LINE``). A fix reviewed only at ``LINE`` is a single-model fix for the auto-apply policy, which refuses to
    deliver it unless ``allow_single_model_verification`` is set. All four are NULL for a finding the chat agent
    fixed, and for one no review was dispatched for.
    """
    _ensure_column(conn, "finding_repair_records", "reviewer", "TEXT")
    _ensure_column(conn, "finding_repair_records", "review_verdict", "TEXT")
    _ensure_column(conn, "finding_repair_records", "review_issues_json", "TEXT")
    _ensure_column(conn, "finding_repair_records", "review_independence", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_009_escalation(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 9: the escalation state and the escalation record (ADR 0012 §7, §9).

    ``model_eligibility.state`` gains ``ESCALATION``: SQLite cannot alter a CHECK constraint, so the table is rebuilt
    (it holds the newest snapshots only, and the rows are copied as they are). ``finding_repair_records.escalated`` is
    1 when the advisor's backend wrote the fix rather than a regular worker, so the report and the PR body can name the
    escalated writer. A finding the regular candidates gave up on is recorded ``NEEDS_ESCALATION`` in ``status``;
    ``execute-approved --escalate`` re-runs exactly those.
    """
    conn.execute(
        """CREATE TABLE model_eligibility_escalation (
            snapshot_id INTEGER NOT NULL REFERENCES discovery_snapshots(id) ON DELETE CASCADE,
            ref TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('ACTIVE','RESERVE','ESCALATION','EXCLUDED')),
            reason TEXT,
            detail TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(snapshot_id, ref)
        )"""
    )
    conn.execute(
        """INSERT INTO model_eligibility_escalation(snapshot_id, ref, state, reason, detail)
           SELECT snapshot_id, ref, state, reason, detail FROM model_eligibility"""
    )
    conn.execute("DROP TABLE model_eligibility")
    conn.execute("ALTER TABLE model_eligibility_escalation RENAME TO model_eligibility")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_model_eligibility_state ON model_eligibility(snapshot_id, state)")
    _ensure_column(conn, "finding_repair_records", "escalated", "INTEGER NOT NULL DEFAULT 0")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_010_mcp_clients(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 10: the registered MCP clients and their token hashes (ADR 0013 §4, ADR 0007 §5).

    One row per client the user confirmed with ``agimaestro mcp register``. ``token_hash`` is the hex SHA-256 of the
    token; the token itself is never stored. ``name`` is unique among the rows that are not revoked, so registering an
    active name again rotates it (the old row is revoked first). ``expires_at`` NULL means no expiry; ``revoked_at``
    NULL means the client is active. ``kind`` is the client family the registration wrote a configuration for;
    ``advisor-session`` is reserved for the short-lived token ``chat`` and ``ask`` give the advisor.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS mcp_clients (
            client_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('antigravity','claude-code','codex','generic','advisor-session')),
            token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_used_at TEXT,
            expires_at TEXT,
            revoked_at TEXT
        )"""
    )
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_mcp_clients_active_name ON mcp_clients(name) WHERE revoked_at IS NULL"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_011_mcp_client_kinds(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 11: ``vibe`` and ``agy`` join the MCP client kinds (ADR 0013 §2).

    Both CLIs attach a server only through their own registration, so ``mcp register --client vibe|agy`` writes one.
    SQLite cannot alter a CHECK constraint, so the table is rebuilt and its rows are copied as they are; the partial
    unique index on the active name is recreated with it (dropping the table drops the index).
    """
    conn.execute(
        """CREATE TABLE mcp_clients_kinds (
            client_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('antigravity','claude-code','codex','vibe','agy','generic',
                                              'advisor-session')),
            token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_used_at TEXT,
            expires_at TEXT,
            revoked_at TEXT
        )"""
    )
    conn.execute(
        """INSERT INTO mcp_clients_kinds(client_id, name, kind, token_hash, created_at, last_used_at, expires_at,
               revoked_at)
           SELECT client_id, name, kind, token_hash, created_at, last_used_at, expires_at, revoked_at
           FROM mcp_clients"""
    )
    conn.execute("DROP TABLE mcp_clients")
    conn.execute("ALTER TABLE mcp_clients_kinds RENAME TO mcp_clients")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_mcp_clients_active_name ON mcp_clients(name) WHERE revoked_at IS NULL"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_012_advisor_turns(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 12: the advisor turns of ``agimaestro ask`` (ADR 0013 §3).

    One row per one-shot turn: the question, the answer text, the backend and model that ran, the tool calls the
    stream showed (``tool_calls_json``, an array of ``{"name", "input"}``), the status, the error and the cost when the
    CLI reports one. The question and the answer are stored as the user and the advisor wrote them; the CLI's own
    stderr is not stored, only the scrubbed error message.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS advisor_turns (
            turn_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            backend TEXT NOT NULL,
            model TEXT,
            question TEXT NOT NULL,
            answer TEXT NOT NULL DEFAULT '',
            tool_calls_json TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL CHECK(status IN ('OK','FAILED','TIMEOUT')),
            error TEXT NOT NULL DEFAULT '',
            cost_usd REAL
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_advisor_turns_created ON advisor_turns(created_at)")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_013_advisor_sessions(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 13: the advisor chat sessions of ``agimaestro chat`` (ADR 0013 §3).

    One row per interactive session: when it started and ended, the backend and model that ran, the CLI's own exit
    code and the directory it ran in. The transcript stays with the CLI; ADR 0013 §3 says AGI Maestro does not build a
    second chat, so nothing of the conversation is stored here.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS advisor_sessions (
            session_id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            ended_at TEXT,
            backend TEXT NOT NULL,
            model TEXT,
            exit_code INTEGER,
            cwd TEXT NOT NULL
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_advisor_sessions_started ON advisor_sessions(started_at)")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_014_audit_checks_and_profiles(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 14: the check catalog's ``check_id`` and ``subcategory``, and the run's profile (ADR 0014 §2, §5, §7).

    ``category`` becomes the check's category, so the label the model chose moves to ``subcategory``: existing rows
    get their old category there. A run records the profile it ran and the hash of the resolved profile; both stay
    NULL for runs recorded before profiles existed, which are read as ``standard``.
    """
    for table in ("candidate_findings", "findings"):
        _ensure_column(conn, table, "check_id", "TEXT NOT NULL DEFAULT 'LEGACY'")
        _ensure_column(conn, table, "subcategory", "TEXT")
        conn.execute(f"UPDATE {table} SET subcategory = category WHERE subcategory IS NULL")
    _ensure_column(conn, "audit_runs", "profile", "TEXT")
    _ensure_column(conn, "audit_runs", "profile_hash", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _stored_evidence_class(check_id: str) -> str:
    """The class an existing row's check gives it: ``E4`` when the check has no ``E2`` but has ``E4``, else ``E2``.

    A row written before the catalog (``LEGACY``) or under a check the catalog no longer has keeps ``E2``, the class
    every finding had before the catalog.
    """
    from agi_maestro.audit_catalog import CatalogError, check_by_id

    try:
        evidence = [str(one) for one in check_by_id(check_id)["evidence"]]
    except CatalogError:
        return "E2"
    if "E2" not in evidence and "E4" in evidence:
        return "E4"
    return "E2"


def _migration_015_evidence_classes(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 15: the evidence class of a finding (ADR 0014 §3 and §7).

    Every finding and candidate carries the class the program gave it. Existing rows are backfilled from the catalog:
    the CI finding is ``E1`` (the program found it), a check that may only produce an advisory is ``E4`` (today
    ``TEST-GAP`` and ``ARCH-STRUCTURE``), and everything else is ``E2``, the class every finding had before the
    catalog. The check lookup runs in Python, reading the catalog, so the rule lives in one place.
    """
    from agi_maestro.ci_check import CI_FINDING_ID, CI_FINGERPRINT

    for table in ("candidate_findings", "findings"):
        _ensure_column(conn, table, "evidence_class", "TEXT NOT NULL DEFAULT 'E2'")
    for table, id_column in (("candidate_findings", "candidate_finding_id"), ("findings", "finding_id")):
        rows = conn.execute(
            f"SELECT rowid AS rid, check_id, fingerprint, {id_column} AS fid FROM {table}"
        ).fetchall()
        for row in rows:
            check_id = str(row["check_id"] or "")
            # The CI finding of a second project carries a suffixed id (``CI-MISSING-001-<project>``) but always the
            # same fingerprint, so the fingerprint identifies it too.
            if (check_id == "TEST-CI" or str(row["fid"] or "") == CI_FINDING_ID
                    or str(row["fingerprint"] or "") == CI_FINGERPRINT):
                evidence_class = "E1"
            else:
                evidence_class = _stored_evidence_class(check_id)
            if table == "findings" and evidence_class == "E4":
                # An advisory is never execution-eligible (ADR 0014 §3): keep the stored row consistent with that.
                conn.execute("UPDATE findings SET evidence_class=?, execution_eligible=0 WHERE rowid=?",
                             (evidence_class, row["rid"]))
            else:
                conn.execute(f"UPDATE {table} SET evidence_class=? WHERE rowid=?", (evidence_class, row["rid"]))
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_016_resolved_profile(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 16: the resolved profile of a run, and the project's default profile (ADR 0014 §5).

    ``audit_runs.profile_json`` is the resolved profile as canonical JSON: the passes with their check entries, the
    scope, the discovery tier, the evidence classes, the time target and the tool checks. ``profile`` keeps the base
    name and ``profile_hash`` the hash of the resolved profile, so a one-off ``--checks`` change shows in the hash. A
    run recorded before this migration keeps NULL and is read by its name, as before.

    ``projects.audit_profile`` is the per-project default the scheduled weekly audit uses; NULL means the
    configuration's ``[audit] default_profile``, and then ``standard``.
    """
    _ensure_column(conn, "audit_runs", "profile_json", "TEXT")
    _ensure_column(conn, "projects", "audit_profile", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_017_diff_scope_and_budget(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 17: the diff scope and the time budget of a run (ADR 0014 §5, step 4b).

    ``scope`` is ``full`` or ``diff``; a run recorded before this migration keeps NULL and is read as ``full``.
    ``scope_base`` is the commit the diff was taken against, ``scope_json`` the canonical JSON of the scope result
    (the changed files and their new-side ranges, the reason, the counts), ``out_of_scope_count`` how many candidates
    the diff filter dropped, and ``budget_seconds`` the profile's time target in seconds.
    """
    _ensure_column(conn, "audit_runs", "scope", "TEXT")
    _ensure_column(conn, "audit_runs", "scope_base", "TEXT")
    _ensure_column(conn, "audit_runs", "scope_json", "TEXT")
    _ensure_column(conn, "audit_runs", "out_of_scope_count", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "audit_runs", "budget_seconds", "INTEGER")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_018_tool_runs(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 18: the deterministic tool runs of an audit and the tool evidence of a finding (ADR 0014 §4).

    ``tool_runs`` records one row per tool of a run, keyed by ``(run_id, tool)``: its status (``RAN``,
    ``NOT_AVAILABLE``, ``NOT_APPLICABLE``, ``TIMEOUT`` or ``ERROR``), how it ran (``container`` or ``path``), its
    version and image, the hash of the program's configuration, its duration, the normalized hits, the hits the
    repository suppressed, the repository configuration files that were ignored, and the reason it did not run.
    ``findings.tool_evidence_json`` is the E1 evidence of a tool finding: tool, version, mode, image, configuration
    hash and rule id. A secret's value is never stored, only its masked form and its fingerprint.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS tool_runs (
               run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
               tool TEXT NOT NULL,
               check_id TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('RAN','NOT_AVAILABLE','NOT_APPLICABLE','TIMEOUT','ERROR')),
               mode TEXT CHECK(mode IN ('container','path')),
               version TEXT,
               image TEXT,
               config_hash TEXT,
               duration_seconds REAL NOT NULL DEFAULT 0.0,
               hits_json TEXT NOT NULL DEFAULT '[]',
               suppressed_json TEXT NOT NULL DEFAULT '[]',
               ignored_configs_json TEXT NOT NULL DEFAULT '[]',
               reason TEXT,
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               PRIMARY KEY (run_id, tool)
           )"""
    )
    _ensure_column(conn, "findings", "tool_evidence_json", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_019_tool_findings_are_applicable(
    conn: sqlite3.Connection, _migration_fault_hook: Any | None = None
) -> None:
    """Migration 19: a tool finding becomes applicable now that the tool verifies its fix (ADR 0014 §3, step 5c).

    The repair loop re-runs the tool on the fixed tree (``repair.tool_recheck``), so an E1 finding a tool found is
    verified by the same deterministic check that found it. Every row with ``evidence_class='E1'``, a non-NULL
    ``tool_evidence_json``, ``lifecycle='OPEN'`` and ``verification_status='VERIFIED'`` becomes
    ``execution_eligible=1``. A dismissed, deferred or resolved row keeps its value (the user decided, or the hit is
    gone), and a row without tool evidence is not a tool finding and is left alone.

    ``tool_runs.base_fingerprints_json`` is the fingerprint of every hit the tool reported before the diff-scope and
    suppression filters: the base the recheck tells a new hit from, so a diff-scope run's out-of-diff hit is not
    mistaken for one the fix introduced. It is NULL on a row written before the column existed, and the recheck then
    falls back to ``hits_json``.
    """
    _ensure_column(conn, "tool_runs", "base_fingerprints_json", "TEXT")
    conn.execute(
        """UPDATE findings SET execution_eligible=1, updated_at=CURRENT_TIMESTAMP
           WHERE evidence_class='E1' AND tool_evidence_json IS NOT NULL
             AND lifecycle='OPEN' AND verification_status='VERIFIED'"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


# ADR 0014 §3, step 6: the advisory verdicts, and the candidate statuses they leave behind.
_ADVISORY_CHECK_WIDENINGS: tuple[tuple[str, str, str], ...] = (
    (
        "finding_verification_results",
        "CHECK(verdict IN ('CONFIRMED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE'))",
        "CHECK(verdict IN ('CONFIRMED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','ADVISORY','PLAUSIBLE',"
        "'NOT_PLAUSIBLE'))",
    ),
    (
        "candidate_findings",
        "CHECK(status IN ('CANDIDATE','CONFIRMED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','STALE','ARCHIVED'))",
        "CHECK(status IN ('CANDIDATE','CONFIRMED','PARTIALLY_CONFIRMED','REJECTED','UNVERIFIABLE','STALE','ARCHIVED',"
        "'ADVISORY','PLAUSIBLE','NOT_PLAUSIBLE'))",
    ),
)


def _widen_advisory_checks(conn: sqlite3.Connection) -> None:
    """Let the verdict and the candidate status hold the advisory values (ADR 0014 §3, step 6).

    SQLite cannot alter a CHECK constraint, so each table is rebuilt from its own stored DDL with only that value
    list widened: every column, default and other constraint is kept, and the copy refuses to drop a column. A table
    that already allows the new values is left alone.
    """
    for table, old_check, new_check in _ADVISORY_CHECK_WIDENINGS:
        sql = _table_sql(conn, table) or ""
        if not sql or "'ADVISORY'" in sql:
            continue
        compact = " ".join(sql.split())
        if old_check not in compact:
            raise RuntimeError(f"{table} has an unexpected CHECK constraint; refusing to rebuild it blindly.")
        new_table = f"{table}_v20_new"
        new_sql = compact.replace(old_check, new_check, 1)
        new_sql = re.sub(
            rf'^CREATE TABLE\s+(?:IF NOT EXISTS\s+)?"?{table}"?',
            f"CREATE TABLE {new_table}",
            new_sql,
            count=1,
        )
        conn.execute(new_sql)
        _verify_and_copy_table_rebuild(conn, table, new_table)


def _migration_020_advisories(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 20: the advisory path (ADR 0014 §3, step 6).

    ``findings.advisory_origin`` says how an E4 finding arrived: ``advisory`` when it came in as an advisory
    (``PLAUSIBLE``), ``candidate`` when it came in as a candidate the code alone does not prove (``ADVISORY``). It is
    NULL for every other finding, and a promotion to E2 clears it.

    ``findings.issue_url`` is the GitHub issue a user exported the advisory to. An advisory that has one is never
    exported twice.

    ``audit_runs.advisories_capped`` is how many advisories the run's noise cap dropped: they are not stored as
    findings, so the count is the only record of them, and the report's Scope section shows it.
    """
    _ensure_column(conn, "findings", "advisory_origin", "TEXT")
    _ensure_column(conn, "findings", "issue_url", "TEXT")
    _ensure_column(conn, "audit_runs", "advisories_capped", "INTEGER NOT NULL DEFAULT 0")
    _widen_advisory_checks(conn)
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_021_e3_repro(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 21: the E3 repro evidence of a finding (ADR 0014 §3, step 7).

    ``findings.repro_json`` holds the pinned repro test of an E3 finding: the file's path, its pinned sha256, the two
    red results the program ran before the fix, the reviewer that confirmed the test and its verdict, and the two
    green results after the fix. NULL for every finding that never established E3.

    ``finding_repair_records.e3_json`` records, on the finding's repair row, whether the finding was eligible for the
    repro phase (``e3: {eligible: bool, reason: str}``), with the reason when it was not: the phase ran or was skipped,
    and a finding that is not established is repaired exactly as today (E2).
    """
    _ensure_column(conn, "findings", "repro_json", "TEXT")
    _ensure_column(conn, "finding_repair_records", "e3_json", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_022_repo_rubric_hash(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 22: the approved repository rubric file of a project (ADR 0014 §6, step 8).

    ``projects.repo_rubric_hash`` is the sha256 of the ``.agimaestro.toml`` the user approved. The repository's
    rubrics are repository content, so they are used only while the file's hash matches; a changed file asks again.
    NULL means no repository rubric file was ever approved, so the file is not used at all.
    """
    _ensure_column(conn, "projects", "repo_rubric_hash", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_023_benchmark_categories(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 23: the per-category part of a FIND measurement (ADR 0014 step 9).

    ``model_benchmark_runs.category_json`` holds the ``by_category`` block of a FIND run: per catalog category, the
    defects found and the defects and decoys the repository holds. NULL for a VERIFY run, which has no categories,
    and for every run recorded before the categories existed; those rows keep their own suite fingerprint, so they
    are never read as a category score.
    """
    _ensure_column(conn, "model_benchmark_runs", "category_json", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_024_repo_suppression_hash(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 24: the approved repository suppression files of a project (ADR 0014 §4, step 8b).

    ``projects.repo_suppression_hash`` is the sha256 over the approvable suppression files the user approved
    (``.gitleaksignore``, ``.semgrepignore`` and the ruff per-file-ignores tables). Those files are repository
    content, so their entries are used only while the set's hash matches; a changed file asks again. NULL means no
    suppression files were ever approved, so none of them is used at all.
    """
    _ensure_column(conn, "projects", "repo_suppression_hash", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_025_engine_jobs(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 25: the Engine's job queue (ADR 0015 §2).

    ``engine_jobs`` is one row per unit of background work: its kind and payload, its state and step, its priority
    and due time, its attempts, its lease (owner, expiry, heartbeat, pid and process start time), its dedupe key and
    its result. The state is constrained to the seven states of ADR 0015 §2.

    ``ux_engine_jobs_active_dedupe`` keeps at most one *active* job per ``dedupe_key`` (``QUEUED``, ``RUNNING``,
    ``WAITING`` or ``NEEDS_ATTENTION``), so a finished job's key is free again. ``idx_engine_jobs_claim`` serves the
    claim query: the state, the due time, the priority and the age, in that order.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS engine_jobs (
               job_id TEXT PRIMARY KEY,
               kind TEXT NOT NULL,
               project_key TEXT,
               payload_json TEXT NOT NULL DEFAULT '{}',
               state TEXT NOT NULL CHECK(state IN (
                   'QUEUED','RUNNING','WAITING','SUCCEEDED','FAILED','CANCELLED','NEEDS_ATTENTION')),
               step TEXT,
               priority INTEGER NOT NULL DEFAULT 0,
               not_before TEXT,
               attempts INTEGER NOT NULL DEFAULT 0,
               max_attempts INTEGER NOT NULL DEFAULT 3,
               lease_owner TEXT,
               lease_expires_at TEXT,
               heartbeat_at TEXT,
               pid INTEGER,
               process_start INTEGER,
               dedupe_key TEXT,
               parent_job_id TEXT,
               schedule_id TEXT,
               budget_json TEXT,
               result_json TEXT,
               error TEXT,
               cancel_requested INTEGER NOT NULL DEFAULT 0,
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               started_at TEXT,
               finished_at TEXT
           )"""
    )
    conn.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS ux_engine_jobs_active_dedupe ON engine_jobs(dedupe_key)
           WHERE dedupe_key IS NOT NULL
             AND state IN ('QUEUED','RUNNING','WAITING','NEEDS_ATTENTION')"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_engine_jobs_claim
           ON engine_jobs(state, not_before, priority, created_at)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_026_audit_primary_passes(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 26: each primary pass of a run, saved as soon as it finishes (ADR 0015 §3).

    ``audit_primary_passes`` is one row per pass of a run: ``FINISHED`` with the validated candidates the pass
    produced, or ``FAILED`` with its error. The primary key is ``(run_id, pass_name)``, so a resumed run reads the
    passes it already has and dispatches only the rest; a pass that failed is dispatched again.

    ``audit_runs.engine_job_id`` names the Engine job that owns the run, and is NULL for a run without one (a
    foreground CLI run, or data from before the Engine). The stale passes read it to leave an Engine-owned run alone
    (ADR 0015 §2, §4).

    ``audit_runs.supersedes_json`` keeps the report a run replaced, so a resumed run that fails restores it.

    ``engine_jobs.wake_count`` counts the times a job woke from a ``WAITING`` park (a quota park, a retry backoff):
    a park is not a crash, so it never consumes ``attempts``, and the count is what bounds the parks.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audit_primary_passes (
               run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
               pass_name TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('FINISHED','FAILED')),
               model TEXT,
               candidates_json TEXT,
               error TEXT,
               finished_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               PRIMARY KEY (run_id, pass_name)
           )"""
    )
    _ensure_column(conn, "audit_runs", "engine_job_id", "TEXT")
    _ensure_column(conn, "audit_runs", "supersedes_json", "TEXT")
    _ensure_column(conn, "engine_jobs", "wake_count", "INTEGER NOT NULL DEFAULT 0")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_027_engine_schedules(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 27: the Engine's schedules (ADR 0015 §4).

    ``engine_schedules`` is one row per recurring job: its ``schedule_id`` (``audit:<project_key>`` or
    ``model_sync``), the kind it enqueues, the project it belongs to, its five-field cron expression in local time,
    the payload its job carries, whether it is enabled, whether a missed occurrence is caught up, and its last and
    next run.

    ``user_owned`` is what keeps the sync from overwriting the user: a row the user changed through
    ``agimaestro schedule set|enable|disable`` is marked, and the sync then leaves its cron alone. The ``enabled``
    flag is never written by the sync at all, so a schedule the user disabled stays disabled.

    ``idx_engine_schedules_due`` serves the due query: the enabled flag and the next run, in that order.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS engine_schedules (
               schedule_id TEXT PRIMARY KEY,
               kind TEXT NOT NULL,
               project_key TEXT,
               cron TEXT NOT NULL,
               payload_json TEXT NOT NULL DEFAULT '{}',
               enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
               catch_up INTEGER NOT NULL DEFAULT 1 CHECK(catch_up IN (0,1)),
               user_owned INTEGER NOT NULL DEFAULT 0 CHECK(user_owned IN (0,1)),
               last_run_at TEXT,
               next_run_at TEXT,
               last_job_id TEXT,
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_engine_schedules_due
           ON engine_schedules(enabled, next_run_at)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_028_notification_channels(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 28: the notification outbox becomes the one record of every event (ADR 0015 §6).

    ``notification_outbox`` keeps what it had (``project_key``, ``event_type``, ``payload``, ``status``,
    ``created_at``), so the model notices of ``model_notices.py`` and the rows written before this migration keep
    working. It gains:

    - ``severity``: ``info``, ``warning`` or ``error``, so a channel can filter on it;
    - ``event``: the kind code (``REPORT_READY``, ``JOB_FAILED``, ``NEW_MODELS`` ...), which is also what
      ``[notifications] events`` names;
    - ``channels_json``: the state of each channel (``pending``, ``sent``, ``failed`` or ``skipped``) and the reason
      a channel was skipped;
    - ``attempts`` and ``last_error``: the delivery retries and the last scrubbed error;
    - ``next_attempt_at``: when this row is due again after a failed attempt, so each row backs off on its own and a
      failing row never holds another one back.

    ``idx_notification_outbox_pending`` serves the delivery query: the rows that are due and still have a pending
    channel, oldest first. A row written before this migration has no channel state (``{}``), so it is never
    delivered: it was already shown to the user by the chat.
    """
    _ensure_column(conn, "notification_outbox", "severity", "TEXT NOT NULL DEFAULT 'info'")
    _ensure_column(conn, "notification_outbox", "event", "TEXT")
    _ensure_column(conn, "notification_outbox", "channels_json", "TEXT NOT NULL DEFAULT '{}'")
    _ensure_column(conn, "notification_outbox", "attempts", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "notification_outbox", "last_error", "TEXT")
    _ensure_column(conn, "notification_outbox", "next_attempt_at", "TEXT")
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_notification_outbox_pending
           ON notification_outbox(next_attempt_at, notification_id)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_029_budget_scope(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 29: the per-job budget's scope and quota pool (ADR 0015 §8).

    ``model_dispatches`` gains the two columns the budget counts by:

    - ``budget_scope_id``: the Engine job's id, or the foreground CLI process's own ``CLI-<stamp>-<hex>`` id. The
      audit's verification counts under ``<scope>:verification``, so ``[budget.audit]`` and
      ``[budget.verification]`` are independent (ADR 0014 §5 keeps its share).
    - ``quota_pool``: the pool the candidate draws from, as the router and the quota readers name it, else the
      backend name.

    ``idx_model_dispatches_budget`` serves the pre-dispatch check: one scope and one pool, in that order.

    ``advisor_turns`` gains the same two columns plus the turn's tokens, because an advisor turn counts under
    ``[budget.advisor_report]``: one request per turn, its tokens and its cost. A turn recorded before this
    migration has no scope, so it is never counted against a job.

    A row written before this migration keeps NULL in both columns: it belongs to no scope, so no budget counts it.
    """
    _ensure_column(conn, "model_dispatches", "budget_scope_id", "TEXT")
    _ensure_column(conn, "model_dispatches", "quota_pool", "TEXT")
    _ensure_column(conn, "model_dispatches", "budget_kind", "TEXT")
    _ensure_column(conn, "model_dispatches", "reservation_timeout_seconds", "REAL")
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_model_dispatches_budget
           ON model_dispatches(budget_scope_id, quota_pool, budget_kind)"""
    )
    _ensure_column(conn, "advisor_turns", "budget_scope_id", "TEXT")
    _ensure_column(conn, "advisor_turns", "quota_pool", "TEXT")
    _ensure_column(conn, "advisor_turns", "input_tokens", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "advisor_turns", "output_tokens", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "advisor_turns", "total_tokens", "INTEGER NOT NULL DEFAULT 0")
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_advisor_turns_budget
           ON advisor_turns(budget_scope_id, quota_pool)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


# The reason migration 30 records in the event of every execution it closed, so the stale pass can find them again.
MIGRATION_30_REASON = "MIGRATION_30_SECOND_ACTIVE_EXECUTION"


def _migration_030_execution_resume(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 30: an approved execution resumes after an interruption (ADR 0015 §3, step 10).

    ``execution_runs.engine_job_id`` names the Engine job that owns the execution, and is NULL for an execution
    without one (a foreground ``execute-approved``, or data from before the Engine). ``recover_stale_runs`` reads it
    to leave an Engine-owned execution alone, exactly as it already does for a run (ADR 0015 §2, §4).

    ``ux_active_execution_per_project`` is the per-project rule of ADR 0015 §2: at most one execution of a project is
    ``PREFLIGHT``, ``RUNNING`` or ``VERIFYING`` at a time. A database that already holds two of them cannot take the
    index, so the older one is left as it is and every newer one is closed ``STALE`` with an event first: the index
    is what keeps the rule from now on, and the pass never guesses which of two live executions is the real one. The
    event carries the closed execution's ``worktree_path``, because a migration never runs git: ``recover_stale_runs``
    discards that worktree with the helper it uses for the executions it closes itself.

    ``finding_executions.repro_pending_json`` holds the repro a finding's repro phase established before its fix was
    committed (path, sha256, red runs, writer, reviewer). The finding still becomes ``E3`` only after the commit, so
    this is the pending record a resume reloads: the pinned path stays forbidden to the fix and the hash check still
    applies (ADR 0015 §3, ADR 0014 §3). ``finding_executions.repro_base_checkpoint`` is the finding's checkpoint from
    before that repro: a finding that gives up after a resume is rolled back to it, so it leaves no repro behind.

    ``execution_leases`` was never used by any code path: the Engine's job lease is the one lease an execution has.
    """
    _ensure_column(conn, "execution_runs", "engine_job_id", "TEXT")
    _ensure_column(conn, "finding_executions", "repro_pending_json", "TEXT")
    _ensure_column(conn, "finding_executions", "repro_base_checkpoint", "TEXT")
    _close_extra_active_executions(conn)
    conn.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS ux_active_execution_per_project
           ON execution_runs(project_key)
           WHERE status IN ('PREFLIGHT','RUNNING','VERIFYING')"""
    )
    conn.execute("DROP INDEX IF EXISTS idx_execution_leases_exec_worker")
    conn.execute("DROP INDEX IF EXISTS idx_execution_leases_active_exec")
    conn.execute("DROP TABLE IF EXISTS execution_leases")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _close_extra_active_executions(conn: sqlite3.Connection) -> list[str]:
    """Close every active execution of a project but the oldest, so the unique index can be created.

    The row with the earliest non-NULL ``started_at`` (NULLs sort last, then ``rowid``) is kept as the one that was
    already running; any other active row is marked ``STALE`` with an event, never deleted: its worktree and its
    findings stay readable, and ``recover_stale_runs`` would have closed it anyway.

    A migration never runs git, so the closed execution's ``worktree_path`` is recorded in the event's details:
    ``recover_stale_runs`` reads that marker and discards the worktree with the same helper it uses for the
    executions it closes itself (ADR 0015 §3).
    """
    rows = conn.execute(
        """SELECT exec_id, project_key, run_id, status, started_at, worktree_path
             FROM execution_runs
            WHERE status IN ('PREFLIGHT','RUNNING','VERIFYING')
            ORDER BY project_key ASC, started_at IS NULL ASC, started_at ASC, rowid ASC"""
    ).fetchall()
    kept: set[str] = set()
    closed: list[str] = []
    for row in rows:
        project_key = str(row["project_key"])
        if project_key not in kept:
            kept.add(project_key)
            continue
        exec_id = str(row["exec_id"])
        conn.execute(
            """UPDATE execution_runs SET status='STALE', finished_at=CURRENT_TIMESTAMP, error=?
                WHERE exec_id=?""",
            (
                "Closed by migration 30: a second active execution of the same project "
                f"(status was {row['status']})",
                exec_id,
            ),
        )
        try:
            record_event(
                conn,
                "EXECUTION_LOCK_RECOVERED",
                project_key=project_key,
                run_id=str(row["run_id"]),
                level="WARNING",
                details={
                    "exec_id": exec_id,
                    "previous_status": str(row["status"]),
                    "reason": MIGRATION_30_REASON,
                    "worktree_path": str(row["worktree_path"] or ""),
                },
            )
        except Exception:  # noqa: BLE001 - the event log is a record; it never aborts a migration
            pass
        closed.append(exec_id)
    return closed


def _migration_031_usage_dashboard(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 31: the usage and quota dashboard (ADR 0016 §2).

    ``model_dispatches.project_key`` names the project a dispatch was made for, so the dashboard can group by
    project without joining the run. Every insert fills it from now on (the dispatcher's recorder, the budget's
    reservation and its measurement path); a row written before this migration is backfilled from its budget scope
    where that scope names a project, and stays NULL ("unattributed") otherwise.

    The scope format is ``budget``'s (ADR 0015 §8): an Engine job's scope is its ``job_id``, a foreground CLI
    process's is ``CLI-<stamp>-<hex>``, and a verification dispatch counts under ``<scope>:verification``. Only the
    first names a project, through ``engine_jobs.project_key``; a CLI scope belongs to no project, so it stays
    unattributed. The migration never guesses: a scope that matches no job row leaves the column NULL.

    ``quota_samples`` is one row per quota reading and per window: ``pool``, ``window`` (the label the reader
    reports, e.g. ``5h``; NULL when it reports none), ``percent_left``, ``reset_at``, ``read_at`` and ``source``.
    A pool with two windows (Codex's primary and secondary) writes two rows, never one mixed row. ``used`` and
    ``limit`` are not columns: no reader reports them, and a column nothing writes would be a guess.
    ``idx_quota_samples_window`` serves the dashboard's read of one window's samples in time order.

    ``discovery_quota.window`` keeps the same label in the snapshot, so a snapshot taken before the first sample
    still shows a pool's two windows apart.
    """
    _ensure_column(conn, "model_dispatches", "project_key", "TEXT")
    _ensure_column(conn, "discovery_quota", "window", "TEXT")
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_model_dispatches_project
           ON model_dispatches(project_key, created_at)"""
    )
    _backfill_dispatch_project_keys(conn)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS quota_samples (
               sample_id INTEGER PRIMARY KEY AUTOINCREMENT,
               pool TEXT NOT NULL,
               window TEXT,
               percent_left REAL,
               reset_at TEXT,
               read_at TEXT NOT NULL,
               source TEXT NOT NULL DEFAULT ''
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_quota_samples_window
           ON quota_samples(pool, window, read_at)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _backfill_dispatch_project_keys(conn: sqlite3.Connection) -> int:
    """Fill ``model_dispatches.project_key`` from the budget scope of every row that has none.

    An Engine job's scope is its ``job_id`` (``JOB-<stamp>-<hex>``), with ``:verification`` appended for the
    verification share (``budget.VERIFICATION_SUFFIX``); ``engine_jobs.project_key`` is the project it names. A
    foreground CLI scope (``CLI-<stamp>-<hex>``) names no project, and neither does a scope with no job row, so
    those rows keep NULL. Returns the number of rows filled.
    """
    from agi_maestro import budget

    tables = {str(row["name"]) for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "engine_jobs" not in tables:
        return 0
    scopes = [
        str(row["budget_scope_id"])
        for row in conn.execute(
            """SELECT DISTINCT budget_scope_id FROM model_dispatches
                WHERE project_key IS NULL AND budget_scope_id IS NOT NULL"""
        )
    ]
    filled = 0
    for scope in scopes:
        job_id = scope[: -len(budget.VERIFICATION_SUFFIX)] if scope.endswith(budget.VERIFICATION_SUFFIX) else scope
        row = conn.execute(
            "SELECT project_key FROM engine_jobs WHERE job_id=? AND project_key IS NOT NULL", (job_id,)
        ).fetchone()
        if row is None or not row["project_key"]:
            continue
        cursor = conn.execute(
            """UPDATE model_dispatches SET project_key=?
                WHERE project_key IS NULL AND budget_scope_id=?""",
            (str(row["project_key"]), scope),
        )
        filled += int(cursor.rowcount or 0)
    return filled


def _migration_032_runtime_signals(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 32: runtime signal sources and scrubbed signatures (ADR 0016 §3).

    ``runtime_sources`` stores the per-project log sources the user configured from a human terminal (``command``,
    ``file``, ``docker``), with scrubbed ``spec_json`` and ``display_spec``. Raw log lines are never stored.

    ``runtime_signatures`` stores the deduplicated, scrubbed signatures extracted in memory from those sources,
    keyed by ``(project_key, signature_hash)``. ``sample`` is NULL by default and populated only when
    ``[runtime] keep_samples = true``. Rows are pruned by ``[retention] runtime_signature_days`` (default 30)
    based on ``last_seen_at``.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS runtime_sources (
               source_id INTEGER PRIMARY KEY AUTOINCREMENT,
               project_key TEXT NOT NULL REFERENCES projects(project_key) ON DELETE CASCADE,
               kind TEXT NOT NULL CHECK (kind IN ('command', 'file', 'docker')),
               spec_json TEXT NOT NULL,
               display_spec TEXT NOT NULL,
               created_at TEXT NOT NULL DEFAULT (datetime('now')),
               last_pulled_at TEXT,
               last_error TEXT,
               UNIQUE(project_key, kind, spec_json)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_runtime_sources_project
           ON runtime_sources(project_key)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS runtime_signatures (
               signature_id INTEGER PRIMARY KEY AUTOINCREMENT,
               project_key TEXT NOT NULL REFERENCES projects(project_key) ON DELETE CASCADE,
               source_id INTEGER REFERENCES runtime_sources(source_id) ON DELETE SET NULL,
               signature_hash TEXT NOT NULL,
               template TEXT NOT NULL,
               level TEXT NOT NULL DEFAULT 'ERROR',
               count INTEGER NOT NULL DEFAULT 1,
               first_seen_at TEXT NOT NULL,
               last_seen_at TEXT NOT NULL,
               mapped_location TEXT,
               sample TEXT,
               UNIQUE(project_key, signature_hash)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_runtime_signatures_project
           ON runtime_signatures(project_key, last_seen_at)"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_runtime_signatures_last_seen
           ON runtime_signatures(last_seen_at)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_033_runtime_watches_and_exposure(conn: sqlite3.Connection,
                                                _migration_fault_hook: Any | None = None) -> None:
    """Migration 33: the after-deploy runtime watch and the per-project model exposure (ADR 0016 §3).

    ``runtime_watches`` is one row per (finding, signature) whose fix was delivered: it records when the fix's commit
    reached the default branch (``merged_at``, ``merged_commit``), the last pull that considered it
    (``last_pull_at``), the last pull in which the signature was still seen (``last_present_at``) and when the
    signature was declared gone (``gone_at``). It is informational evidence only: nothing here closes or reopens a
    finding. The row is keyed by ``signature_id`` with ``ON DELETE CASCADE``, so pruning a signature prunes its
    watches, and it is pruned by ``[retention] runtime_signature_days`` on ``updated_at`` as well.

    ``projects.runtime_exposure`` is the per-project model exposure (``none`` by default, ``local`` or ``all``),
    changed only from a human terminal (``agimaestro runtime exposure``). A database migrated before this column
    existed reads ``none``: no dispatch carries a template.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS runtime_watches (
               watch_id INTEGER PRIMARY KEY AUTOINCREMENT,
               project_key TEXT NOT NULL REFERENCES projects(project_key) ON DELETE CASCADE,
               finding_id TEXT NOT NULL REFERENCES findings(finding_id) ON DELETE CASCADE,
               signature_id INTEGER NOT NULL REFERENCES runtime_signatures(signature_id) ON DELETE CASCADE,
               signature_hash TEXT NOT NULL,
               merged_at TEXT,
               merged_commit TEXT,
               last_pull_at TEXT,
               last_present_at TEXT,
               gone_at TEXT,
               created_at TEXT NOT NULL DEFAULT (datetime('now')),
               updated_at TEXT NOT NULL DEFAULT (datetime('now')),
               UNIQUE(finding_id, signature_id)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_runtime_watches_project
           ON runtime_watches(project_key, gone_at)"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_runtime_watches_updated
           ON runtime_watches(updated_at)"""
    )
    _ensure_column(conn, "projects", "runtime_exposure", "TEXT NOT NULL DEFAULT 'none'")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_034_embedding_matching(conn: sqlite3.Connection,
                                      _migration_fault_hook: Any | None = None) -> None:
    """Migration 34: embedding-based matching (ADR 0016 §4).

    ``findings.merge_method`` records how a merge matched (``family``, ``similarity`` or ``fingerprint_drift``), so
    every report that shows the merge can say which method decided it. ``findings.merged_sources_json`` keeps every
    source the merge joined, with the fields an unmerge restores, and ``findings.merged_into_finding_id`` marks a
    finding that was merged away: it is archived, it is never matched by its fingerprint again, and it is left out of
    the run's listings.

    ``finding_aliases`` maps a fingerprint to the finding it now belongs to, so a later run that produces a drifted
    or a merged-away fingerprint matches the finding instead of creating a new one. ``finding_merge_splits`` records
    the pairs a human split with ``agimaestro findings unmerge``: they are never merged again.

    ``embedding_cache`` is keyed by ``(provider, model, text_hash)`` and stores the vector, never the text. It is
    pruned by ``[retention] record_days`` on ``created_at``.

    ``app_settings`` is the program's own key/value store for a choice that belongs to no project. The embedding
    provider choice lives there under ``embedding_provider`` (``deterministic`` or ``local``); no row means the
    question was never answered.
    """
    _ensure_column(conn, "findings", "merge_method", "TEXT")
    _ensure_column(conn, "findings", "merged_sources_json", "TEXT")
    _ensure_column(conn, "findings", "merged_into_finding_id", "TEXT")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS finding_aliases (
               project_key TEXT NOT NULL REFERENCES projects(project_key) ON DELETE CASCADE,
               alias_fingerprint TEXT NOT NULL,
               finding_id TEXT NOT NULL REFERENCES findings(finding_id) ON DELETE CASCADE,
               created_at TEXT NOT NULL DEFAULT (datetime('now')),
               PRIMARY KEY (project_key, alias_fingerprint)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_finding_aliases_finding
           ON finding_aliases(finding_id)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS finding_merge_splits (
               project_key TEXT NOT NULL REFERENCES projects(project_key) ON DELETE CASCADE,
               finding_id_a TEXT NOT NULL,
               finding_id_b TEXT NOT NULL,
               created_at TEXT NOT NULL DEFAULT (datetime('now')),
               PRIMARY KEY (project_key, finding_id_a, finding_id_b)
           )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS embedding_cache (
               provider TEXT NOT NULL,
               model TEXT NOT NULL,
               text_hash TEXT NOT NULL,
               vector_json TEXT NOT NULL,
               dimensions INTEGER NOT NULL DEFAULT 0,
               created_at TEXT NOT NULL DEFAULT (datetime('now')),
               PRIMARY KEY (provider, model, text_hash)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_embedding_cache_created
           ON embedding_cache(created_at)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS app_settings (
               setting_key TEXT PRIMARY KEY,
               setting_value TEXT NOT NULL,
               updated_at TEXT NOT NULL DEFAULT (datetime('now'))
           )"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_035_finding_origin(conn: sqlite3.Connection,
                                  _migration_fault_hook: Any | None = None) -> None:
    """Migration 35: the origin of a finding's own source (ADR 0016 §4).

    ``findings.origin`` says who created the row: ``tool`` for a hit the tool runner upserted, ``agent`` for a
    finding the audit's agent reported (and for the program's own CI finding). A merge joins sources but never
    changes the survivor's origin, so the merge pass tells a cross-source pair (this run's tool hit and this run's
    agent finding) from a drifted fingerprint (two agent findings of different runs) without reading
    ``tool_evidence_json``, which a merged agent finding holds too.

    A row written before this column that holds a tool's evidence and was never merged is the tool's own hit, so it
    is backfilled as ``tool``; a merged survivor keeps ``agent``, which is what its own source was.
    """
    _ensure_column(conn, "findings", "origin", "TEXT NOT NULL DEFAULT 'agent'")
    conn.execute(
        """UPDATE findings SET origin='tool'
           WHERE tool_evidence_json IS NOT NULL AND merged_sources_json IS NULL"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_036_learning(conn: sqlite3.Connection,
                            _migration_fault_hook: Any | None = None) -> None:
    """Migration 36: learning from decisions (ADR 0016 §5).

    ``decisions.channel`` says where a decision came from: ``terminal`` (the CLI in an interactive terminal),
    ``chat`` (a registered MCP chat client), ``advisor`` (the advisor's own short-lived token), ``policy`` (the
    auto-apply policy's own decisions) or ``unknown``. The server sets it from the calling context, never from the
    caller's arguments, and learning counts only ``terminal`` and ``chat``. A row written before this column is
    ``unknown``, which learning ignores.

    ``findings.suppression_rule_id`` names the learning rule that suppressed a finding, so the report, the SARIF
    document and ``learning undo`` can name it. ``findings.rubric_source`` records ``user`` or ``repository`` when a
    rubric added, enabled or supplied text for the finding's check: such a finding is never suppressed automatically.

    ``learning_rules`` is one pattern per ``(project, check id, exact file path, similar-finding group)``: the
    exemplar text the group is matched against, the provider and threshold that matched it, and the counters the
    rule is decided by (dismissals, distinct runs, applies). ``learning_tombstones`` records a pattern a human undid:
    the same dismissals never learn it again. Both are pruned by ``[retention] record_days``.
    """
    _ensure_column(
        conn, "decisions", "channel",
        "TEXT NOT NULL DEFAULT 'unknown' "
        "CHECK(channel IN ('terminal','chat','advisor','policy','unknown'))",
    )
    _ensure_column(conn, "findings", "suppression_rule_id", "TEXT")
    _ensure_column(conn, "findings", "rubric_source", "TEXT")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS learning_rules (
               rule_id TEXT PRIMARY KEY,
               project_key TEXT NOT NULL REFERENCES projects(project_key) ON DELETE CASCADE,
               check_id TEXT NOT NULL,
               file_path TEXT NOT NULL,
               group_id TEXT NOT NULL,
               exemplar_text TEXT NOT NULL,
               exemplar_finding_id TEXT,
               provider TEXT NOT NULL,
               model TEXT NOT NULL,
               threshold REAL NOT NULL,
               dismissals INTEGER NOT NULL DEFAULT 0,
               runs INTEGER NOT NULL DEFAULT 0,
               applies INTEGER NOT NULL DEFAULT 0,
               run_ids_json TEXT NOT NULL DEFAULT '[]',
               first_dismissed_at TEXT,
               last_dismissed_at TEXT,
               state TEXT NOT NULL DEFAULT 'ACTIVE' CHECK(state IN ('ACTIVE','UNDONE')),
               created_at TEXT NOT NULL DEFAULT (datetime('now')),
               updated_at TEXT NOT NULL DEFAULT (datetime('now')),
               UNIQUE(project_key, check_id, file_path, group_id)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_learning_rules_project
           ON learning_rules(project_key, check_id, file_path)"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_learning_rules_last_dismissed
           ON learning_rules(last_dismissed_at)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS learning_tombstones (
               tombstone_id TEXT PRIMARY KEY,
               project_key TEXT NOT NULL REFERENCES projects(project_key) ON DELETE CASCADE,
               check_id TEXT NOT NULL,
               file_path TEXT NOT NULL,
               group_id TEXT NOT NULL,
               exemplar_text TEXT NOT NULL,
               rule_id TEXT,
               reason TEXT,
               created_at TEXT NOT NULL DEFAULT (datetime('now')),
               UNIQUE(project_key, check_id, file_path, group_id)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_learning_tombstones_project
           ON learning_tombstones(project_key, check_id, file_path)"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_learning_tombstones_created
           ON learning_tombstones(created_at)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_037_runtime_contexts(conn: sqlite3.Connection,
                                    _migration_fault_hook: Any | None = None) -> None:
    """Migration 37: the runtime context of each project (ADR 0017 §1).

    ``runtime_contexts`` is one row per project: the ``mode`` (``image`` or ``compose``), the canonical
    specification (``spec_json``: the image and argv or the compose path and service, the port, the environment, the
    readiness settings and the caps), the compose path and its SHA-256, the pinned image IDs (``image_ids_json``: a
    reference to its local ``sha256:`` ID), and who approved the declaration and when.

    The row is kept while the project exists: no ``[retention]`` limit prunes it, and ``ON DELETE CASCADE`` takes it
    with its project. The program never deletes a project row itself, so the row lives as long as the project does.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS runtime_contexts (
               project_key TEXT PRIMARY KEY REFERENCES projects(project_key) ON DELETE CASCADE,
               mode TEXT NOT NULL CHECK (mode IN ('image', 'compose')),
               spec_json TEXT NOT NULL,
               compose_path TEXT,
               compose_sha256 TEXT,
               image_ids_json TEXT NOT NULL DEFAULT '{}',
               approved_by TEXT NOT NULL,
               approved_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
           )"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_038_sandbox_log_signatures(conn: sqlite3.Connection,
                                          _migration_fault_hook: Any | None = None) -> None:
    """Migration 38: the sandbox's own log signatures (ADR 0017 §1, "The application's own logs").

    ``sandbox_log_signatures`` holds the scrubbed templates the application's logs produced while it ran in the
    sandbox, keyed by ``(run_id, signature_hash)``. They are evidence for that run's findings only: they never enter
    ``runtime_signatures``, so ``runtime_seen``, the audit's focus, the after-deploy watches and the model exposure
    never read them. ``mapped_file`` and ``mapped_line`` are the frame the signature mapped to, when it mapped one.

    Rows are pruned by ``[retention] runtime_signature_days`` on ``last_seen_at``, and ``ON DELETE CASCADE`` takes
    them with their run.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS sandbox_log_signatures (
               run_id TEXT NOT NULL REFERENCES audit_runs(run_id) ON DELETE CASCADE,
               signature_hash TEXT NOT NULL,
               template TEXT NOT NULL,
               level TEXT NOT NULL DEFAULT 'ERROR',
               count INTEGER NOT NULL DEFAULT 1,
               first_seen_at TEXT NOT NULL,
               last_seen_at TEXT NOT NULL,
               mapped_file TEXT,
               mapped_line INTEGER,
               PRIMARY KEY (run_id, signature_hash)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_sandbox_log_signatures_last_seen
           ON sandbox_log_signatures(last_seen_at)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_039_benchmarks(conn: sqlite3.Connection,
                              _migration_fault_hook: Any | None = None) -> None:
    """Migration 39: the benchmark measurements and the Engine's measurement lock (ADR 0017 §3).

    ``benchmark_measurements`` keeps one row per measurement: the benchmark's ``name`` and ``metric``, the ``unit`` and
    ``direction`` it was judged in, the ``argv_sha256`` of what ran, the ``base_commit`` and ``head_commit``, the
    ``seed`` the pair order came from, the paired samples and the head's raw per-iteration samples, the medians, the
    MAD of the paired ratios, the ``budget_json``, the ``status`` and the ``reason``, and ``exclusive`` (1 when the
    host was held exclusively). ``run_id`` and ``finding_id`` are nullable: a foreground measurement belongs to no run,
    and a measurement becomes a finding's evidence only once the finding exists. Rows are pruned by
    ``[retention] record_days`` on ``created_at``, and ``ON DELETE CASCADE`` takes them with their run.

    ``engine_measurement_lock`` holds at most one row (``lock_id = 1``): the holder is a ``job`` or a ``process``, with
    the pid and process start time of a foreground command, and a lease the holder renews while it measures. Only the
    lease is a retention matter: the row is released on exit, on cancel, or by the Engine's recovery pass.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS benchmark_measurements (
               measurement_id TEXT PRIMARY KEY,
               run_id TEXT REFERENCES audit_runs(run_id) ON DELETE CASCADE,
               finding_id TEXT,
               project_key TEXT NOT NULL,
               name TEXT NOT NULL,
               metric TEXT NOT NULL,
               unit TEXT NOT NULL,
               direction TEXT NOT NULL,
               argv_sha256 TEXT NOT NULL,
               base_commit TEXT,
               head_commit TEXT NOT NULL,
               seed INTEGER,
               base_samples_json TEXT,
               head_samples_json TEXT,
               head_raw_json TEXT,
               base_median REAL,
               head_median REAL,
               ratio_median REAL,
               ratio_mad REAL,
               budget_json TEXT,
               status TEXT NOT NULL,
               reason TEXT,
               exclusive INTEGER NOT NULL DEFAULT 0,
               created_at TEXT NOT NULL DEFAULT (datetime('now'))
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_benchmark_measurements_project
           ON benchmark_measurements(project_key, created_at)"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_benchmark_measurements_created
           ON benchmark_measurements(created_at)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS engine_measurement_lock (
               lock_id INTEGER PRIMARY KEY CHECK (lock_id = 1),
               holder_kind TEXT NOT NULL CHECK (holder_kind IN ('job', 'process')),
               job_id TEXT,
               pid INTEGER,
               process_start TEXT,
               acquired_at TEXT NOT NULL,
               lease_expires_at TEXT NOT NULL
           )"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_040_program_check_runs(conn: sqlite3.Connection,
                                      _migration_fault_hook: Any | None = None) -> None:
    """Migration 40: the program's own checks in an audit, and the benchmark evidence of a finding (ADR 0017 §3, §4).

    ``program_check_runs`` records one row per program check of a run, keyed by ``(run_id, check_id)``: its status
    (``RAN``, ``SKIPPED`` or ``ERROR``), the reason it did not run, and the document the check produced. It is the
    program's counterpart of ``tool_runs``: the report's Scope section reads it, so a check that was skipped says why
    instead of leaving the reader to wonder. ``PERF-BENCH`` is the first check that writes it.

    ``findings.benchmark_evidence_json`` is the E1 evidence of a benchmark finding: the measurement's id, the
    benchmark's name, metric and unit, the base and head commits, the seed, the medians, the ratio and its MAD, the
    budget, the status and whether the host was held exclusively. It is its own column, never
    ``tool_evidence_json``: a benchmark finding is not a tool's hit, so the tool recheck and the cross-source merge
    must not read it as one.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS program_check_runs (
               run_id TEXT NOT NULL REFERENCES audit_runs(run_id),
               check_id TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('RAN','SKIPPED','ERROR')),
               reason TEXT,
               details_json TEXT NOT NULL DEFAULT '{}',
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               PRIMARY KEY (run_id, check_id)
           )"""
    )
    _ensure_column(conn, "findings", "benchmark_evidence_json", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_041_ui_evidence(conn: sqlite3.Connection,
                               _migration_fault_hook: Any | None = None) -> None:
    """Migration 41: the E1 evidence of a ``UI-RUNTIME`` finding (ADR 0017 §2, "Evidence: E1").

    ``findings.ui_evidence_json`` is the hit a UI finding was built from: the check, the kind, the signature (an axe
    rule id, a scrubbed console or page-error template, or a status code with its normalized route), the selector, the
    rule or status, the sorted pages and flows, the screenshot's path when one was kept, the verified file pointer and
    its source (``sandbox_log_frame``, or empty when the hit has none), and the fingerprint. It is its own column,
    never ``tool_evidence_json``: a UI finding is not a tool's hit, so the tool recheck and the cross-source merge must
    not read it as one.
    """
    _ensure_column(conn, "findings", "ui_evidence_json", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_042_advisor_panel(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 42: the GUI's advisor panel (ADR 0018 §4).

    ``advisor_sessions`` gains the conversation's ``kind`` (``chat`` for every row that exists, the CLI's own session,
    or ``panel`` for a conversation of the GUI's panel), its ``title`` and its ``updated_at``. A chat session keeps its
    ``started_at`` as its update time, so the record limit dates every row the same way.

    ``advisor_turns`` gains ``session_id`` (the panel conversation the turn belongs to; NULL for an ``ask`` turn) and
    ``screen_json`` (the screen the owner was on, as the panel validated it), and its status CHECK gains ``STOPPED``:
    a turn the owner stopped is a turn that ended, not a failure. SQLite cannot alter a CHECK constraint, so the table
    is rebuilt and every row is copied as it is; both of its indexes are recreated with it (dropping the table drops
    them), and ``idx_advisor_turns_session`` serves a conversation's turns.

    ``mcp_clients`` gains the ``advisor-panel`` kind, the short-lived token a panel turn gives the advisor. Its CHECK
    is rebuilt the same way, and the partial unique index on the active name is recreated with it.
    """
    _ensure_column(conn, "advisor_sessions", "kind", "TEXT NOT NULL DEFAULT 'chat' CHECK(kind IN ('chat','panel'))")
    _ensure_column(conn, "advisor_sessions", "title", "TEXT")
    _ensure_column(conn, "advisor_sessions", "updated_at", "TEXT")
    conn.execute("UPDATE advisor_sessions SET updated_at = started_at WHERE updated_at IS NULL")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_advisor_sessions_updated ON advisor_sessions(updated_at)"
    )
    conn.execute(
        """CREATE TABLE advisor_turns_panel (
            turn_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            backend TEXT NOT NULL,
            model TEXT,
            question TEXT NOT NULL,
            answer TEXT NOT NULL DEFAULT '',
            tool_calls_json TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL CHECK(status IN ('OK','FAILED','TIMEOUT','STOPPED')),
            error TEXT NOT NULL DEFAULT '',
            cost_usd REAL,
            budget_scope_id TEXT,
            quota_pool TEXT,
            input_tokens INTEGER NOT NULL DEFAULT 0,
            output_tokens INTEGER NOT NULL DEFAULT 0,
            total_tokens INTEGER NOT NULL DEFAULT 0,
            session_id TEXT,
            screen_json TEXT
        )"""
    )
    conn.execute(
        """INSERT INTO advisor_turns_panel(
               turn_id, created_at, backend, model, question, answer, tool_calls_json, status, error, cost_usd,
               budget_scope_id, quota_pool, input_tokens, output_tokens, total_tokens, session_id, screen_json)
           SELECT turn_id, created_at, backend, model, question, answer, tool_calls_json, status, error, cost_usd,
                  budget_scope_id, quota_pool, input_tokens, output_tokens, total_tokens, NULL, NULL
           FROM advisor_turns"""
    )
    conn.execute("DROP TABLE advisor_turns")
    conn.execute("ALTER TABLE advisor_turns_panel RENAME TO advisor_turns")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_advisor_turns_created ON advisor_turns(created_at)")
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_advisor_turns_budget
           ON advisor_turns(budget_scope_id, quota_pool)"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_advisor_turns_session ON advisor_turns(session_id, created_at)"
    )
    conn.execute(
        """CREATE TABLE mcp_clients_panel (
            client_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('antigravity','claude-code','codex','vibe','agy','generic',
                                              'advisor-session','advisor-panel')),
            token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_used_at TEXT,
            expires_at TEXT,
            revoked_at TEXT
        )"""
    )
    conn.execute(
        """INSERT INTO mcp_clients_panel(client_id, name, kind, token_hash, created_at, last_used_at, expires_at,
               revoked_at)
           SELECT client_id, name, kind, token_hash, created_at, last_used_at, expires_at, revoked_at
           FROM mcp_clients"""
    )
    conn.execute("DROP TABLE mcp_clients")
    conn.execute("ALTER TABLE mcp_clients_panel RENAME TO mcp_clients")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_mcp_clients_active_name ON mcp_clients(name) WHERE revoked_at IS NULL"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_043_gui_decisions(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 43: the GUI's decisions and the advisor's proposals (ADR 0018 §3, §4).

    ``decisions.channel`` gains ``gui``: a decision the owner made in the GUI, with the GUI password where the
    decision is critical. SQLite cannot alter a CHECK constraint, so the table is rebuilt and every row is copied
    with its ``decision_id``, which is what the finding page, the report and the SARIF document order decisions by.

    ``decision_proposals`` is one card the advisor proposed: the family, the canonical payload, the canonical
    preview's hash (``preview_token_basis``, which is how a card whose state moved is detected), the rationale, the
    panel conversation it was proposed in (NULL for any other client) and its status. It expires twenty-four hours
    after it was made, and ``[retention] record_days`` prunes it.

    ``advisor_turns.error_code`` is the code the GUI localizes a failed turn with (``stopped``, ``timeout``,
    ``cli_missing``, ``budget`` or ``failed``), beside the server's English ``error`` text. A row written before the
    column is NULL, which the panel reads as "no code".
    """
    _ensure_column(conn, "advisor_turns", "error_code", "TEXT")
    conn.execute(
        """CREATE TABLE decisions_gui (
            decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id TEXT NOT NULL REFERENCES findings(finding_id),
            run_id TEXT,
            decision TEXT NOT NULL CHECK(decision IN ('APPLY','DEFER','DISMISS','SKIP')),
            note TEXT,
            actor TEXT NOT NULL DEFAULT 'user',
            superseded INTEGER NOT NULL DEFAULT 0 CHECK(superseded IN (0,1)),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            channel TEXT NOT NULL DEFAULT 'unknown'
                CHECK(channel IN ('terminal','chat','gui','advisor','policy','unknown'))
        )"""
    )
    conn.execute(
        """INSERT INTO decisions_gui(
               decision_id, finding_id, run_id, decision, note, actor, superseded, created_at, channel)
           SELECT decision_id, finding_id, run_id, decision, note, actor, superseded, created_at, channel
           FROM decisions"""
    )
    conn.execute("DROP TABLE decisions")
    conn.execute("ALTER TABLE decisions_gui RENAME TO decisions")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS decision_proposals (
               proposal_id TEXT PRIMARY KEY,
               created_at TEXT NOT NULL,
               expires_at TEXT NOT NULL,
               family TEXT NOT NULL,
               payload_json TEXT NOT NULL,
               preview_token_basis TEXT NOT NULL,
               rationale TEXT NOT NULL,
               session_id TEXT,
               status TEXT NOT NULL DEFAULT 'pending'
                   CHECK(status IN ('pending','confirmed','dismissed','expired'))
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_decision_proposals_session
           ON decision_proposals(session_id, created_at)"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_decision_proposals_created ON decision_proposals(created_at)"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_044_alert_dismissals(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 44: the alerts the owner dismissed (ADR 0018 §2).

    ``alert_dismissals`` is one row per alert id the owner dismissed in the GUI, with the moment it happened. The
    alert itself is never stored: ``alerts.collect`` builds the document from the program's own records on every
    read, so an alert whose facts change gets a new id and shows again, and a dismissal only hides the id it names.
    A row is small (an id and a time) and is kept until the owner restores the alert.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS alert_dismissals (
               alert_id TEXT PRIMARY KEY,
               dismissed_at TEXT NOT NULL
           )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_alert_dismissals_dismissed ON alert_dismissals(dismissed_at)"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_045_advisor_permission_requests(
    conn: sqlite3.Connection, _migration_fault_hook: Any | None = None
) -> None:
    """Migration 45: the advisor's permission cards (ADR 0019 §3.3).

    One row per request the CLI's permission tool made during a panel turn: the turn and its conversation, the tool
    the CLI wants, the input as the CLI sent it, the summary the card shows, the nonce the answer must carry, the
    status (``waiting``, ``allowed``, ``denied`` or ``expired``), the scope once the owner allowed it for the rest of
    the turn, who answered and when, and the moment the request expires (ten minutes after it was made; migration 47
    makes that `[advisor] card_expiry`, `never` by default). The row is the whole record: the tool polls it for the
    owner's answer, and the panel reads it for the card.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS advisor_permission_requests (
               request_id TEXT PRIMARY KEY,
               turn_id TEXT NOT NULL,
               session_id TEXT NOT NULL,
               tool_name TEXT NOT NULL,
               input_json TEXT NOT NULL,
               summary TEXT NOT NULL,
               nonce TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('waiting','allowed','denied','expired')),
               scope TEXT CHECK(scope IN ('once','turn')),
               answered_by TEXT,
               created_at TEXT NOT NULL,
               answered_at TEXT,
               expires_at TEXT NOT NULL
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_advisor_permission_requests_turn
           ON advisor_permission_requests(turn_id, status)"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_advisor_permission_requests_status
           ON advisor_permission_requests(status, created_at)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_046_advisor_panel_card_kind(
    conn: sqlite3.Connection, _migration_fault_hook: Any | None = None
) -> None:
    """Migration 46: ``mcp_clients`` gains the ``advisor-panel-cards`` kind (ADR 0019 §3.3).

    The short-lived token one card-enabled acting panel turn gives the advisor: the panel's allow-list plus the CLI's
    permission tool, and the only kind that may call it. SQLite cannot alter a CHECK constraint, so the table is
    rebuilt and its rows are copied as they are; the partial unique index on the active name is recreated with it
    (dropping the table drops the index).
    """
    conn.execute(
        """CREATE TABLE mcp_clients_card_kinds (
            client_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('antigravity','claude-code','codex','vibe','agy','generic',
                                              'advisor-session','advisor-panel','advisor-panel-cards')),
            token_hash TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_used_at TEXT,
            expires_at TEXT,
            revoked_at TEXT
        )"""
    )
    conn.execute(
        """INSERT INTO mcp_clients_card_kinds(client_id, name, kind, token_hash, created_at, last_used_at,
               expires_at, revoked_at)
           SELECT client_id, name, kind, token_hash, created_at, last_used_at, expires_at, revoked_at
           FROM mcp_clients"""
    )
    conn.execute("DROP TABLE mcp_clients")
    conn.execute("ALTER TABLE mcp_clients_card_kinds RENAME TO mcp_clients")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS ux_mcp_clients_active_name ON mcp_clients(name) WHERE revoked_at IS NULL"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_047_waiting_cards(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 47: cards that wait for the owner, and the continuation turn an approval starts (ADR 0020 §3-§5).

    ``advisor_permission_requests`` gains:

    - ``turn_ended_at``: when the card's turn ended, ``NULL`` while it runs. A waiting card of an ended turn is the
      one the owner may still allow, and allowing it starts a continuation turn;
    - ``wait_started_at`` and ``wait_ended_at``: the short wait the permission tool spent on the card, which the
      turn's deadline grows by;
    - ``continuation_turn_id``: the turn an approval started, and ``consumed_at``: when that turn used it, so the
      approval allows exactly one matching request once;
    - ``locked_reason``: why Auto asked (ADR 0020 §2), which the card shows.

    ``advisor_turns`` gains ``continuation_of``: the card a continuation turn was started for, so the panel can show
    the turn as one. Every existing row keeps its values, and a card that was waiting when this migration ran has no
    ``turn_ended_at``: the Engine's start marks it, exactly as it marks a card of a turn that ends.

    ``advisor_turn_context`` is the mode, the workspace and the card expiry one panel turn runs with, written when the
    turn starts and removed when it ends: the CLI's permission tool runs in another process, and it decides what Auto
    asks for from the turn's own values, never from a configuration that may have changed while the turn runs.
    """
    _ensure_column(conn, "advisor_permission_requests", "turn_ended_at", "TEXT")
    _ensure_column(conn, "advisor_permission_requests", "wait_started_at", "TEXT")
    _ensure_column(conn, "advisor_permission_requests", "wait_ended_at", "TEXT")
    _ensure_column(conn, "advisor_permission_requests", "continuation_turn_id", "TEXT")
    _ensure_column(conn, "advisor_permission_requests", "consumed_at", "TEXT")
    _ensure_column(conn, "advisor_permission_requests", "locked_reason", "TEXT")
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_advisor_permission_requests_ended
           ON advisor_permission_requests(status, turn_ended_at)"""
    )
    _ensure_column(conn, "advisor_turns", "continuation_of", "TEXT")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS advisor_turn_context (
               turn_id TEXT PRIMARY KEY,
               session_id TEXT NOT NULL,
               permission_mode TEXT NOT NULL,
               workspace_json TEXT NOT NULL DEFAULT '[]',
               card_expiry TEXT NOT NULL DEFAULT 'never',
               created_at TEXT NOT NULL
           )"""
    )


def _migration_048_report_publications(
    conn: sqlite3.Connection, _migration_fault_hook: Any | None = None
) -> None:
    """Migration 48: publishing a run's report into the audited repository (ADR 0020 §6).

    ``projects`` gains the three settings the option needs: ``report_publish`` (``off`` by default, because a report
    can carry sensitive information), ``report_publish_path`` (the folder inside the repository, a relative POSIX
    path) and ``report_publish_branch`` (the branch the reports live on, separate from the owner's work by default).

    ``report_publications`` is one row per run that finished while the setting was on: the run, its project, the
    folder and branch it was queued for, the state (``pending``, ``published`` or ``parked``), the commit that
    published it, the Engine job that owns it and the reason a park recorded. The row is what makes an already
    published run skipped, and what the run screen reads to say published or parked.
    """
    _ensure_column(
        conn,
        "projects",
        "report_publish",
        "TEXT NOT NULL DEFAULT 'off' CHECK(report_publish IN ('off','on'))",
    )
    _ensure_column(
        conn, "projects", "report_publish_path", "TEXT NOT NULL DEFAULT 'reports/agi-maestro'"
    )
    _ensure_column(
        conn, "projects", "report_publish_branch", "TEXT NOT NULL DEFAULT 'agi-maestro-reports'"
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS report_publications (
               run_id TEXT PRIMARY KEY,
               project_key TEXT NOT NULL,
               status TEXT NOT NULL CHECK(status IN ('pending','published','parked')),
               path TEXT NOT NULL,
               branch TEXT NOT NULL,
               commit_sha TEXT,
               job_id TEXT,
               error TEXT,
               attempts INTEGER NOT NULL DEFAULT 0,
               created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               published_at TEXT
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_report_publications_project
           ON report_publications(project_key, status)"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_049_remote_embeddings(
    conn: sqlite3.Connection, _migration_fault_hook: Any | None = None
) -> None:
    """Migration 49: the optional remote embedding provider (ADR 0021).

    ``projects.embeddings_remote`` is the per-project switch of ADR 0021 §3: ``allowed`` (the default, so a project
    that never answered keeps sending the redacted text the owner consented to) or ``never`` (the project sends
    nothing and uses the local model, else the deterministic method).

    ``embedding_remote_usage`` counts one provider's requests and failures per UTC day, which is the daily limit of
    ADR 0021 §5 and the record the alert names its cause from. ``embedding_interchangeability`` is the measured
    exception of ADR 0021 §4: the two providers, their models, the smallest cosine of the calibration set and whether
    every pair reached 0.99. It is a measurement, never an assumption, and the backup reads it.
    """
    _ensure_column(
        conn,
        "projects",
        "embeddings_remote",
        "TEXT NOT NULL DEFAULT 'allowed' CHECK(embeddings_remote IN ('allowed','never'))",
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS embedding_remote_usage (
               provider TEXT NOT NULL,
               day TEXT NOT NULL,
               requests INTEGER NOT NULL DEFAULT 0,
               failures INTEGER NOT NULL DEFAULT 0,
               last_error TEXT,
               last_failure_at TEXT,
               updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               PRIMARY KEY (provider, day)
           )"""
    )
    conn.execute(
        """CREATE INDEX IF NOT EXISTS idx_embedding_remote_usage_day
           ON embedding_remote_usage(day)"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS embedding_interchangeability (
               provider_a TEXT NOT NULL,
               model_a TEXT NOT NULL,
               provider_b TEXT NOT NULL,
               model_b TEXT NOT NULL,
               min_cosine REAL NOT NULL,
               samples INTEGER NOT NULL DEFAULT 0,
               interchangeable INTEGER NOT NULL CHECK(interchangeable IN (0,1)),
               measured_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
               PRIMARY KEY (provider_a, model_a, provider_b, model_b)
           )"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_050_cli_updates(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 50: the agent CLI updates the Engine noticed (ADR 0016 §2).

    One row per backend. ``version`` and ``checked_at`` are the version the last check read and when it read it, so
    the ``agents`` document can say when a CLI was last checked. ``old_version``, ``new_version`` and ``noticed_at``
    are the newest change the check saw: the version it replaced, the version it brought and the moment it was
    noticed. ``check_job_id``, ``check_status``, ``checked_models`` and ``detail`` are what the smoke check of the
    routing table's models answered (``model_check``), so the ``cli_updated`` alert can say whether the models still
    work. The row is the record the alert and the document read; nothing else is stored.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS cli_updates (
               backend TEXT PRIMARY KEY,
               version TEXT,
               checked_at TEXT NOT NULL,
               old_version TEXT,
               new_version TEXT,
               noticed_at TEXT,
               check_job_id TEXT,
               check_status TEXT,
               checked_models INTEGER NOT NULL DEFAULT 0,
               detail TEXT
           )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_cli_updates_noticed ON cli_updates(noticed_at)"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_051_model_list_watch(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 51: the backends' model lists, watched by the periodic check (ADR 0016 §2).

    ``cli_updates`` gains two moments per backend: ``models_checked_at`` is when its model list was last read (the
    record of the last model-list check, whether or not it found a difference), and ``models_changed_at`` is when a
    difference was last noticed. Neither column changes what the version columns hold, and a row written before this
    migration keeps them NULL: no model list has been read for it yet.

    ``model_list_changes`` is one row per difference the check found: the backend, the models it added and removed
    (JSON arrays of qualified refs), when it noticed them, and what it did about them — ``action`` is
    ``ACTIVATED`` (a new table without the removed models is active), ``PROPOSAL_WAITING`` (a proposal waits for the
    owner), ``PROPOSAL_FAILED`` (the proposal could not be made, ``detail`` says why) or ``NO_TABLE_CHANGE`` (no
    removed model was in the ACTIVE routing table). ``table_version_id`` names the routing table the action produced,
    so the ``models_changed`` alert and a later restore both read one row.
    """
    _ensure_column(conn, "cli_updates", "models_checked_at", "TEXT")
    _ensure_column(conn, "cli_updates", "models_changed_at", "TEXT")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_list_changes (
               change_id TEXT PRIMARY KEY,
               backend TEXT NOT NULL,
               added_json TEXT NOT NULL DEFAULT '[]',
               removed_json TEXT NOT NULL DEFAULT '[]',
               noticed_at TEXT NOT NULL,
               action TEXT NOT NULL DEFAULT 'NO_TABLE_CHANGE',
               table_version_id TEXT,
               detail TEXT
           )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_list_changes_noticed ON model_list_changes(noticed_at)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_list_changes_backend ON model_list_changes(backend, noticed_at)"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_052_model_identities(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 52: the exact attested model id behind each ref (ADR 0024 §1).

    A ref such as ``claude:opus`` is only an alias for the exact model id the backend answers with. This table records
    every ``(ref, model_id)`` pair observed on successful attested dispatches, with ``first_seen`` and ``last_seen``
    timestamps, and seeds itself from existing ``model_dispatches`` rows so an upgraded installation knows its ids at
    once.
    """
    from agi_maestro import model_identity

    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_identities (
               ref TEXT NOT NULL,
               model_id TEXT NOT NULL,
               first_seen TEXT NOT NULL,
               last_seen TEXT NOT NULL,
               PRIMARY KEY (ref, model_id)
           )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_identities_ref_last ON model_identities(ref, last_seen)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_identities_first ON model_identities(first_seen)"
    )
    model_identity.seed_from_dispatches(conn)
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_053_model_reviews(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 53: the advisor's routing-table reviews (ADR 0024 §1-§3)."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS model_reviews (
               review_id TEXT PRIMARY KEY,
               created_at TEXT,
               status TEXT,
               reasons_json TEXT,
               facts_json TEXT,
               state_json TEXT,
               plan_json TEXT,
               dropped_json TEXT,
               notes TEXT,
               turn_id TEXT,
               backend TEXT,
               model TEXT,
               error TEXT
           )"""
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_model_reviews_status_created ON model_reviews(status, created_at)"
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_054_primary_pass_attestation(
    conn: sqlite3.Connection, _migration_fault_hook: Any | None = None
) -> None:
    """Migration 54: what a finished primary pass attested, kept with the pass (ADR 0015 §3, ADR 0011 §3).

    ``audit_primary_passes.attestation_status`` and ``conversation_id`` are the attestation level and the agent
    conversation of the model that ran the pass. A run resumed after all its passes finished has no new dispatch to
    read them from, and the independence check needs the attestation of every model that authored the run's
    candidates, not only of the one ``audit_runs.primary_model`` names. A row written before this migration has NULL
    in both and behaves as before: the run's own columns are the only source.
    """
    _ensure_column(conn, "audit_primary_passes", "attestation_status", "TEXT")
    _ensure_column(conn, "audit_primary_passes", "conversation_id", "TEXT")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_055_unreadable_index_reports(
    conn: sqlite3.Connection, _migration_fault_hook: Any | None = None
) -> None:
    """Migration 55: a read of the published index that found nothing can be stored (ADR 0024 §1).

    The program's own read stores ``NO_PUBLISHED_INDEX`` when the site answers nothing readable. The table's CHECK did
    not know that value, so the insert raised, the report never existed and the ``published_index_unreadable`` alert
    had nothing to read. SQLite cannot change a CHECK in place, so the table is rebuilt with every row kept.
    """
    if "NO_PUBLISHED_INDEX" not in _table_sql(conn, "model_evidence_reports"):
        conn.execute(
            """CREATE TABLE model_evidence_reports_v55_new (
                report_id TEXT PRIMARY KEY,
                backend TEXT NOT NULL,
                researcher_model TEXT NOT NULL,
                catalog_snapshot_id TEXT,
                target_lines_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL CHECK(status IN (
                    'COMPLETED','NO_PUBLISHED_INDEX','NO_VERIFIED_SCORES','NO_WEB_EVIDENCE','INVALID_OUTPUT',
                    'ERROR','ATTESTATION_FAILED')),
                scores_json TEXT NOT NULL DEFAULT '[]',
                rejected_json TEXT NOT NULL DEFAULT '[]',
                web_tool_calls INTEGER NOT NULL DEFAULT 0,
                issues_json TEXT NOT NULL DEFAULT '[]',
                conversation_id TEXT,
                attestation_status TEXT,
                error TEXT,
                created_at TEXT NOT NULL
            )"""
        )
        _verify_and_copy_table_rebuild(conn, "model_evidence_reports", "model_evidence_reports_v55_new")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_model_evidence_reports_backend "
            "ON model_evidence_reports(backend, created_at)"
        )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


def _migration_056_upkeep_actions(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 56: the journal of what the program did for its own upkeep (ADR 0025 §6).

    One row per repair, tuned setting, model-table change, update and return to an old value: what it was about, who
    decided it, why, the state before and after, how to undo it, and what was measured afterwards.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS upkeep_actions (
            action_id TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            code TEXT NOT NULL,
            subject TEXT,
            project_key TEXT,
            decided_by TEXT NOT NULL,
            status TEXT NOT NULL,
            reason TEXT,
            error TEXT,
            before_json TEXT,
            after_json TEXT,
            undo_json TEXT,
            metric_json TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_upkeep_actions_code ON upkeep_actions(code, subject)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_upkeep_actions_created ON upkeep_actions(created_at)")
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


# Ordered schema migrations (ADR 0005). PRAGMA user_version holds the number of the last one applied.
def _migration_057_pool_measurements(conn: sqlite3.Connection, _migration_fault_hook: Any | None = None) -> None:
    """Migration 57: what a quota pool holds, measured from the CLI's own records (ADR 0026 §3).

    One row per instance of a pool's window (``reset_at`` names it): the share of the window that was used, and the
    tokens, calls and sessions this computer spent in it. ``pool_history`` writes the rows and ``quota_capacity``
    reads them.
    """
    conn.execute(
        """CREATE TABLE IF NOT EXISTS pool_measurements (
               backend TEXT NOT NULL,
               pool TEXT NOT NULL,
               window TEXT NOT NULL,
               reset_at TEXT NOT NULL,
               percent_used REAL NOT NULL CHECK(percent_used > 0.0 AND percent_used <= 100.0),
               tokens INTEGER NOT NULL,
               calls INTEGER NOT NULL DEFAULT 0,
               sessions INTEGER NOT NULL DEFAULT 0,
               measured_at TEXT NOT NULL,
               PRIMARY KEY (pool, window, reset_at)
           )"""
    )
    if _migration_fault_hook is not None:
        _migration_fault_hook(conn, "before_commit")


MIGRATIONS: tuple[tuple[int, str, Any], ...] = (    (1, "v1 schema (Antigravity Auditor)", _migration_001_v1_schema),
    (2, "discovery snapshots", _migration_002_discovery_snapshots),
    (3, "no host: the installation's routing table", _migration_003_no_host_routing_tables),
    (4, "independence levels", _migration_004_independence_levels),
    (5, "project allow_reserve_models", _migration_005_project_allow_reserve_models),
    (6, "project test isolation and image", _migration_006_project_test_isolation),
    (7, "repair loop records and fix mode", _migration_007_repair_loop),
    (8, "cross-family diff review", _migration_008_diff_review),
    (9, "escalation to the advisor's backend", _migration_009_escalation),
    (10, "registered MCP clients and their token hashes", _migration_010_mcp_clients),
    (11, "vibe and agy MCP client kinds", _migration_011_mcp_client_kinds),
    (12, "advisor turns", _migration_012_advisor_turns),
    (13, "advisor chat sessions", _migration_013_advisor_sessions),
    (14, "audit check ids, subcategories and the run's profile", _migration_014_audit_checks_and_profiles),
    (15, "the evidence class of a finding", _migration_015_evidence_classes),
    (16, "the resolved profile of a run and the project's default profile", _migration_016_resolved_profile),
    (17, "the diff scope and the time budget of a run", _migration_017_diff_scope_and_budget),
    (18, "the deterministic tool runs of a run and the tool evidence of a finding", _migration_018_tool_runs),
    (19, "tool findings become applicable: the tool verifies their fix", _migration_019_tool_findings_are_applicable),
    (20, "the advisory path: origin, exported issue and the noise cap", _migration_020_advisories),
    (21, "the E3 repro evidence of a finding", _migration_021_e3_repro),
    (22, "the approved repository rubric file of a project", _migration_022_repo_rubric_hash),
    (23, "the per-category part of a measurement", _migration_023_benchmark_categories),
    (24, "the approved repository suppression files of a project", _migration_024_repo_suppression_hash),
    (25, "the Engine's job queue", _migration_025_engine_jobs),
    (26, "each primary pass of a run, and the Engine job that owns it", _migration_026_audit_primary_passes),
    (27, "the Engine's schedules", _migration_027_engine_schedules),
    (28, "the notification outbox's severity, event and channel states", _migration_028_notification_channels),
    (29, "the per-job budget's scope and quota pool", _migration_029_budget_scope),
    (30, "the execution's Engine job, one active execution per project, the pending repro", _migration_030_execution_resume),
    (31, "the usage dashboard: a dispatch's project and the quota samples", _migration_031_usage_dashboard),
    (32, "runtime signal sources and scrubbed signatures", _migration_032_runtime_signals),
    (33, "the after-deploy runtime watch and the per-project model exposure",
     _migration_033_runtime_watches_and_exposure),
    (34, "embedding-based matching: merges, aliases, splits and the vector cache",
     _migration_034_embedding_matching),
    (35, "the origin of a finding's own source", _migration_035_finding_origin),
    (36, "learning from decisions: the channel, the rules and their tombstones", _migration_036_learning),
    (37, "the runtime context of each project: the declaration and its pins", _migration_037_runtime_contexts),
    (38, "the sandbox's own log signatures, keyed by run", _migration_038_sandbox_log_signatures),
    (39, "the benchmark measurements and the Engine's measurement lock", _migration_039_benchmarks),
    (40, "the program's own checks in a run and the benchmark evidence of a finding",
     _migration_040_program_check_runs),
    (41, "the UI evidence of a UI-RUNTIME finding", _migration_041_ui_evidence),
    (42, "the GUI's advisor panel: conversations, their turns and the panel's client kind",
     _migration_042_advisor_panel),
    (43, "the GUI's decisions: the gui channel and the advisor's proposals", _migration_043_gui_decisions),
    (44, "the alerts the owner dismissed", _migration_044_alert_dismissals),
    (45, "the advisor's permission cards", _migration_045_advisor_permission_requests),
    (46, "the card-enabled acting panel turn's MCP client kind", _migration_046_advisor_panel_card_kind),
    (47, "cards that wait for the owner, and the continuation turn an approval starts", _migration_047_waiting_cards),
    (48, "publishing a run's report into the audited repository", _migration_048_report_publications),
    (49, "the optional remote embedding provider: the project switch, its usage and its interchangeability",
     _migration_049_remote_embeddings),
    (50, "the agent CLI updates the Engine noticed", _migration_050_cli_updates),
    (51, "the model lists the periodic check watches", _migration_051_model_list_watch),
    (52, "the exact model ids behind each ref", _migration_052_model_identities),
    (53, "the advisor's routing-table reviews", _migration_053_model_reviews),
    (54, "the attestation and conversation of each finished primary pass", _migration_054_primary_pass_attestation),
    (55, "a published index that could not be read", _migration_055_unreadable_index_reports),
    (56, "the journal of the program's own upkeep", _migration_056_upkeep_actions),
    (57, "what a quota pool holds, from the CLI's own records", _migration_057_pool_measurements),
)
SCHEMA_VERSION = MIGRATIONS[-1][0]


class DatabaseTooNewError(RuntimeError):
    """The database was written by a newer version of the program; it is never opened or rewritten."""


class NotADatabaseError(RuntimeError):
    """The file exists but is not an SQLite database."""


def schema_version(db_path: Path) -> int:
    """PRAGMA user_version of an existing database (0 for a v1 or an empty database)."""
    conn = sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True)
    try:
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    except sqlite3.DatabaseError as exc:
        raise NotADatabaseError(f"{db_path} is not an SQLite database ({exc}).") from exc
    finally:
        conn.close()


def _has_user_tables(db_path: Path) -> bool:
    conn = sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True)
    try:
        return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 1"
                            ).fetchone() is not None
    finally:
        conn.close()


def _pre_migration_backup(db_path: Path, from_version: int, backup_dir: Path | None = None) -> Path:
    """A checked online copy of the database before migrating it; nothing is written to the database itself. It goes
    to the data directory's backups/ (ADR 0005), also when the database lives elsewhere (AGI_MAESTRO_DB)."""
    from agi_maestro import paths

    target_dir = backup_dir or paths.backups_dir(paths.app_home())
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    backup_path = target_dir / f"pre-migration-{from_version}-{stamp}.db"
    src = sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True)
    try:
        dst = sqlite3.connect(backup_path)
        try:
            src.backup(dst)
            result = dst.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            dst.close()
    finally:
        src.close()
    if result != "ok":
        raise RuntimeError(f"The pre-migration backup {backup_path} failed its integrity check: {result}")
    return backup_path


def initialize(db_path: Path, *, _migration_fault_hook: Any | None = None, backup: bool = True,
               backup_dir: Path | None = None) -> dict[str, Any]:
    """Bring the database to SCHEMA_VERSION (ADR 0005).

    - A database newer than this program is refused (DatabaseTooNewError) and left untouched.
    - A current database is left alone: nothing runs on every start any more.
    - Pending migrations run in order, each in its own transaction (foreign keys off, BEGIN IMMEDIATE, foreign key
      check before COMMIT, user_version set inside the transaction). An existing database with tables is copied to
      backups/pre-migration-<version>-<timestamp>.db and the copy is checked first.

    SQLite note: PRAGMA foreign_keys is a no-op inside a transaction, so it is switched off before BEGIN and restored
    in `finally`.
    """
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    exists = db_path.is_file() and db_path.stat().st_size > 0
    current = schema_version(db_path) if exists else 0
    if current > SCHEMA_VERSION:
        raise DatabaseTooNewError(
            f"{db_path} has schema version {current}; this program supports up to {SCHEMA_VERSION}. Use a newer AGI "
            "Maestro; the database was not changed.")
    pending = [m for m in MIGRATIONS if m[0] > current]
    out: dict[str, Any] = {"from_version": current, "to_version": SCHEMA_VERSION, "applied": [], "backup": None}
    if not pending:
        return out
    if exists and backup and _has_user_tables(db_path):
        out["backup"] = str(_pre_migration_backup(db_path, current, backup_dir))
    for version, name, migrate in pending:
        conn = connect(db_path)
        try:
            conn.isolation_level = None
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.execute("BEGIN IMMEDIATE")
            # Another process may have migrated while this one waited for the write lock: re-read under the lock.
            if int(conn.execute("PRAGMA user_version").fetchone()[0]) >= version:
                conn.execute("ROLLBACK")
                continue
            migrate(conn, _migration_fault_hook)
            fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_violations:
                raise RuntimeError(
                    f"Database migration {version} aborted due to foreign_key_check violations: "
                    f"{[dict(r) for r in fk_violations]}"
                )
            conn.execute(f"PRAGMA user_version = {int(version)}")
            conn.execute("COMMIT")
            out["applied"].append({"version": version, "name": name})
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            try:
                conn.execute("PRAGMA foreign_keys=ON")
            except sqlite3.Error:
                pass
            conn.close()
    return out


def _sidecar_paths(db_path: Path) -> tuple[Path, Path]:
    """The write-ahead log and shared-memory files SQLite keeps next to a database."""
    return Path(f"{db_path}-wal"), Path(f"{db_path}-shm")


def _remove_sidecars(db_path: Path) -> None:
    """Remove a database's ``-wal`` and ``-shm`` files, if they are there; nothing else is touched."""
    for sidecar in _sidecar_paths(Path(db_path)):
        try:
            sidecar.unlink(missing_ok=True)
        except OSError:
            pass


# Windows' own code for a rename across volumes; POSIX reports the same situation as ``errno.EXDEV``.
_ERROR_NOT_SAME_DEVICE = 17


def _move_file(source: Path, destination: Path) -> None:
    """Move one file, falling back to a copy and a delete when the two paths are on different volumes.

    ``os.replace`` is one atomic rename, but it cannot cross a file system boundary: ``AGI_MAESTRO_DB`` may name a
    database on another volume than ``app_home/backups/`` (or a mount point), and there the rename fails with
    ``EXDEV`` on POSIX and ``ERROR_NOT_SAME_DEVICE`` on Windows. The fallback copies the bytes and then deletes the
    source; a copy or a delete that fails removes the copy again, so either the move happened or nothing changed.
    """
    source, destination = Path(source), Path(destination)
    try:
        os.replace(source, destination)
        return
    except OSError as exc:
        if exc.errno != errno.EXDEV and getattr(exc, "winerror", None) != _ERROR_NOT_SAME_DEVICE:
            raise
    try:
        shutil.copy2(source, destination)
        source.unlink()
    except OSError:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _move_files_back(moved: list[tuple[Path, Path]]) -> bool:
    """Put the files :func:`_move_file` moved aside back where they were; True when all of them are back.

    The list is ``(original, moved aside to)`` in the order the moves happened, so the undo runs in reverse.
    """
    back = True
    for original, aside in reversed(moved):
        try:
            _move_file(aside, original)
        except OSError:
            back = False
    return back


def _make_self_contained(db_path: Path) -> None:
    """Fold a database's write-ahead log back into the file and drop the sidecars, so it is one file again.

    :func:`initialize` opens the database through :func:`connect`, which switches it to WAL: a file moved with
    ``os.replace`` would leave the log behind, and every row the migrations committed inside it with it. The
    checkpoint empties the log and ``journal_mode=DELETE`` removes it (and the ``-shm``) again.
    """
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("PRAGMA journal_mode=DELETE")
    finally:
        conn.close()
    _remove_sidecars(Path(db_path))


def _copy_file_through_sqlite(source: Path, destination: Path) -> None:
    """Copy one database file into another through SQLite, and make the copy one self-contained file.

    Used where the destination cannot be opened as a database any more (the damaged file a restore replaces), so the
    copy is built beside it — ``<destination>.restoring`` — and renamed over it in one step. A staging file from an
    earlier attempt is removed first: a half-written copy must never be what a restore picks up.
    """
    staging = Path(destination).with_name(Path(destination).name + ".restoring")
    staging.unlink(missing_ok=True)
    _remove_sidecars(staging)
    src_conn = sqlite3.connect(f"file:{Path(source).as_posix()}?mode=ro", uri=True)
    try:
        dst_conn = sqlite3.connect(staging)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
    finally:
        src_conn.close()
    _make_self_contained(staging)
    try:
        os.replace(staging, destination)
    except OSError:
        try:
            staging.unlink(missing_ok=True)
        finally:
            _remove_sidecars(staging)
        raise


def import_v1_database(source: Path, target: Path, *, replace: bool = False) -> dict[str, Any]:
    """Copy an Antigravity Auditor (v1) database into AGI Maestro and migrate the copy (ADR 0005).

    The source is opened read-only and never written. An existing target is only replaced with ``replace=True``, and
    it is backed up first. The copy is integrity-checked and *migrated* before it takes the target's place: a v1
    database that fails a migration (a ``CHECK`` constraint, a legacy value, ``foreign_key_check``) leaves the live
    database exactly as it was, instead of replacing it with a half-migrated copy — the failure that used to leave
    an installation with no working database at all. A copy that cannot be migrated is removed, sidecars included."""
    source, target = Path(source).resolve(), Path(target).resolve()
    if not source.is_file():
        raise FileNotFoundError(f"No database at {source}")
    if source == target:
        raise ValueError("The source and the target are the same file.")
    replaced_backup = None
    if target.exists():
        if not replace:
            raise FileExistsError(f"{target} exists; pass replace=True (--replace) to overwrite it after a backup.")
        replaced_backup = str(_pre_migration_backup(target, schema_version(target)))
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".importing")
    tmp.unlink(missing_ok=True)
    _remove_sidecars(tmp)
    src = sqlite3.connect(f"file:{source.as_posix()}?mode=ro", uri=True)
    try:
        try:
            version = int(src.execute("PRAGMA user_version").fetchone()[0])
            tables = {r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        except sqlite3.DatabaseError as exc:
            raise NotADatabaseError(f"{source} is not an SQLite database ({exc}).") from exc
        if not {"projects", "audit_runs", "findings"} <= tables:
            raise ValueError(f"{source} is not an Antigravity Auditor database (projects/audit_runs/findings missing).")
        if version > SCHEMA_VERSION:
            raise DatabaseTooNewError(f"{source} has schema version {version}; newer than this program.")
        dst = sqlite3.connect(tmp)
        try:
            src.backup(dst)
            integrity = dst.execute("PRAGMA integrity_check").fetchone()[0]
            dst.execute("PRAGMA journal_mode=DELETE")  # the copy is one self-contained file
        finally:
            dst.close()
    finally:
        src.close()
    if integrity != "ok":
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"The copied database failed its integrity check: {integrity}")
    # Migrate the isolated copy, never the target: nothing the migrations do can reach a database in use.
    try:
        migrated = initialize(tmp, backup=False)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        finally:
            _remove_sidecars(tmp)
        raise
    _make_self_contained(tmp)
    if target.exists():
        # Write the migrated copy *through* SQLite into the existing target: its WAL and locks are honoured (a
        # concurrent writer makes this wait or fail cleanly) and no file is ever unlinked under an open connection.
        src_copy = sqlite3.connect(tmp)
        try:
            live = sqlite3.connect(target, timeout=30)
            try:
                src_copy.backup(live)
            finally:
                live.close()
        finally:
            src_copy.close()
        tmp.unlink(missing_ok=True)
    else:
        os.replace(tmp, target)
    with connect(target) as conn:
        counts = {t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
                  for t in ("projects", "audit_runs", "findings", "decisions")}
    return {"source": str(source), "target": str(target), "source_version": version, "migration": migrated,
            "replaced_backup": replaced_backup, "counts": counts}



def record_event(
    conn: sqlite3.Connection,
    event_type: str,
    *,
    project_key: str | None = None,
    run_id: str | None = None,
    details: dict[str, Any] | None = None,
    level: str = "INFO",
    jsonl_path: Path | None = None,
    app_home: Path | None = None,
) -> dict[str, Any]:
    """Persist structured event to SQLite audit_events AND structured JSONL log."""
    payload = details or {}
    logger = StructuredAuditLogger(app_home=app_home)
    record = logger.emit(
        event_type,
        level=level,
        project_key=project_key,
        run_id=run_id,
        details=payload,
        jsonl_path=jsonl_path,
    )
    conn.execute(
        "INSERT INTO audit_events(project_key, run_id, event_type, details) VALUES(?, ?, ?, ?)",
        (project_key, run_id, event_type, json.dumps(record["details"], ensure_ascii=False, sort_keys=True)),
    )
    return record


def normalize_rel_path(file_path: str | None) -> str:
    if not file_path:
        return ""
    cleaned = file_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def compute_finding_fingerprint(project_key: str, item: dict[str, Any]) -> str:
    """Compute a stable fingerprint for deduplication across runs.

    The category is not part of the seed (ADR 0014 §7): it is the check's label, so the same defect found under two
    labels is one finding. ``legacy_finding_fingerprint`` is the old, category-bearing seed, used only to find a row
    written before this change.
    """
    raw_fp = str(item.get("fingerprint") or "").strip()
    if raw_fp and len(raw_fp) >= 8:
        normalized_fp = " ".join(raw_fp.lower().split())
        if re.match(r"^[0-9a-f]{16,64}$", normalized_fp):
            return normalized_fp[:32]
        return hashlib.sha256(f"{project_key}:{normalized_fp}".encode("utf-8")).hexdigest()[:32]

    norm_path = normalize_rel_path(item.get("file_path")).lower()
    symbol = " ".join(str(item.get("symbol") or "").strip().lower().split())
    title = " ".join(str(item.get("title") or "").strip().lower().split())
    seed = f"{project_key}|{norm_path}|{symbol}|{title}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def legacy_finding_fingerprint(project_key: str, item: dict[str, Any]) -> str:
    """The pre-ADR-0014 seed, which included the category.

    A finding stored under this fingerprint is the same finding as one whose new fingerprint matches no row: it keeps
    its stored fingerprint instead of reappearing as new. The old seed held the model's own label, which is the
    ``subcategory`` now (the ``category`` is the check's), so the subcategory is used when the item has one.
    """
    label = item.get("subcategory") or item.get("category")
    category = " ".join(str(label or "").strip().upper().split())
    norm_path = normalize_rel_path(item.get("file_path")).lower()
    symbol = " ".join(str(item.get("symbol") or "").strip().lower().split())
    title = " ".join(str(item.get("title") or "").strip().lower().split())
    seed = f"{project_key}|{category}|{norm_path}|{symbol}|{title}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def resolve_live_finding(conn: sqlite3.Connection, finding_id: str) -> Any | None:
    """The live finding an id resolves to: ``merged_into_finding_id`` is followed to the row that is not archived.

    A merge archives the row it folds away and points it at the survivor, so a fingerprint that was merged away
    belongs to the survivor. A chain (a row merged into a row that was itself merged away) is flattened here, so a
    caller never lands on an archived row (ADR 0016 §4). A cycle, which a bug could write, stops at the first row it
    has already seen and gives ``None`` rather than looping.
    """
    seen: set[str] = set()
    current = str(finding_id or "").strip()
    while current and current not in seen:
        seen.add(current)
        row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (current,)).fetchone()
        if row is None:
            return None
        try:
            target = str(row["merged_into_finding_id"] or "").strip()
        except (KeyError, IndexError):
            target = ""
        if not target:
            return row
        current = target
    return None


def find_finding_by_alias(conn: sqlite3.Connection, project_key: str, fingerprint: str) -> Any | None:
    """The live finding an alias fingerprint belongs to, or ``None`` when no alias names it (ADR 0016 §4)."""
    value = str(fingerprint or "").strip()
    if not value:
        return None
    row = conn.execute(
        "SELECT finding_id FROM finding_aliases WHERE project_key=? AND alias_fingerprint=?",
        (project_key, value),
    ).fetchone()
    if row is None:
        return None
    return resolve_live_finding(conn, str(row["finding_id"]))


def find_finding_by_fingerprint(
    conn: sqlite3.Connection,
    project_key: str,
    item: dict[str, Any],
    *,
    fingerprint: str | None = None,
    exclude_finding_id: str | None = None,
) -> Any | None:
    """The stored finding a candidate is: its own fingerprint, else the legacy (category-bearing) one, else an alias.

    Every lookup of an existing ``findings`` row by fingerprint goes through here, so a row written before the
    category left the seed is matched instead of duplicated. A finding that was merged away
    (``merged_into_finding_id`` is set) is never matched by its own row: its fingerprint belongs to the finding it was
    merged into, which ``finding_aliases`` resolves (ADR 0016 §4). The alias is followed to the live survivor, so a
    later run that produces a merged-away or drifted fingerprint updates that finding instead of inserting a row whose
    fingerprint the archived row still holds (which the unique index would refuse).
    """
    fp = fingerprint or compute_finding_fingerprint(project_key, item)
    sql = (
        "SELECT * FROM findings WHERE project_key=? AND fingerprint=? "
        "AND merged_into_finding_id IS NULL"
    )
    params: list[Any] = [project_key, fp]
    if exclude_finding_id:
        sql += " AND finding_id != ?"
        params.append(exclude_finding_id)
    row = conn.execute(sql, params).fetchone()
    if row is not None:
        return row
    legacy = legacy_finding_fingerprint(project_key, item)
    if legacy != fp:
        params[1] = legacy
        row = conn.execute(sql, params).fetchone()
        if row is not None:
            return row
    for value in dict.fromkeys((fp, legacy)):
        found = find_finding_by_alias(conn, project_key, value)
        if found is not None and str(found["finding_id"]) != str(exclude_finding_id or ""):
            return found
    return None


def compute_finding_id(project_key: str, fingerprint: str) -> str:
    """Generate a deterministic primary key for a project+fingerprint pair."""
    digest = hashlib.sha256(f"{project_key}:{fingerprint}".encode("utf-8")).hexdigest()[:12]
    return f"F-{project_key}-{digest}"


def compute_evidence_hash(item: dict[str, Any]) -> str:
    """Compute a content hash of the finding's evidence and location context."""
    parts = [
        normalize_rel_path(item.get("file_path")),
        str(item.get("symbol") or "").strip(),
        str(item.get("line_start") or ""),
        str(item.get("line_end") or ""),
        " ".join(str(item.get("evidence") or "").split()),
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def compute_file_blob_hash(repo_path: Path | None, file_path: str | None) -> str | None:
    """Hash the current target file content using streaming SHA-256 if available inside repo_path."""
    if not repo_path or not file_path:
        return None
    norm = normalize_rel_path(file_path)
    if not norm:
        return None
    try:
        target = resolve_repo_file_for_reading(repo_path, norm)
        if target is not None and target.is_file():
            return stream_file_sha256(target)
    except (OSError, ValueError, RuntimeError):
        return None
    return None


UNAMBIGUOUS_PLACEHOLDER_WORDS: frozenset[str] = frozenset({
    "dummy",
    "test",
    "todo",
    "tbd",
    "n/a",
    "na",
    "placeholder",
    "xxx",
    "xxxx",
    "asdf",
})


def validate_non_placeholder_text(field_name: str, value: Any, index: int) -> str:
    """Validate that required descriptive fields are non-empty and reject placeholder/filler values.

    Rules:
    1. Must not be None or empty.
    2. Case and surrounding whitespace are normalized.
    3. Rejects exact keyword matches against unambiguous placeholder words (e.g. 'dummy', 'test', 'TODO', 'tbd', 'n/a', 'placeholder', 'xxx').
    4. Rejects token-level matches where all whitespace-separated words are placeholder keywords (e.g. 'test test', 'TODO: TBD').
    5. Rejects strings lacking any alphanumeric characters (e.g. '---', '...').
    6. Rejects obvious repeated filler characters/patterns (e.g. 'aaaa...', 'xxxxxx', '11111').
    7. Preserves legitimate short technical descriptions.
    """
    if value is None:
        raise RuntimeError(f"Finding at index {index} has null required field '{field_name}'.")
    val_str = str(value).strip()
    if not val_str:
        raise RuntimeError(f"Finding at index {index} has empty required field '{field_name}'.")

    # Normalize case and internal whitespace
    normalized = " ".join(val_str.lower().split())
    # Strip common enclosing punctuation
    clean_norm = normalized.strip('`"\'()[]{}<>:;.-_')

    # 1. Exact match on normalized or stripped keyword
    if normalized in UNAMBIGUOUS_PLACEHOLDER_WORDS or clean_norm in UNAMBIGUOUS_PLACEHOLDER_WORDS:
        raise RuntimeError(
            f"Finding at index {index} has invalid placeholder value for field '{field_name}': '{val_str}'."
        )

    # 2. Token-level check: if all tokens are placeholder words
    tokens = [re.sub(r"^[^\w]+|[^\w]+$", "", t) for t in normalized.split()]
    tokens = [t for t in tokens if t]
    if tokens and all(t in UNAMBIGUOUS_PLACEHOLDER_WORDS for t in tokens):
        raise RuntimeError(
            f"Finding at index {index} contains only placeholder words in field '{field_name}': '{val_str}'."
        )

    # 3. Alphanumeric content check: must contain meaningful alphanumeric characters
    alnum = re.sub(r"[\s\W_]", "", normalized)
    if not alnum:
        raise RuntimeError(
            f"Finding at index {index} lacks meaningful alphanumeric content in field '{field_name}': '{val_str}'."
        )

    # 4. Obvious repeated filler (e.g. 'aaaa...', 'xxxxxx', '11111')
    if len(alnum) >= 3 and len(set(alnum)) == 1:
        raise RuntimeError(
            f"Finding at index {index} contains repeated filler content in field '{field_name}': '{val_str}'."
        )

    return val_str


LEGACY_CHECK_ID = "LEGACY"


def _validate_label(field_name: str, value: Any, index: int) -> str:
    """A short free-text label (``category`` before ADR 0014, ``subcategory`` after it), placeholder-checked."""
    label = str(value or "").strip()
    if not label:
        raise RuntimeError(f"Finding at index {index} has empty required field '{field_name}'.")
    norm = " ".join(label.lower().split()).strip('`"\'()[]{}<>:;.-_')
    if norm in UNAMBIGUOUS_PLACEHOLDER_WORDS:
        raise RuntimeError(f"Finding at index {index} has invalid placeholder value for field '{field_name}': '{label}'.")
    return label


def validate_finding_item(
    item: Any, index: int, *, allowed_check_ids: set[str] | None = None
) -> dict[str, Any]:
    """Validate one candidate finding.

    With ``allowed_check_ids`` (a run whose profile is recorded) ``check_id`` is required and must be one of them, and
    the category comes from the check: a model-supplied ``category`` never wins. Without it (a run recorded before
    profiles existed) ``check_id`` defaults to ``LEGACY`` and ``category`` stays required, as it always was. The
    evidence class is the program's too (ADR 0014 §3): it comes from the check and the source, never from the model.
    """
    if not isinstance(item, dict):
        raise RuntimeError(f"Finding at index {index} must be a JSON object.")
    required = {
        "finding_id",
        "fingerprint",
        "title",
        "severity",
        "confidence",
        "evidence",
        "impact",
        "recommendation",
    }
    missing = required - set(item.keys())
    if missing:
        raise RuntimeError(f"Finding at index {index} is missing required fields: {sorted(missing)}")
    finding_id = str(item.get("finding_id") or "").strip()
    if not finding_id:
        raise RuntimeError(f"Finding at index {index} has empty required field 'finding_id'.")
    fingerprint = str(item.get("fingerprint") or "").strip()
    if not fingerprint:
        raise RuntimeError(f"Finding at index {index} has empty required field 'fingerprint'.")
    severity = str(item["severity"]).strip().upper()
    confidence = str(item["confidence"]).strip().upper()
    if severity not in ALLOWED_SEVERITIES:
        raise RuntimeError(f"Finding at index {index} has invalid severity: {severity}")
    if confidence not in ALLOWED_CONFIDENCES:
        raise RuntimeError(f"Finding at index {index} has invalid confidence: {confidence}")

    raw_check_id = str(item.get("check_id") or "").strip()
    if allowed_check_ids is None:
        # A run recorded before profiles existed. A catalog check id still names the category; anything else keeps
        # the legacy contract (``category`` required, check ``LEGACY``).
        from agi_maestro.audit_catalog import CatalogError, check_by_id, is_enrichment

        try:
            catalog_check = check_by_id(raw_check_id) if raw_check_id else None
        except CatalogError:
            catalog_check = None
        if catalog_check is not None:
            if is_enrichment(catalog_check):
                raise RuntimeError(
                    f"Finding at index {index} uses check_id '{raw_check_id}', "
                    "which is an enrichment and produces no findings."
                )
            check_id = raw_check_id
            category = str(catalog_check["category"])
        else:
            check_id = LEGACY_CHECK_ID
            category = _validate_label("category", item.get("category"), index)
    else:
        if not raw_check_id:
            raise RuntimeError(f"Finding at index {index} has empty required field 'check_id'.")
        if raw_check_id not in allowed_check_ids:
            raise RuntimeError(
                f"Finding at index {index} has unknown check_id '{raw_check_id}'; "
                f"allowed: {sorted(allowed_check_ids)}."
            )
        check_id = raw_check_id
        from agi_maestro.audit_catalog import check_by_id, is_enrichment

        catalog_check = check_by_id(check_id)
        if is_enrichment(catalog_check):
            raise RuntimeError(
                f"Finding at index {index} uses check_id '{check_id}', "
                "which is an enrichment and produces no findings."
            )
        category = str(catalog_check["category"])

    # The model's own label: ``subcategory`` when it sends one, else the deprecated ``category`` alias.
    raw_subcategory = str(item.get("subcategory") or "").strip() or str(item.get("category") or "").strip()
    subcategory = _validate_label("subcategory", raw_subcategory, index) if raw_subcategory else None

    # The evidence class is the program's, never the model's (ADR 0014 §3): a field the model sends is ignored, and
    # both a primary and a verifier-discovered finding come from an agent.
    from agi_maestro.audit_catalog import evidence_class_for

    evidence_class = evidence_class_for(check_id, "agent")

    title = validate_non_placeholder_text("title", item.get("title"), index)
    evidence = validate_non_placeholder_text("evidence", item.get("evidence"), index)
    impact = validate_non_placeholder_text("impact", item.get("impact"), index)
    recommendation = validate_non_placeholder_text("recommendation", item.get("recommendation"), index)

    line_start = item.get("line_start")
    line_end = item.get("line_end")
    if line_start is not None and (not isinstance(line_start, int) or isinstance(line_start, bool) or line_start < 1):
        raise RuntimeError(f"Finding at index {index} has invalid line_start: {line_start}")
    if line_end is not None and (not isinstance(line_end, int) or isinstance(line_end, bool) or line_end < 1):
        raise RuntimeError(f"Finding at index {index} has invalid line_end: {line_end}")
    if line_start is not None and line_end is not None and line_end < line_start:
        raise RuntimeError(f"Finding at index {index} has line_end ({line_end}) < line_start ({line_start}).")
    return {
        "finding_id": finding_id,
        "fingerprint": fingerprint,
        "title": title,
        "category": category,
        "check_id": check_id,
        "subcategory": subcategory,
        "evidence_class": evidence_class,
        "severity": severity,
        "confidence": confidence,
        "file_path": normalize_rel_path(item.get("file_path")) or None,
        "symbol": str(item["symbol"]).strip() if item.get("symbol") else None,
        "line_start": line_start,
        "line_end": line_end,
        "evidence": evidence,
        "impact": impact,
        "recommendation": recommendation,
    }


def run_profile_json(run: Any) -> dict[str, Any] | None:
    """The resolved profile a run stored in ``profile_json``, or ``None`` when it has none (or it is unreadable)."""
    try:
        raw = run["profile_json"]
    except (KeyError, IndexError):
        return None
    if not raw:
        return None
    try:
        stored = json.loads(str(raw))
    except ValueError:
        return None
    return stored if isinstance(stored, dict) else None


def run_scope(run: Any) -> dict[str, Any] | None:
    """The diff scope a run stored in ``scope_json``, or ``None`` when the run is not a diff-scope run.

    A run recorded before migration 17 has no ``scope`` and is read as ``full``, as every run was before diff scope.
    An unreadable ``scope_json`` is read as no scope at all: a broken record must never drop a finding, and it must
    never raise in the middle of an ingest.
    """
    try:
        scope = str(run["scope"] or "").strip()
    except (KeyError, IndexError):
        return None
    if scope != "diff":
        return None
    try:
        raw = run["scope_json"]
    except (KeyError, IndexError):
        return None
    if not raw:
        return None
    try:
        stored = json.loads(str(raw))
    except ValueError:
        return None
    if not isinstance(stored, dict) or not isinstance(stored.get("files"), dict):
        return None
    for ranges in stored["files"].values():
        if not isinstance(ranges, list) or not all(
            isinstance(pair, list) and len(pair) == 2
            and all(isinstance(n, int) and not isinstance(n, bool) for n in pair)
            for pair in ranges
        ):
            return None
    return stored


def run_check_ids(run: Any) -> set[str] | None:
    """The check ids a run's profile allows, or ``None`` for a run recorded before profiles existed.

    The run's own resolved profile (``profile_json``, migration 16) is what it audited, so it wins over the name: a
    one-off ``--checks`` change is part of the record. A run recorded before that column, or with an unreadable one,
    is resolved by its ``profile`` name, as before.
    """
    stored = run_profile_json(run)
    if stored is not None:
        from agi_maestro.audit_catalog import agent_checks

        # Only the checks a model runs: a program check (``TEST-CI``) is never a model's to claim.
        return {str(check["id"]) for check in agent_checks(stored)}
    try:
        profile_name = str(run["profile"] or "").strip()
    except (KeyError, IndexError):
        profile_name = ""
    if not profile_name:
        return None
    from agi_maestro.audit_catalog import agent_checks, resolve_profile

    # Only the checks a model runs: a program check (``TEST-CI``) is never a model's to claim.
    return {str(check["id"]) for check in agent_checks(resolve_profile(profile_name))}


def ingest_findings(
    db_path: Path,
    *,
    project_key: str,
    run_id: str,
    findings: list[dict[str, Any]],
    report_dir: Path,
    repo_path: Path | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Primary audit candidate submission.

    1. Saves deduplicated primary findings as candidates in `candidate_findings` (not execution-eligible).
    2. Binds them to the repository audit snapshot (`audit_snapshots`).
    3. Creates exactly one verification run and durable queue job (`idempotency_key` guarded).
    4. Transitions the audit run to `VERIFICATION_PENDING`.
    5. Never marks the report `READY_FOR_REVIEW` directly.
    """
    if not isinstance(findings, list):
        raise RuntimeError("findings payload must be a JSON array.")

    with connect(db_path) as conn:
        run = conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
            (run_id, project_key),
        ).fetchone()
        if not run:
            raise RuntimeError(f"Audit run '{run_id}' was not found for project '{project_key}'.")

        # The run's profile decides which check ids a candidate may carry (ADR 0014 §2); a run recorded before
        # profiles existed keeps the legacy contract.
        allowed_check_ids = run_check_ids(run)
        validated = [
            validate_finding_item(item, idx, allowed_check_ids=allowed_check_ids)
            for idx, item in enumerate(findings)
        ]

        # Deduplicate within the same run payload by normalized fingerprint
        deduped_by_fp: dict[str, dict[str, Any]] = {}
        used_candidate_ids: set[str] = set()
        for item in validated:
            fp = compute_finding_fingerprint(project_key, item)
            item["fingerprint"] = fp
            if fp not in deduped_by_fp:
                raw_cid = item["finding_id"]
                if raw_cid in used_candidate_ids:
                    raw_cid = compute_finding_id(project_key, fp)
                    item["finding_id"] = raw_cid
                used_candidate_ids.add(raw_cid)
                deduped_by_fp[fp] = item

        # Diff scope (ADR 0014 §5): a candidate whose evidence cites no changed line is dropped before it is stored,
        # so the idempotency key below covers what is stored. A full-scope run keeps every candidate, as before.
        scope = run_scope(run)
        out_of_scope = 0
        if scope is not None:
            from agi_maestro.audit_scope import finding_in_scope

            kept_by_fp: dict[str, dict[str, Any]] = {}
            for fp, item in deduped_by_fp.items():
                if finding_in_scope(item, scope):
                    kept_by_fp[fp] = item
                else:
                    out_of_scope += 1
            deduped_by_fp = kept_by_fp

        canonical_payload_json = json.dumps(
            [deduped_by_fp[k] for k in sorted(deduped_by_fp.keys())],
            ensure_ascii=False,
            sort_keys=True,
        )
        idempotency_key = "IDEMP-" + hashlib.sha256(
            f"{project_key}|{run_id}|{canonical_payload_json}".encode("utf-8")
        ).hexdigest()[:32]

        # Idempotency check: if a verification run already exists for this run_id
        existing_vrun = conn.execute(
            "SELECT * FROM audit_verification_runs WHERE audit_run_id=?",
            (run_id,),
        ).fetchone()
        if existing_vrun is not None:
            if str(existing_vrun["idempotency_key"]) == idempotency_key:
                existing_q = conn.execute(
                    "SELECT job_id FROM verification_dispatch_queue WHERE verification_run_id=?",
                    (existing_vrun["verification_run_id"],),
                ).fetchone()
                return {
                    "total_received": len(findings),
                    "unique_in_run": len(deduped_by_fp),
                    "candidate_count": len(deduped_by_fp),
                    "inserted_open": 0,
                    "updated_open": 0,
                    "suppressed_dismissed": 0,
                    "reopened_dismissed": 0,
                    "reopened_regression": 0,
                    "preserved_deferred": 0,
                    "out_of_scope_dropped": out_of_scope,
                    "status": str(run["status"]),
                    "verification_run_id": str(existing_vrun["verification_run_id"]),
                    "verification_job_id": str(existing_q["job_id"]) if existing_q else None,
                    "snapshot_id": str(existing_vrun["snapshot_id"]),
                    "idempotent_replay": True,
                }
            raise RuntimeError(
                f"Primary report was already submitted for run '{run_id}' with a different payload."
            )

        if out_of_scope:
            # The run's count grows by what the diff filter dropped, and the event says so: the report shows the
            # number, so a user knows the audit saw more than it reported (ADR 0014 §5).
            conn.execute(
                "UPDATE audit_runs SET out_of_scope_count = COALESCE(out_of_scope_count, 0) + ? WHERE run_id=?",
                (out_of_scope, run_id),
            )
            record_event(
                conn,
                "OUT_OF_SCOPE_FINDINGS_DROPPED",
                project_key=project_key,
                run_id=run_id,
                level="WARNING",
                details={
                    "dropped": out_of_scope,
                    "kept": len(deduped_by_fp),
                    "scope_base": scope.get("base") if scope else None,
                },
                jsonl_path=jsonl_path,
            )

        if repo_path is None:
            proj = conn.execute(
                "SELECT repo_path FROM projects WHERE project_key=?",
                (project_key,),
            ).fetchone()
            if proj and proj["repo_path"]:
                repo_path = Path(proj["repo_path"])

        eff_repo = repo_path or report_dir.parent
        candidate_paths = [item.get("file_path") for item in deduped_by_fp.values()]
        snapshot = create_or_get_audit_snapshot(
            conn,
            project_key=project_key,
            run_id=run_id,
            repo_path=eff_repo,
            candidate_paths=candidate_paths,
        )
        snapshot_id = snapshot["snapshot_id"]
        base_commit_sha = snapshot["base_commit_sha"]

        for fp, item in deduped_by_fp.items():
            cid = item["finding_id"]
            cand_pk = f"CAND-{run_id}-{cid}"
            blob_hash = compute_file_blob_hash(eff_repo, item["file_path"])
            ev_sha = compute_source_excerpt_sha_for_candidate(eff_repo, item)
            conn.execute(
                """INSERT INTO candidate_findings(
                    candidate_id, candidate_finding_id, run_id, project_key,
                    snapshot_id, base_commit_sha, fingerprint, title, category, check_id, subcategory,
                    evidence_class, severity, confidence, file_path, symbol, line_start, line_end,
                    evidence, impact, recommendation, file_sha256, evidence_sha256,
                    source_origin, status
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'PRIMARY','CANDIDATE')""",
                (
                    cand_pk,
                    cid,
                    run_id,
                    project_key,
                    snapshot_id,
                    base_commit_sha,
                    fp,
                    item["title"],
                    item["category"],
                    item["check_id"],
                    item["subcategory"],
                    item["evidence_class"],
                    item["severity"],
                    item["confidence"],
                    item["file_path"],
                    item["symbol"],
                    item["line_start"],
                    item["line_end"],
                    item["evidence"],
                    item["impact"],
                    item["recommendation"],
                    blob_hash,
                    ev_sha,
                ),
            )

        vrun_id = "VRUN-" + run_id + "-" + hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:8]
        job_id = "VJOB-" + run_id + "-" + hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:8]

        conn.execute(
            """INSERT INTO audit_verification_runs(
                verification_run_id, audit_run_id, project_key,
                snapshot_id, base_commit_sha, status, idempotency_key
            ) VALUES(?, ?, ?, ?, ?, 'PENDING', ?)""",
            (vrun_id, run_id, project_key, snapshot_id, base_commit_sha, idempotency_key),
        )
        conn.execute(
            """INSERT INTO verification_dispatch_queue(
                job_id, verification_run_id, audit_run_id, project_key,
                snapshot_id, status, idempotency_key
            ) VALUES(?, ?, ?, ?, ?, 'QUEUED', ?)""",
            (job_id, vrun_id, run_id, project_key, snapshot_id, idempotency_key),
        )

        transition_audit_run_status(
            conn,
            run_id,
            "VERIFICATION_PENDING",
            report_path=str(report_dir),
        )

        stats = {
            "total_received": len(findings),
            "unique_in_run": len(deduped_by_fp),
            "candidate_count": len(deduped_by_fp),
            "out_of_scope_dropped": out_of_scope,
            "inserted_open": 0,
            "updated_open": 0,
            "suppressed_dismissed": 0,
            "reopened_dismissed": 0,
            "reopened_regression": 0,
            "preserved_deferred": 0,
            "status": "VERIFICATION_PENDING",
            "verification_run_id": vrun_id,
            "verification_job_id": job_id,
            "snapshot_id": snapshot_id,
            "idempotent_replay": False,
        }
        record_event(
            conn,
            "PRIMARY_CANDIDATES_SUBMITTED",
            project_key=project_key,
            run_id=run_id,
            details={"stats": stats, "report_dir": str(report_dir)},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return stats


def _reviewed_run(run: Any) -> bool:
    """Whether a run was closed only because every finding had been decided, so the save reopens it."""
    return str(run["status"]) == "COMPLETED" and int(run["completed_by_review"] or 0) == 1


def _newer_audit_run_id(conn: sqlite3.Connection, run: Any) -> str | None:
    """The newer audit run that took over a reviewed run's findings, or ``None`` (ADR 0016 §5)."""
    this_rowid = conn.execute("SELECT rowid FROM audit_runs WHERE run_id=?", (str(run["run_id"]),)).fetchone()[0]
    newer = conn.execute(
        """SELECT run_id FROM audit_runs
           WHERE project_key=? AND run_id != ?
             AND (started_at > ? OR (started_at = ? AND rowid > ?))
             AND status NOT IN ('FAILED', 'STALE', 'ARCHIVED')
           ORDER BY started_at DESC LIMIT 1""",
        (str(run["project_key"]), str(run["run_id"]), run["started_at"], run["started_at"], this_rowid),
    ).fetchone()
    return str(newer["run_id"]) if newer is not None else None


def _decision_refusal(conn: sqlite3.Connection, run: Any, finding_id: str, decision: str) -> str | None:
    """The save path's reason to refuse one decision, or ``None`` when it accepts it. It writes nothing."""
    project_key = str(run["project_key"])
    run_id = str(run["run_id"])
    finding = conn.execute(
        "SELECT * FROM findings WHERE finding_id=? AND project_key=?", (finding_id, project_key)
    ).fetchone()
    if not finding:
        candidate = conn.execute(
            "SELECT * FROM candidate_findings WHERE project_key=? AND candidate_finding_id=? "
            "ORDER BY created_at DESC LIMIT 1",
            (project_key, finding_id),
        ).fetchone()
        if candidate:
            return (
                f"Cannot save '{decision}' decision for candidate finding '{finding_id}' "
                f"(candidate status='{candidate['status']}', run status='{run['status']}'): "
                "findings must pass second-pass verification and canonical report finalization before review decisions."
            )
        return f"Finding '{finding_id}' not found in project '{project_key}'."
    if str(run["status"]) not in ("READY_FOR_REVIEW", "PARTIAL") and not _reviewed_run(run):
        return (
            f"Cannot save '{decision}' decision on run '{run_id}' with status '{run['status']}': "
            "run must be READY_FOR_REVIEW after second-pass verification."
        )
    finding_run = str(finding["run_id"] or "")
    last_run = str(finding["last_seen_run_id"] or finding_run)
    if finding_run != run_id and last_run != run_id:
        return (
            f"Cannot save '{decision}' decision for finding '{finding_id}' on run '{run_id}': "
            f"finding belongs to run '{last_run or finding_run}' and is not active in run '{run_id}'."
        )
    if decision != "APPLY":
        return None
    verification_status = str(finding["verification_status"] or "LEGACY_UNVERIFIED")
    execution_eligible = int(finding["execution_eligible"] or 0)
    evidence_status = str(finding["evidence_validation_status"] or "UNCHECKED")
    remediation_safe = int(finding["remediation_safe"] if finding["remediation_safe"] is not None else 1)
    evidence_class = str(finding["evidence_class"] or "E2")
    if evidence_class == "E4":
        return (
            f"Cannot APPLY finding '{finding_id}': advisories (E4) cannot be applied; DEFER, DISMISS or SKIP them."
        )
    if verification_status == "LEGACY_UNVERIFIED":
        return (
            f"Cannot APPLY finding '{finding_id}': finding is classified as LEGACY_UNVERIFIED and lacks "
            "second-pass verification."
        )
    if verification_status in ("PARTIALLY_VERIFIED", "PARTIALLY_CONFIRMED"):
        return f"Cannot APPLY finding '{finding_id}': PARTIALLY_VERIFIED findings are not execution-eligible."
    if verification_status == "REJECTED" or finding["lifecycle"] == "REJECTED":
        return f"Cannot APPLY finding '{finding_id}': REJECTED findings can never become execution-eligible."
    if remediation_safe != 1:
        return f"Cannot APPLY finding '{finding_id}': remediation_safe=0 (unsafe remediation proposal)."
    if (
        verification_status not in ("VERIFIED", "CONFIRMED")
        or execution_eligible != 1
        or evidence_status not in ("PASSED", "VALID")
    ):
        return (
            f"Cannot APPLY unverified finding '{finding_id}' "
            f"(verification_status={verification_status}, execution_eligible={execution_eligible}, "
            f"evidence_status={evidence_status})."
        )
    return None


def decision_refusals(
    conn: sqlite3.Connection, run: Any, decisions: list[dict[str, Any]]
) -> list[dict[str, str]]:
    """Every item of a decision batch the save path would refuse, with the reason, and no write.

    ``save_decisions`` raises the first refusal this function answers, and the GUI's preview answers all of them
    before the password is asked (ADR 0018 §3), so a preview never promises a batch the save refuses. The checks
    are the save path's own, in its order: the finding exists in the run's project, the run is ready for review (a
    run its review closed is reopened by the save, so it is accepted here), the finding is active in the run, and
    an ``APPLY`` passes every execution gate. Nothing is written.
    """
    run_id = str(run["run_id"])
    if _reviewed_run(run):
        newer = _newer_audit_run_id(conn, run)
        if newer is not None:
            reason = (
                f"Run '{run_id}' was reviewed and a newer audit run '{newer}' exists; save decisions on the newer run."
            )
            return [
                {"finding_id": str(entry.get("finding_id") or "").strip(), "reason": reason}
                for entry in decisions
            ]
    refusals: list[dict[str, str]] = []
    for entry in decisions:
        finding_id = str(entry.get("finding_id") or "").strip()
        decision = str(entry.get("decision") or "").strip().upper()
        reason = _decision_refusal(conn, run, finding_id, decision)
        if reason:
            refusals.append({"finding_id": finding_id, "reason": reason})
    return refusals


def save_decisions(
    db_path: Path,
    *,
    project_key: str,
    run_id: str,
    decisions: list[dict[str, Any]],
    actor: str = "user",
    channel: str = "unknown",
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Save user review decisions without authorizing execution.

    ``channel`` is where the decisions came from (ADR 0016 §5): ``terminal``, ``chat``, ``gui``, ``advisor``,
    ``policy`` or ``unknown``. It is a server-side value the caller's context decides, never the caller's own
    argument: the CLI passes what its terminal says, the MCP server what its token's client kind says, the GUI's
    decision routes ``gui``, the auto-apply policy ``policy``. Learning counts only ``terminal``, ``chat`` and
    ``gui``. An unknown value is refused rather than stored.

    Enforces second-pass verification gates:
    - `APPLY` is strictly rejected for unverified candidates, `PARTIALLY_VERIFIED`,
      `REJECTED`, `UNVERIFIABLE`, `LEGACY_UNVERIFIED`, or `STALE` findings.
    - `APPLY` requires the audit run to be in `READY_FOR_REVIEW` (or `PARTIAL`).

    The gates are :func:`decision_refusals`, the one function the GUI's preview runs too (ADR 0018 §3), so a preview
    never promises a batch this function refuses.
    """
    from agi_maestro import learning

    decision_channel = learning.normalize_channel(channel)
    if not isinstance(decisions, list) or not decisions:
        raise RuntimeError("Decisions payload must be a non-empty list.")

    lifecycle_map = {
        "APPLY": "OPEN",
        "DEFER": "DEFERRED",
        "DISMISS": "DISMISSED",
        "SKIP": "SKIPPED",
    }
    counts = {"APPLY": 0, "DEFER": 0, "DISMISS": 0, "SKIP": 0}

    with connect(db_path) as conn:
        run = conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
            (run_id, project_key),
        ).fetchone()
        if not run:
            raise RuntimeError(f"Audit run '{run_id}' not found for project '{project_key}'.")

        if str(run["status"]) == "COMPLETED" and int(run["completed_by_review"] or 0) == 1:
            # The run was closed only because every finding had been decided; the user may revise those
            # decisions as long as no newer audit of the project has taken over its findings.
            this_rowid = conn.execute("SELECT rowid FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()[0]
            newer = conn.execute(
                """SELECT run_id FROM audit_runs
                   WHERE project_key=? AND run_id != ?
                     AND (started_at > ? OR (started_at = ? AND rowid > ?))
                     AND status NOT IN ('FAILED', 'STALE', 'ARCHIVED')
                   ORDER BY started_at DESC LIMIT 1""",
                (project_key, run_id, run["started_at"], run["started_at"], this_rowid),
            ).fetchone()
            if newer:
                raise RuntimeError(
                    f"Run '{run_id}' was reviewed and a newer audit run '{newer['run_id']}' exists; "
                    "save decisions on the newer run."
                )
            transition_audit_run_status(
                conn, run_id, "READY_FOR_REVIEW", reason="REVIEW_REOPENED: decisions revised", actor=actor,
                jsonl_path=jsonl_path,
            )
            conn.execute("UPDATE audit_runs SET completed_by_review=0 WHERE run_id=?", (run_id,))
            run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()

        for idx, entry in enumerate(decisions):
            if not isinstance(entry, dict):
                raise RuntimeError(f"Decision at index {idx} must be an object.")
            finding_id = str(entry.get("finding_id") or "").strip()
            decision = str(entry.get("decision") or "").strip().upper()
            note = str(entry.get("note") or "").strip() or None
            if not finding_id:
                raise RuntimeError(f"Decision at index {idx} is missing finding_id.")
            if "[x]" in decision.lower() or "[ ]" in decision.lower():
                raise RuntimeError("Markdown checkboxes cannot be used as decision or authorization input.")
            if decision not in ALLOWED_DECISIONS:
                raise RuntimeError(f"Invalid decision '{decision}' for finding '{finding_id}'.")

            # The eligibility checks the GUI's preview runs too: one function, no write (ADR 0018 §3).
            refusals = decision_refusals(conn, run, [entry])
            if refusals:
                raise RuntimeError(refusals[0]["reason"])

            finding = conn.execute(
                "SELECT * FROM findings WHERE finding_id=? AND project_key=?",
                (finding_id, project_key),
            ).fetchone()

            prev_lifecycle = finding["lifecycle"]
            new_lifecycle = lifecycle_map[decision]

            conn.execute(
                "UPDATE decisions SET superseded=1 WHERE finding_id=? AND superseded=0",
                (finding_id,),
            )
            conn.execute(
                "INSERT INTO decisions(finding_id, run_id, decision, note, actor, channel, superseded) "
                "VALUES(?, ?, ?, ?, ?, ?, 0)",
                (finding_id, run_id, decision, note, actor, decision_channel),
            )
            conn.execute(
                "UPDATE findings SET lifecycle=?, suppression_rule_id=NULL, updated_at=CURRENT_TIMESTAMP "
                "WHERE finding_id=?",
                (new_lifecycle, finding_id),
            )
            conn.execute(
                """INSERT INTO finding_history(
                    finding_id, project_key, run_id, from_lifecycle, to_lifecycle,
                    actor, reason, evidence_hash, file_blob_hash
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    finding_id,
                    project_key,
                    run_id,
                    prev_lifecycle,
                    new_lifecycle,
                    actor,
                    f"DECISION_{decision}" + (f": {note}" if note else ""),
                    finding["evidence_hash"],
                    finding["file_blob_hash"],
                ),
            )
            counts[decision] += 1

        # Invalidate any previously issued unconsumed approval tokens for this run
        conn.execute(
            "UPDATE execution_approvals SET status='REVOKED' WHERE project_key=? AND run_id=? AND status='AUTHORIZED'",
            (project_key, run_id),
        )

        # Every finding of the run decided and nothing left to APPLY (APPLY keeps a finding OPEN): the review is
        # done, so the run no longer holds the project's active-run lock and weekly audits continue.
        run_completed = False
        active_execution = conn.execute(
            "SELECT 1 FROM execution_runs WHERE run_id=? AND status IN ('PREFLIGHT','RUNNING','VERIFYING') LIMIT 1",
            (run_id,),
        ).fetchone()
        if str(run["status"]) in ("READY_FOR_REVIEW", "PARTIAL") and not active_execution:
            still_open = conn.execute(
                """SELECT COUNT(*) FROM findings
                   WHERE project_key=? AND (run_id=? OR last_seen_run_id=?) AND lifecycle='OPEN'""",
                (project_key, run_id, run_id),
            ).fetchone()[0]
            if int(still_open) == 0:
                transition_audit_run_status(
                    conn, run_id, "COMPLETED", reason="REVIEW_COMPLETED: every finding has a non-APPLY decision",
                    finished=True, actor=actor, jsonl_path=jsonl_path,
                )
                conn.execute("UPDATE audit_runs SET completed_by_review=1 WHERE run_id=?", (run_id,))
                run_completed = True

        record_event(
            conn,
            "DECISIONS_SAVED",
            project_key=project_key,
            run_id=run_id,
            details={
                "counts": counts,
                "actor": actor,
                "channel": decision_channel,
                "execution_authorized": False,
                "run_completed": run_completed,
            },
            jsonl_path=jsonl_path,
        )
        conn.commit()

    return {
        "project_key": project_key,
        "run_id": run_id,
        "counts": counts,
        "execution_authorized": False,
        "run_completed": run_completed,
    }


def _authorization_refusal(
    message: str,
    *,
    items: list[dict[str, str]] | None = None,
    stale: dict[str, str] | None = None,
    verification_run: Any = None,
) -> dict[str, Any]:
    """A refusal of :func:`authorize_execution_checks`: the message, the refused items and what to record."""
    return {
        "run": None,
        "findings": [],
        "verification_run": verification_run,
        "message": message,
        "items": list(items or []),
        "stale": stale,
    }


def _authorization_finding_refusal(
    conn: sqlite3.Connection,
    run_id: str,
    row: Any,
    valid_vrun_ids: set[str],
    vrun_by_id: dict[str, Any],
) -> str | None:
    """The reason one finding of an authorization is refused, or ``None`` when it is eligible.

    The checks are the authorization's own, in its order: the finding belongs to the run, is OPEN, is safe to
    remediate, is not an advisory, is verified and eligible, its verification lineage matches a completed
    verification run, it was not discovered by the verifier that confirmed it, and its verification result agrees.
    """
    fid = str(row["finding_id"])
    f_run = str(row["run_id"] or "")
    f_last = str(row["last_seen_run_id"] or f_run)
    if f_run != run_id and f_last != run_id:
        return f"Finding '{fid}' does not belong to audit run '{run_id}' (last_seen_run_id='{f_last}')."
    if str(row["lifecycle"]) != "OPEN":
        return f"Finding '{fid}' is not in OPEN lifecycle state (lifecycle={row['lifecycle']})."
    rem_safe = int(row["remediation_safe"] if row["remediation_safe"] is not None else 1)
    if rem_safe != 1:
        return f"Finding '{fid}' is not eligible for execution: remediation_safe=0 (unsafe remediation proposal)."
    if str(row["evidence_class"] or "E2") == "E4":
        return f"Finding '{fid}' is an advisory (E4) and can never be executed; DEFER, DISMISS or SKIP it."
    if (
        str(row["verification_status"]) not in ("VERIFIED", "CONFIRMED")
        or int(row["execution_eligible"] or 0) != 1
        or str(row["evidence_validation_status"]) not in ("PASSED", "VALID")
    ):
        return (
            f"Finding '{fid}' is not eligible for execution "
            f"(verification_status={row['verification_status']}, execution_eligible={row['execution_eligible']}, "
            f"evidence_validation_status={row['evidence_validation_status']})."
        )
    f_vrun_id = str(row["verification_run_id"] or "")
    f_vby_id = str(row["verified_by_run_id"] or f_vrun_id)
    if not f_vrun_id or f_vrun_id not in valid_vrun_ids or (f_vby_id not in valid_vrun_ids and f_vby_id != run_id):
        return (
            f"Finding '{fid}' verification lineage ('{f_vrun_id}') does not match completed verification runs "
            f"for audit run '{run_id}'."
        )
    matched_vrun = vrun_by_id[f_vrun_id]
    cand_row = conn.execute(
        """SELECT source_origin, discovered_by_conversation_id, discovered_in_verification_run_id
           FROM candidate_findings
           WHERE run_id=? AND (candidate_finding_id=? OR canonical_finding_id=?)
           ORDER BY created_at DESC, rowid DESC LIMIT 1""",
        (run_id, fid, fid),
    ).fetchone()
    if cand_row is not None and str(cand_row["source_origin"] or "") == "VERIFIER_DISCOVERED":
        disc_conv = str(cand_row["discovered_by_conversation_id"] or "").strip()
        disc_vrun = str(cand_row["discovered_in_verification_run_id"] or "").strip()
        ver_conv = str(matched_vrun["verifier_conversation_id"] or "").strip()
        if (disc_vrun and disc_vrun == f_vrun_id) or (disc_conv and disc_conv == ver_conv):
            return (
                f"Finding '{fid}' failed verifier-discovered independence check: cannot be confirmed by the same "
                "verification run or conversation that discovered it."
            )
    # Also verify underlying finding_verification_results row if present
    fvr = conn.execute(
        """SELECT verdict, remediation_safe, evidence_validation_status
           FROM finding_verification_results
           WHERE verification_run_id=? AND (
               candidate_finding_id=?
               OR candidate_finding_id IN (
                   SELECT candidate_finding_id FROM candidate_findings WHERE run_id=? AND canonical_finding_id=?
               )
           )""",
        (f_vrun_id, fid, run_id, fid),
    ).fetchone()
    if fvr is not None:
        if (
            str(fvr["verdict"]) != "CONFIRMED"
            or int(fvr["remediation_safe"] if fvr["remediation_safe"] is not None else 1) != 1
            or str(fvr["evidence_validation_status"]) not in ("PASSED", "VALID")
        ):
            return (
                f"Finding '{fid}' failed verification result consistency check "
                f"(verdict={fvr['verdict']}, remediation_safe={fvr['remediation_safe']}, "
                f"evidence={fvr['evidence_validation_status']})."
            )
    return None


def authorize_execution_checks(
    conn: sqlite3.Connection,
    project_key: str,
    run_id: str,
    *,
    expected_finding_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Every check :func:`authorize_execution` makes before it writes, and the state it validated.

    The checks are the authorization's own, in its order: the run is ready for review, no verification is
    unresolved, the second pass is finalized and independent, every finding with an active ``APPLY`` decision is
    eligible and its lineage matches, the snapshot is still consistent, and the findings are the ones the human
    confirmed. Nothing is written: a refusal is answered as ``message`` (a refusal about the run) or ``items`` (one
    per refused finding, with the reason the terminal raises), and ``stale`` carries the snapshot inconsistency the
    caller records. ``authorize_execution`` calls this first and raises the refusal, and the GUI's
    ``execution.authorize`` preview calls it too, so a preview never promises an authorization the commit refuses
    (ADR 0018 §3).
    """
    run = conn.execute(
        "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
        (run_id, project_key),
    ).fetchone()
    if not run:
        return _authorization_refusal(f"Audit run '{run_id}' not found for project '{project_key}'.")
    if run["status"] not in ("READY_FOR_REVIEW", "PARTIAL"):
        return _authorization_refusal(
            f"Audit run '{run_id}' has status '{run['status']}'; only READY_FOR_REVIEW or PARTIAL runs "
            "that have passed second-pass verification can be authorized."
        )

    unresolved_vruns = conn.execute(
        """SELECT verification_run_id, status FROM audit_verification_runs
           WHERE audit_run_id=? AND status IN ('PENDING','DISPATCHING','RUNNING','EVIDENCE_VALIDATION','BLOCKED','STALE','UNCERTAIN')
           ORDER BY created_at DESC, rowid DESC""",
        (run_id,),
    ).fetchall()
    if unresolved_vruns:
        return _authorization_refusal(
            f"Audit run '{run_id}' has unresolved verification runs "
            f"{[(r['verification_run_id'], r['status']) for r in unresolved_vruns]}; "
            "all required follow-up verifications must complete before execution authorization."
        )

    unresolved_q = conn.execute(
        """SELECT job_id, verification_run_id, status FROM verification_dispatch_queue
           WHERE audit_run_id=? AND status IN ('QUEUED','CLAIMED','DISPATCHING','RUNNING','RETRYABLE_FAILURE','BLOCKED_CONFIGURATION','DISPATCH_UNCERTAIN')
           ORDER BY created_at DESC, rowid DESC""",
        (run_id,),
    ).fetchall()
    if unresolved_q:
        return _authorization_refusal(
            f"Audit run '{run_id}' has pending or active verification queue jobs "
            f"{[(r['job_id'], r['status']) for r in unresolved_q]}; cannot authorize execution."
        )

    pending_disc_cands = conn.execute(
        """SELECT candidate_finding_id FROM candidate_findings
           WHERE run_id=? AND status='CANDIDATE' AND canonical_finding_id IS NULL""",
        (run_id,),
    ).fetchall()
    if pending_disc_cands:
        return _authorization_refusal(
            f"Audit run '{run_id}' has unverified candidate findings {[r[0] for r in pending_disc_cands]} "
            "awaiting independent follow-up verification."
        )

    vruns = conn.execute(
        """SELECT * FROM audit_verification_runs
           WHERE audit_run_id=? AND status IN ('FINALIZED', 'COMPLETED')
           ORDER BY completed_at DESC, created_at DESC, rowid DESC""",
        (run_id,),
    ).fetchall()
    vrun = vruns[0] if vruns else None
    if not vrun or not vrun["verifier_conversation_id"]:
        return _authorization_refusal(
            f"Audit run '{run_id}' has not completed mandatory second-pass verification finalization."
        )
    for vr in vruns:
        if not vr["verifier_conversation_id"]:
            return _authorization_refusal(
                f"Verification run '{vr['verification_run_id']}' for audit run '{run_id}' lacks verifier_conversation_id."
            )
        if run["agent_conversation_id"] and str(run["agent_conversation_id"]).strip() == str(vr["verifier_conversation_id"]).strip():
            return _authorization_refusal(
                f"Audit run '{run_id}' failed independence check: verifier_conversation_id matches primary conversation."
            )
    valid_vrun_ids = {str(vr["verification_run_id"]) for vr in vruns if vr["verifier_conversation_id"]}
    vrun_by_id = {str(vr["verification_run_id"]): vr for vr in vruns}

    proj = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
    if not proj:
        return _authorization_refusal(f"Project '{project_key}' not found.")
    repo_path = Path(proj["repo_path"])

    rows = conn.execute(
        """SELECT f.finding_id, f.run_id, f.last_seen_run_id, f.severity, f.lifecycle, f.file_path,
                  f.verification_status, f.execution_eligible, f.remediation_safe, f.evidence_class,
                  f.evidence_validation_status, f.verification_run_id, f.verified_by_run_id,
                  d.decision, d.run_id AS decision_run_id
           FROM findings f
           JOIN decisions d ON d.finding_id = f.finding_id
           WHERE f.project_key=? AND d.run_id=? AND d.superseded=0 AND d.decision='APPLY'
           ORDER BY CASE f.severity
               WHEN 'CRITICAL' THEN 1
               WHEN 'HIGH' THEN 2
               WHEN 'MEDIUM' THEN 3
               WHEN 'LOW' THEN 4
               ELSE 5
           END, f.finding_id""",
        (project_key, run_id),
    ).fetchall()

    if str(run["status"]) == "PARTIAL" and any(str(r["lifecycle"]) == "OPEN" for r in rows):
        rows = [r for r in rows if str(r["lifecycle"]) != "RESOLVED"]

    if not rows:
        # Check if caller attempted to authorize a run with only unverified/legacy findings or leaked decisions from an older run
        unverified_in_run = conn.execute(
            """SELECT finding_id, verification_status FROM findings
               WHERE project_key=? AND (run_id=? OR last_seen_run_id=?)
                 AND verification_status NOT IN ('VERIFIED', 'CONFIRMED')""",
            (project_key, run_id, run_id),
        ).fetchall()
        cand_in_run = conn.execute(
            "SELECT candidate_finding_id, status FROM candidate_findings WHERE project_key=? AND run_id=? AND canonical_finding_id IS NULL",
            (project_key, run_id),
        ).fetchall()
        other_run_decisions = conn.execute(
            """SELECT d.finding_id, d.run_id FROM decisions d
               JOIN findings f ON f.finding_id = d.finding_id
               WHERE f.project_key=? AND d.superseded=0 AND d.decision='APPLY' AND (d.run_id IS NULL OR d.run_id != ?)""",
            (project_key, run_id),
        ).fetchall()
        if other_run_decisions:
            return _authorization_refusal(
                f"Cannot authorize execution for run '{run_id}': active APPLY decisions belong to a different audit run "
                f"({[r['run_id'] for r in other_run_decisions]}) and cannot leak across runs."
            )
        if unverified_in_run or cand_in_run:
            return _authorization_refusal(
                f"Cannot authorize execution for run '{run_id}': findings are unverified or legacy "
                f"({[r[0] for r in unverified_in_run] + [c[0] for c in cand_in_run]}) and have no valid APPLY decision for this run."
            )
        return _authorization_refusal(
            "No findings have an active saved 'APPLY' decision in OPEN state for this audit run. Save decisions first before authorizing execution."
        )

    refusals: list[dict[str, str]] = []
    for r in rows:
        reason = _authorization_finding_refusal(conn, run_id, r, valid_vrun_ids, vrun_by_id)
        if reason:
            refusals.append({"finding_id": str(r["finding_id"]), "reason": reason})
    if refusals:
        return _authorization_refusal(str(refusals[0]["reason"]), items=refusals)

    # Revalidate snapshot consistency against current repo state before issuing approval_token
    target_files = [str(r["file_path"]) for r in rows if r["file_path"]]
    consistency = verify_snapshot_consistency(
        conn,
        repo_path=repo_path,
        run_id=run_id,
        relevant_files=target_files,
    )
    if not consistency["consistent"]:
        stale_msg = f"Cannot authorize execution on stale audit snapshot ({consistency['code']}): {consistency['reason']}"
        return _authorization_refusal(
            stale_msg,
            stale={"code": str(consistency["code"]), "reason": str(consistency["reason"])},
            verification_run=vrun,
        )

    approved_ids = [str(r["finding_id"]) for r in rows]
    if expected_finding_ids is not None and sorted(approved_ids) != sorted(str(x) for x in expected_finding_ids):
        return _authorization_refusal(
            "APPLY decisions changed after they were shown for confirmation "
            f"(confirmed {sorted(expected_finding_ids)}, now {sorted(approved_ids)}); nothing was authorized. "
            "Run authorize-execution again."
        )
    return {
        "run": run,
        "findings": rows,
        "verification_run": vrun,
        "message": None,
        "items": [],
        "stale": None,
    }


def authorize_execution(
    db_path: Path,
    *,
    project_key: str,
    run_id: str,
    authorized_by: str = "user",
    ttl_seconds: int = 3600,
    confirmation: str = "AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
    jsonl_path: Path | None = None,
    expected_finding_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Explicitly authorize execution of saved APPLY decisions for a verified run.

    ``expected_finding_ids`` (the list a human confirmed) must equal the findings being authorized, so decisions
    changed while the human was reading the preview cannot slip into the approval.

    Enforces:
    1. Audit run is in `READY_FOR_REVIEW` or `PARTIAL`.
    2. Second-pass verification run is `FINALIZED` with a separate `verifier_conversation_id`.
    3. Repository snapshot (`base_commit_sha` and target files) is still consistent and not stale.
    4. Every approved finding has `verification_status == 'VERIFIED'`, `execution_eligible == 1`,
       and `evidence_validation_status == 'PASSED'`, and is not an advisory (`evidence_class == 'E4'`).

    The checks are :func:`authorize_execution_checks`, the one function the GUI's ``execution.authorize`` preview
    runs too (ADR 0018 §3), so a preview never promises an authorization this function refuses.
    """
    if not confirmation or "[x]" in confirmation.lower() or confirmation != "AUTHORIZE_ISOLATED_WORKTREE_EXECUTION":
        raise RuntimeError(
            "Explicit authorization confirmation 'AUTHORIZE_ISOLATED_WORKTREE_EXECUTION' is required. "
            "Markdown checkboxes or implicit approvals are never valid authorization."
        )

    with connect(db_path) as conn:
        checks = authorize_execution_checks(
            conn, project_key, run_id, expected_finding_ids=expected_finding_ids
        )
        if checks["stale"] is not None:
            # A stale snapshot is recorded before the refusal, exactly as this function always has: the run is
            # closed VERIFICATION_STALE and its verification run marked STALE, so the next audit starts fresh.
            stale_msg = str(checks["message"])
            transition_audit_run_status(conn, run_id, "VERIFICATION_STALE", error=stale_msg)
            conn.execute(
                "UPDATE audit_verification_runs SET status='STALE', error_code=?, error_message=? WHERE verification_run_id=?",
                (checks["stale"]["code"], stale_msg, checks["verification_run"]["verification_run_id"]),
            )
            conn.commit()
            raise RuntimeError(stale_msg)
        if checks["message"] is not None:
            raise RuntimeError(str(checks["message"]))
        if checks["items"]:
            raise RuntimeError(str(checks["items"][0]["reason"]))
        run = checks["run"]
        rows = checks["findings"]
        vrun = checks["verification_run"]
        approved_ids = [str(r["finding_id"]) for r in rows]

        # Revoke any older unconsumed approval tokens for this run. An approval bound to an execution authorizes the
        # rest of that execution (`approve --exec`), never a fresh start, so a new project approval leaves it alone
        # (ADR 0015 §3).
        conn.execute(
            "UPDATE execution_approvals SET status='REVOKED' "
            "WHERE project_key=? AND run_id=? AND status='AUTHORIZED' AND execution_id IS NULL",
            (project_key, run_id),
        )

        approval_id = "APPR-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
        token = "agya_" + secrets.token_urlsafe(24)
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=max(60, ttl_seconds))).isoformat()
        base_commit = str(run["base_commit"] or "")
        working_tree_hash = str(run["working_tree_hash"] or "")

        conn.execute(
            """INSERT INTO execution_approvals(
                approval_id, project_key, run_id, approval_token, approved_finding_ids,
                base_commit, working_tree_hash, status, authorized_by, expires_at
            ) VALUES(?, ?, ?, ?, ?, ?, ?, 'AUTHORIZED', ?, ?)""",
            (
                approval_id,
                project_key,
                run_id,
                token,
                json.dumps(approved_ids),
                base_commit,
                working_tree_hash,
                authorized_by,
                expires_at,
            ),
        )
        record_event(
            conn,
            "EXECUTION_AUTHORIZED",
            project_key=project_key,
            run_id=run_id,
            details={
                "approval_id": approval_id,
                "approved_finding_ids": approved_ids,
                "authorized_by": authorized_by,
                "expires_at": expires_at,
                "verification_run_id": vrun["verification_run_id"],
            },
            jsonl_path=jsonl_path,
        )
        conn.commit()

    return {
        "approval_id": approval_id,
        "approval_token": token,
        "project_key": project_key,
        "run_id": run_id,
        "approved_finding_ids": approved_ids,
        "expires_at": expires_at,
    }


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip()
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        try:
            dt = datetime.strptime(text, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            return None


# An execution is recovered as STALE only after this long without any execution step (begin/verify/rollback).
EXECUTION_IDLE_TIMEOUT_SECONDS = 6 * 3600


def _discard_stale_execution_worktree(
    db_path: Path,
    exec_id: str,
    worktree: Path,
    base_commit: str | None = None,
    app_home: Path | None = None,
) -> None:
    """A STALE execution cannot be resumed: keep its unfinished diff for reference, then remove the worktree.

    The data directory is the configured one (``app_home``, else ``paths.app_home()``): ``AGI_MAESTRO_DB`` may point
    anywhere, so ``db_path.parent.parent`` is not the data directory (ADR 0004). The database's own sibling
    ``worktrees/`` is accepted too, because that *is* the data directory when the database lives in it.
    """
    from agi_maestro import paths

    if not worktree.is_dir():
        return
    home = Path(app_home) if app_home is not None else paths.app_home()
    # Only ever touch an auditor-created linked worktree (a ".git" FILE) under a managed worktrees directory: a
    # damaged database path must never lead to deleting the user's repository.
    roots = [paths.worktrees_dir(home)]
    sibling = Path(db_path).parent.parent / "worktrees"
    if sibling not in roots:
        roots.append(sibling)
    try:
        resolved = worktree.resolve()
        managed = any(resolved.is_relative_to(root.resolve()) for root in roots)
        if not (worktree / ".git").is_file() or not managed:
            return
    except OSError:
        return
    try:
        import subprocess

        from agi_maestro.recovery import _remove_git_worktree

        # Against the base commit: verified findings are committed in the worktree one by one.
        diff = subprocess.run(["git", "-C", str(worktree), "diff", base_commit or "HEAD", "--binary"], capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=60)
        untracked = subprocess.run(["git", "-C", str(worktree), "ls-files", "--others", "--exclude-standard"],
                                   capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        if (diff.stdout or "").strip() or (untracked.stdout or "").strip():
            # The data directory's quarantine, also when the database lives elsewhere (AGI_MAESTRO_DB).
            out_dir = paths.quarantine_dir(home) / "stale-executions"
            out_dir.mkdir(parents=True, exist_ok=True)
            text = diff.stdout or ""
            if (untracked.stdout or "").strip():
                text += "\n# untracked files (not in the diff):\n" + "".join(f"#   {ln}\n" for ln in untracked.stdout.splitlines())
            (out_dir / f"{exec_id}.patch").write_bytes(text.encode("utf-8"))
        _remove_git_worktree(worktree)
    except Exception:  # noqa: BLE001 - best effort; the execution is already STALE
        pass


def _migration_closed_worktrees(
    conn: sqlite3.Connection, project_key: str | None = None
) -> list[tuple[str, str, str]]:
    """The worktrees migration 30 closed, which no other pass would ever discard (ADR 0015 §3).

    Migration 30 marks a second active execution of a project ``STALE`` and records its ``worktree_path`` in the
    ``EXECUTION_LOCK_RECOVERED`` event, because a migration never runs git. The execution is already ``STALE`` when
    this pass runs, so the loop in ``recover_stale_runs`` never sees it: the event is the marker that points here.

    The marker is matched on the event's parsed ``details``: its ``reason`` must be the migration's own and its
    ``exec_id`` must be this execution's, so an id that merely appears inside another field never matches. A
    ``project_key`` limits the pass to one project, and a worktree that an execution which is not ``STALE`` still
    records is left alone: it belongs to live work, whatever a stale row says.
    """
    closed = _migration_closed_executions(conn)
    if not closed:
        return []
    query = """SELECT exec_id, worktree_path, base_commit FROM execution_runs
                WHERE status='STALE' AND worktree_path IS NOT NULL AND worktree_path <> ''"""
    params: list[Any] = []
    if project_key:
        query += " AND project_key=?"
        params.append(project_key)
    try:
        rows = conn.execute(query, params).fetchall()
    except sqlite3.Error:
        return []
    found: list[tuple[str, str, str]] = []
    for row in rows:
        exec_id = str(row["exec_id"])
        if exec_id not in closed:
            continue
        worktree_path = str(row["worktree_path"])
        if _worktree_of_live_execution(conn, worktree_path):
            continue
        found.append((exec_id, worktree_path, str(row["base_commit"] or "")))
    return found


def _migration_closed_executions(conn: sqlite3.Connection) -> set[str]:
    """The executions migration 30 closed, read from the JSON ``details`` of its events (ADR 0015 §3)."""
    try:
        rows = conn.execute(
            "SELECT details FROM audit_events WHERE event_type='EXECUTION_LOCK_RECOVERED'"
        ).fetchall()
    except sqlite3.Error:
        return set()
    closed: set[str] = set()
    for row in rows:
        try:
            details = json.loads(str(row["details"] or ""))
        except (TypeError, ValueError):
            continue
        if not isinstance(details, dict):
            continue
        if str(details.get("reason") or "") != MIGRATION_30_REASON:
            continue
        exec_id = str(details.get("exec_id") or "").strip()
        if exec_id:
            closed.add(exec_id)
    return closed


def _worktree_of_live_execution(conn: sqlite3.Connection, worktree_path: str) -> bool:
    """Whether an execution that is not ``STALE`` still records this worktree, so it must not be discarded."""
    try:
        rows = conn.execute(
            "SELECT worktree_path FROM execution_runs WHERE status <> 'STALE' AND worktree_path IS NOT NULL"
        ).fetchall()
    except sqlite3.Error:
        return True  # fail closed: an unreadable table never discards a worktree
    target = _resolved_path(worktree_path)
    for row in rows:
        other = str(row["worktree_path"] or "")
        if other and _resolved_path(other) == target:
            return True
    return False


def _resolved_path(value: str) -> str:
    """A path as the comparison sees it: resolved when it can be, and as given otherwise."""
    try:
        return str(Path(value).resolve())
    except OSError:
        return str(value)


# A verification run that is only waiting (queued / retry back-off / provider quota) is resumed by the next
# scheduled audit instead of being recovered as STALE; after this long it is recovered anyway.
WAITING_VERIFICATION_MAX_AGE_SECONDS = 30 * 86400

# The Engine job states in which a job still owns its run: the job's lease decides whether the work is alive, so the
# stale passes never mark such a run FAILED or STALE (ADR 0015 §2, §4).
ENGINE_ACTIVE_JOB_STATES: tuple[str, ...] = ("QUEUED", "RUNNING", "WAITING")
# A job that waits for the user still owns its run: it is parked, not lost.
ENGINE_HELD_JOB_STATES: tuple[str, ...] = (*ENGINE_ACTIVE_JOB_STATES, "NEEDS_ATTENTION")
# The job states in which nothing will ever come back for the run: a cancelled job, and one that failed for good.
# Their runs are closed at once instead of after the idle timeout (``close_execution_for_job``, ADR 0015 §2, §3).
ENGINE_ENDED_JOB_STATES: tuple[str, ...] = ("CANCELLED", "FAILED")


def engine_job_states(db_path: Path, run_ids: Any) -> dict[str, str]:
    """The state of the Engine job that owns each of ``run_ids``, for the runs that have one (ADR 0015 §2, §4).

    A run without ``engine_job_id``, or whose job row is gone, is absent from the result: nothing owns it, so the
    stale passes keep their behaviour for it. A database that predates migration 26 has neither the column nor the
    table, and answers ``{}``: an old database is never an error here.
    """
    ids = [str(run_id) for run_id in run_ids if run_id]
    if not ids:
        return {}
    placeholders = ",".join("?" for _ in ids)
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                f"""SELECT r.run_id AS run_id, j.state AS state
                      FROM audit_runs r
                      JOIN engine_jobs j ON j.job_id = r.engine_job_id
                     WHERE r.run_id IN ({placeholders})""",
                ids,
            ).fetchall()
    except sqlite3.Error:
        return {}
    return {str(row["run_id"]): str(row["state"]) for row in rows}


def engine_owned_runs(db_path: Path, run_ids: Any) -> set[str]:
    """The runs whose Engine job still holds them, so no stale pass may touch them (ADR 0015 §2, §4).

    The set is ``ENGINE_HELD_JOB_STATES``, the same one ``lost_process_projects`` uses: a job that waits for the user
    (``NEEDS_ATTENTION``) is parked, not lost, so its run is held too.
    """
    states = engine_job_states(db_path, run_ids)
    return {run_id for run_id, state in states.items() if state in ENGINE_HELD_JOB_STATES}


def engine_owned_executions(db_path: Path, exec_ids: Any) -> set[str]:
    """The executions whose Engine job still holds them, so no stale pass may touch them (ADR 0015 §2, §4).

    An execution without ``engine_job_id``, or whose job row is gone, is absent from the result: nothing owns it, so
    ``recover_stale_runs`` keeps its behaviour for it. A database that predates migration 30 has neither the column
    nor the table, and answers the empty set: an old database is never an error here.
    """
    ids = [str(exec_id) for exec_id in exec_ids if exec_id]
    if not ids:
        return set()
    placeholders = ",".join("?" for _ in ids)
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                f"""SELECT e.exec_id AS exec_id, j.state AS state
                      FROM execution_runs e
                      JOIN engine_jobs j ON j.job_id = e.engine_job_id
                     WHERE e.exec_id IN ({placeholders})""",
                ids,
            ).fetchall()
    except sqlite3.Error:
        return set()
    return {str(row["exec_id"]) for row in rows if str(row["state"]) in ENGINE_HELD_JOB_STATES}


def ended_execution_jobs(db_path: Path, exec_ids: Any) -> dict[str, tuple[str, str]]:
    """The executions whose Engine job is over, as ``exec_id -> (job_id, state)`` (ADR 0015 §2, §3).

    "Over" is ``ENGINE_ENDED_JOB_STATES``: a job the user cancelled, and one the queue failed for good. Nothing will
    ever come back for their executions, so ``recover_stale_runs`` closes them at once instead of waiting for
    ``EXECUTION_IDLE_TIMEOUT_SECONDS`` -- a cancelled execution that kept its row for hours blocked every new
    execution of its project on ``ux_active_execution_per_project``.

    An execution without ``engine_job_id``, or whose job row is gone, is absent from the result: nothing owns it, so
    the stale pass keeps its own rule for it. A database that predates migration 30 has neither the column nor the
    table, and answers ``{}``.
    """
    ids = [str(exec_id) for exec_id in exec_ids if exec_id]
    if not ids:
        return {}
    placeholders = ", ".join("?" for _ in ids)
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                f"""SELECT e.exec_id AS exec_id, j.job_id AS job_id, j.state AS state
                      FROM execution_runs e
                      JOIN engine_jobs j ON j.job_id = e.engine_job_id
                     WHERE e.exec_id IN ({placeholders})""",
                ids,
            ).fetchall()
    except sqlite3.Error:
        return {}
    return {
        str(row["exec_id"]): (str(row["job_id"]), str(row["state"]))
        for row in rows
        if str(row["state"]) in ENGINE_ENDED_JOB_STATES
    }


# The reason `close_execution_for_job` records for a cancellation (and the prefix the failure reason carries).
EXECUTION_JOB_CANCELLED = "EXECUTION_JOB_CANCELLED"


def close_execution_for_job(
    db_path: Path,
    job_id: str,
    *,
    reason: str = EXECUTION_JOB_CANCELLED,
    status: str = "FAILED",
    jsonl_path: Path | None = None,
    app_home: Path | None = None,
) -> list[str]:
    """Close the executions an Engine job still owns, because that job is over (ADR 0015 §2, §3).

    A cancelled job, or one that failed for good, leaves its ``execution_runs`` row in ``PREFLIGHT``, ``RUNNING`` or
    ``VERIFYING``, and nothing will ever come back for it. That row keeps the project's
    ``ux_active_execution_per_project`` entry -- so every new execution of the project fails on that index -- and it
    keeps ``checkout_sync`` from syncing the project for the 6 hours of ``EXECUTION_IDLE_TIMEOUT_SECONDS``. This is
    where such a row is closed: at the end of the job, not when the idle timeout expires.

    One transaction closes the rows (``status`` and ``reason``), then each worktree is discarded the way
    ``recover_stale_runs`` discards a stale one: its unfinished diff is saved under ``quarantine/stale-executions``
    and the linked worktree is removed, so nothing is left on disk and the user can still read what the fix had done.

    The function is idempotent: the update is guarded by the active statuses, so a second call -- the runner's hook,
    the child's own hook, the handler, a stale pass afterwards -- finds nothing to close and changes nothing. It trusts
    its caller about the job: the handler calls it once it has decided the job ends for good, and the cancellation
    hooks are called only for a job already marked ``CANCELLED``.
    """
    job_id = str(job_id or "")
    if not job_id:
        return []
    closed: list[tuple[str, str, str]] = []
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                """SELECT exec_id, project_key, run_id, worktree_path, base_commit FROM execution_runs
                    WHERE engine_job_id=? AND status IN ('PREFLIGHT', 'RUNNING', 'VERIFYING')""",
                (job_id,),
            ).fetchall()
            for row in rows:
                changed = conn.execute(
                    """UPDATE execution_runs SET status=?, finished_at=CURRENT_TIMESTAMP, error=?
                        WHERE exec_id=? AND status IN ('PREFLIGHT', 'RUNNING', 'VERIFYING')""",
                    (status, reason, row["exec_id"]),
                ).rowcount
                if changed != 1:
                    continue
                closed.append(
                    (str(row["exec_id"]), str(row["worktree_path"] or ""), str(row["base_commit"] or ""))
                )
                record_event(
                    conn,
                    "EXECUTION_CLOSED_AFTER_JOB",
                    project_key=row["project_key"],
                    run_id=row["run_id"],
                    level="WARNING",
                    details={"exec_id": row["exec_id"], "job_id": job_id, "status": status, "reason": reason},
                    jsonl_path=jsonl_path,
                )
            conn.commit()
    except sqlite3.Error:
        return []
    for exec_id, worktree, base_commit in closed:
        if worktree:
            _discard_stale_execution_worktree(
                db_path, exec_id, Path(worktree), base_commit or None, app_home=app_home
            )
    return [exec_id for exec_id, _worktree, _base in closed]


SUPERSEDED_BY_MANUAL_AUDIT = "SUPERSEDED_BY_MANUAL_AUDIT"
# The run statuses `ux_active_audit_per_project` covers: one run of a project may be in one of them at a time. A
# restore of a superseded report is refused while another run of the project holds one of them (ADR 0015 §3).
ACTIVE_AUDIT_RUN_STATUSES: tuple[str, ...] = (
    "PREFLIGHT", "PRIMARY_AUDIT_RUNNING", "DISPATCHED", "ANALYZING",
    "VERIFICATION_PENDING", "VERIFICATION_DISPATCHING", "VERIFICATION_RUNNING",
    "EVIDENCE_VALIDATION", "READY_FOR_REVIEW", "PENDING_APPROVAL",
)


def superseded_run_info(run: Any) -> dict[str, Any] | None:
    """The report a run replaced, as :func:`restore_superseded_run` needs it (ADR 0015 §3).

    The rollback state is persisted with the run, so a resumed attempt that fails still gives the user their previous
    report back. A run without it (a run that replaced nothing, or data from before the column) answers ``None``.
    """
    try:
        raw = run["supersedes_json"]
    except (IndexError, KeyError):
        return None
    if not raw:
        return None
    try:
        info = json.loads(str(raw))
    except ValueError:
        return None
    return info if isinstance(info, dict) and info.get("run_id") else None


def restore_superseded_run(
    conn: sqlite3.Connection, project_key: str, info: dict[str, Any], *, jsonl_path: Path | None = None
) -> None:
    """The replacing audit failed: give the user their report (and APPLY decisions) back (ADR 0015 §3)."""
    conn.execute("UPDATE audit_runs SET status=?, error=?, finished_at=NULL WHERE run_id=?",
                 (info["status"], info["error"], info["run_id"]))
    rows = info.get("decision_rowids") or []
    if rows:
        conn.execute(f"UPDATE decisions SET superseded=0 WHERE rowid IN ({','.join('?' for _ in rows)})", rows)
    record_event(conn, "AUDIT_RUN_SUPERSEDE_REVERTED", project_key=project_key, run_id=info["run_id"],
                 level="WARNING", details={"reason": "the replacing audit failed"}, jsonl_path=jsonl_path)


def recover_stale_runs(
    db_path: Path,
    *,
    project_key: str | None = None,
    stale_timeout_seconds: int | None = None,
    force: bool = False,
    include_pending_approval: bool = False,
    jsonl_path: Path | None = None,
    app_home: Path | None = None,
) -> dict[str, Any]:
    """Detect and recover stale audit_runs, verification leases, and execution_runs to release project locks.

    A run whose ``engine_job_id`` names a job in ``ENGINE_HELD_JOB_STATES`` (``QUEUED``, ``RUNNING``, ``WAITING`` or
    ``NEEDS_ATTENTION``) is left alone: the Engine's lease decides whether that work is alive, so this pass never
    marks it ``STALE`` (ADR 0015 §2, §4). An execution whose ``engine_job_id`` names such a job is left alone the same
    way, and its worktree is never discarded, so the job can resume it. A run or an execution without a job, or whose
    job ended (``FAILED``, ``CANCELLED``) or vanished, keeps the behaviour it always had.

    The worktrees of the executions migration 30 closed are discarded here too: the migration records each one's
    ``worktree_path`` in its ``EXECUTION_LOCK_RECOVERED`` event, and this pass reads that marker (ADR 0015 §3). A
    ``project_key`` limits that pass to one project, and a worktree an execution which is not ``STALE`` still records
    is never discarded.
    """
    now = datetime.now(timezone.utc)
    recovered_audits: list[str] = []
    recovered_executions: list[str] = []

    lease_rec = recover_stale_verification_leases(
        db_path,
        project_key=project_key,
        now=now,
        jsonl_path=jsonl_path,
    )

    target_statuses = [
        "PREFLIGHT",
        "PRIMARY_AUDIT_RUNNING",
        "DISPATCHED",
        "ANALYZING",
        "VERIFICATION_PENDING",
        "VERIFICATION_DISPATCHING",
        "VERIFICATION_RUNNING",
        "EVIDENCE_VALIDATION",
    ]
    if include_pending_approval:
        target_statuses.extend(["PENDING_APPROVAL", "READY_FOR_REVIEW"])

    with connect(db_path) as conn:
        query = f"""
            SELECT r.run_id, r.project_key, r.status, r.started_at, r.heartbeat_at,
                   p.stale_timeout_seconds
            FROM audit_runs r
            JOIN projects p ON p.project_key = r.project_key
            WHERE r.status IN ({','.join('?' for _ in target_statuses)})
        """
        params: list[Any] = list(target_statuses)
        if project_key:
            query += " AND r.project_key=?"
            params.append(project_key)

        candidate_rows = conn.execute(query, params).fetchall()
        # An Engine-owned run is never marked STALE here: its job's lease decides (ADR 0015 §2, §4). The probe runs
        # before the loop, so the exemption is read once and the loop below stays a plain write.
        exempt = engine_owned_runs(db_path, [row["run_id"] for row in candidate_rows])
        # A run its cancelled job still names was not closed by the job's cancel hook (another worker held a lease
        # then, or the hook failed): nobody will retry its verification, so the 30-day wait below does not apply and
        # the idle timeout decides (ADR 0015 §2).
        cancelled = {
            run_id
            for run_id, state in engine_job_states(db_path, [row["run_id"] for row in candidate_rows]).items()
            if state == "CANCELLED"
        }

        for row in candidate_rows:
            if str(row["run_id"]) in exempt:
                continue
            timeout = stale_timeout_seconds if stale_timeout_seconds is not None else int(row["stale_timeout_seconds"] or 3600)
            ref_time = _parse_timestamp(row["heartbeat_at"]) or _parse_timestamp(row["started_at"])
            elapsed = (now - ref_time).total_seconds() if ref_time else (timeout + 1)
            if (
                not force
                and str(row["run_id"]) not in cancelled
                and elapsed < WAITING_VERIFICATION_MAX_AGE_SECONDS
                and str(row["status"]) in ("VERIFICATION_PENDING", "VERIFICATION_DISPATCHING")
                and conn.execute(
                    """SELECT 1 FROM verification_dispatch_queue
                       WHERE audit_run_id=? AND status IN ('QUEUED', 'RETRYABLE_FAILURE')
                         AND attempt_count < max_attempts LIMIT 1""",
                    (row["run_id"],),
                ).fetchone()
            ):
                # Waiting for its (re)try or for the provider quota: nobody holds it, it is not stale. A held
                # lease that expired is handled by recover_stale_verification_leases above.
                continue
            if (
                not force
                and str(row["status"]) == "VERIFICATION_RUNNING"
                and conn.execute(
                    """SELECT 1 FROM audit_verification_runs
                       WHERE audit_run_id=? AND status='RUNNING' AND COALESCE(submission_count, 0) >= 1 LIMIT 1""",
                    (row["run_id"],),
                ).fetchone()
            ):
                # Verdicts were submitted but not finalized: verification.finalize_submitted_verifications
                # finalizes them; recovering the run as STALE here would throw the verdicts away.
                continue
            if force or elapsed >= timeout:
                conn.execute(
                    "UPDATE audit_runs SET status='STALE', finished_at=CURRENT_TIMESTAMP, error=? WHERE run_id=?",
                    (f"Recovered stale run after {int(elapsed)}s (status was {row['status']})", row["run_id"]),
                )
                # Close the run's verification work too, so no worker later claims a job for a STALE run.
                conn.execute(
                    """UPDATE audit_verification_runs SET status='STALE'
                       WHERE audit_run_id=? AND status NOT IN ('FINALIZED', 'COMPLETED', 'ARCHIVED', 'FAILED', 'STALE')""",
                    (row["run_id"],),
                )
                conn.execute(
                    """UPDATE verification_dispatch_queue
                       SET status='FAILED', lease_owner=NULL, lease_token=NULL, lease_expires_at=NULL,
                           last_error_code='AUDIT_RUN_STALE',
                           last_error_message='Audit run was recovered as STALE.',
                           updated_at=CURRENT_TIMESTAMP
                       WHERE audit_run_id=? AND status IN ('QUEUED', 'CLAIMED', 'DISPATCHING', 'RETRYABLE_FAILURE', 'RUNNING')""",
                    (row["run_id"],),
                )
                recovered_audits.append(str(row["run_id"]))
                record_event(
                    conn,
                    "AUDIT_LOCK_RECOVERED",
                    project_key=row["project_key"],
                    run_id=row["run_id"],
                    level="WARNING",
                    details={"previous_status": row["status"], "elapsed_seconds": int(elapsed), "forced": force},
                    jsonl_path=jsonl_path,
                )

        exec_query = """
            SELECT e.exec_id, e.project_key, e.run_id, e.status, e.started_at, e.heartbeat_at, e.worktree_path, e.base_commit,
                   p.stale_timeout_seconds
            FROM execution_runs e
            JOIN projects p ON p.project_key = e.project_key
            WHERE e.status IN ('PREFLIGHT', 'RUNNING', 'VERIFYING')
        """
        exec_params: list[Any] = []
        if project_key:
            exec_query += " AND e.project_key=?"
            exec_params.append(project_key)

        stale_worktrees: list[tuple[str, str, str]] = []
        ended_job_states: dict[str, str] = {}
        exec_rows = conn.execute(exec_query, exec_params).fetchall()
        # An Engine-owned execution is never marked STALE here, and its worktree is never discarded: the job's lease
        # decides whether that work is alive, including the 6-hour idle rule (ADR 0015 §2, §4). The probe runs before
        # the loop, so the exemption is read once and the loop below stays a plain write.
        exempt_executions = engine_owned_executions(db_path, [row["exec_id"] for row in exec_rows])
        # An execution whose job is already over (cancelled, or failed for good) is closed at once, by the same
        # function the cancellation hook and the handler use: nothing will ever come back for it, so the 6-hour
        # idle rule would only keep the project's active-execution index and run its worktree removal late
        # (ADR 0015 §2, §3).
        ended_jobs = ended_execution_jobs(db_path, [row["exec_id"] for row in exec_rows])
        for row in exec_rows:
            if str(row["exec_id"]) in exempt_executions:
                continue
            ended = ended_jobs.get(str(row["exec_id"]))
            if ended is not None:
                ended_job_states[ended[0]] = ended[1]
                continue
            timeout = stale_timeout_seconds if stale_timeout_seconds is not None else int(row["stale_timeout_seconds"] or 3600)
            if stale_timeout_seconds is None:
                timeout = max(timeout, EXECUTION_IDLE_TIMEOUT_SECONDS)  # an agent may work long between steps
            started = _parse_timestamp(row["started_at"])
            beat = _parse_timestamp(row["heartbeat_at"])
            ref_time = max(t for t in (started, beat) if t is not None) if (started or beat) else None
            elapsed = (now - ref_time).total_seconds() if ref_time else (timeout + 1)
            if force or elapsed >= timeout:
                conn.execute(
                    "UPDATE execution_runs SET status='STALE', finished_at=CURRENT_TIMESTAMP, error=? WHERE exec_id=?",
                    (f"Recovered stale execution run after {int(elapsed)}s without activity", row["exec_id"]),
                )
                recovered_executions.append(str(row["exec_id"]))
                if row["worktree_path"]:
                    stale_worktrees.append((str(row["exec_id"]), str(row["worktree_path"]),
                                            str(row["base_commit"] or "") if "base_commit" in row.keys() else ""))
                record_event(
                    conn,
                    "EXECUTION_LOCK_RECOVERED",
                    project_key=row["project_key"],
                    run_id=row["run_id"],
                    level="WARNING",
                    details={"exec_id": row["exec_id"], "previous_status": row["status"], "elapsed_seconds": int(elapsed)},
                    jsonl_path=jsonl_path,
                )
        # The executions migration 30 closed are already STALE, so the loop above never sees them: their worktrees
        # are discarded here, from the marker the migration left in its event (ADR 0015 §3).
        migration_closed = _migration_closed_worktrees(conn, project_key)
        conn.commit()

    for exec_id, wt, base in [*stale_worktrees, *migration_closed]:
        _discard_stale_execution_worktree(db_path, exec_id, Path(wt), base or None, app_home=app_home)

    for job_id, job_state in ended_job_states.items():
        # The execution's job is over: close its row now, with the reason that says which of the two happened.
        reason = (EXECUTION_JOB_CANCELLED if job_state == "CANCELLED"
                  else f"EXECUTION_JOB_FAILED: the Engine job {job_id} failed")
        try:
            recovered_executions.extend(
                close_execution_for_job(
                    db_path, job_id, reason=reason, status="STALE", jsonl_path=jsonl_path, app_home=app_home
                )
            )
        except Exception:  # noqa: BLE001 - a stale pass never fails the caller
            continue

    worktree_ops_rec: dict[str, Any] = {"reconciled_ops": [], "cleanup_errors": []}
    try:
        from agi_maestro.executor import reconcile_interrupted_worktree_ops

        reconciled_ops = reconcile_interrupted_worktree_ops(db_path, project_key=project_key)
        worktree_ops_rec = {
            "reconciled_ops": reconciled_ops,
            "cleanup_errors": [
                err
                for op in reconciled_ops
                if op.get("status") == "COMPENSATION_FAILED"
                for err in (op.get("errors") or [f"compensation failed for {op.get('op_id')}"])
            ],
        }
    except Exception as exc:
        worktree_ops_rec = {"reconciled_ops": [], "cleanup_errors": [str(exc)]}

    return {
        "recovered_audit_runs": recovered_audits,
        "recovered_execution_runs": recovered_executions,
        "verification_lease_recovery": lease_rec,
        "worktree_ops_recovery": worktree_ops_rec,
    }


def _corrupt_database_result(db_path: Path, exc: Exception, app_home: Path | None = None) -> dict[str, Any]:
    """What a damaged database answers: the backups that may replace it, and the command that does it.

    The backups are the data directory's own (``paths.backups_dir``), also when ``AGI_MAESTRO_DB`` points outside it
    (ADR 0004), and the advice is the one working path: ``agimaestro restore`` stops nothing by itself, so the Engine
    is stopped first, and it moves the damaged file and its ``-wal``/``-shm`` aside instead of leaving a stale
    write-ahead log that SQLite would replay onto the restored copy. The ``damaged-*`` copies a restore keeps are not
    backups but the damaged files themselves: they are never listed, exactly as :func:`_verifiable_backup` never
    offers them.
    """
    from agi_maestro import paths

    folder = paths.backups_dir(Path(app_home) if app_home is not None else paths.app_home())
    backups = sorted(
        (p for p in folder.rglob("*.db") if p.is_file() and not p.name.startswith("damaged-")),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    ) if folder.is_dir() else []
    return {
        "ok": False,
        "error": f"DATABASE_CORRUPT: {exc}",
        "latest_backups": [str(p) for p in backups[:3]],
        "advice": "Run `agimaestro engine stop`, then `agimaestro restore` to put the newest verified backup in "
                  f"place of {db_path}: it keeps the damaged file next to the backups and removes its stale -wal "
                  "and -shm files. `agimaestro init` on an empty file starts over instead.",
    }


def check_database_integrity(db_path: Path, app_home: Path | None = None) -> dict[str, Any]:
    """Run SQLite integrity_check and foreign_key_check; ``app_home`` is the data directory the advice names."""
    if not db_path.is_file():
        return {"ok": False, "error": f"Database file does not exist: {db_path}"}
    try:
        conn = connect(db_path)
    except sqlite3.DatabaseError as exc:
        return _corrupt_database_result(db_path, exc, app_home)
    try:
        try:
            integrity_rows = conn.execute("PRAGMA integrity_check").fetchall()
            fk_rows = conn.execute("PRAGMA foreign_key_check").fetchall()
        except sqlite3.DatabaseError as exc:
            return _corrupt_database_result(db_path, exc, app_home)
        integrity_messages = [str(r[0]) for r in integrity_rows]
        ok = integrity_messages == ["ok"] and len(fk_rows) == 0
        return {
            "ok": ok,
            "integrity_check": integrity_messages,
            "foreign_key_violations": [dict(r) for r in fk_rows],
        }
    finally:
        conn.close()


def backup_database(
    db_path: Path,
    backup_dir: Path | None = None,
    *,
    jsonl_path: Path | None = None,
    app_home: Path | None = None,
) -> Path:
    """Create a consistent online backup of the SQLite database using sqlite3.backup.

    Without ``backup_dir`` the copy goes to the data directory's ``backups/database`` — the configured one
    (``app_home``, else ``paths.app_home()``), never ``db_path.parent.parent``: ``AGI_MAESTRO_DB`` may point outside
    the data directory, and a backup the retention pass does not know about is never pruned (ADR 0004, ADR 0015 §7).
    """
    from agi_maestro import paths

    if not db_path.is_file():
        raise RuntimeError(f"Database file does not exist: {db_path}")
    target_dir = backup_dir or (
        paths.backups_dir(Path(app_home) if app_home is not None else paths.app_home()) / "database"
    )
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    backup_path = target_dir / f"agimaestro-{stamp}.db"

    src_conn = connect(db_path)
    try:
        dst_conn = sqlite3.connect(backup_path)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
        record_event(
            src_conn,
            "DATABASE_BACKUP_CREATED",
            details={"backup_path": str(backup_path), "size_bytes": backup_path.stat().st_size},
            jsonl_path=jsonl_path,
        )
        src_conn.commit()
    finally:
        src_conn.close()

    integrity = check_database_integrity(backup_path)
    if not integrity["ok"]:
        raise RuntimeError(f"Backup integrity check failed for {backup_path}: {integrity}")
    return backup_path


def verify_backup_restore(backup_path: Path, restore_target: Path | None = None) -> dict[str, Any]:
    """Verify that a backup database passes integrity checks and can be restored cleanly.

    ``restore_target`` is written too, after the verification: through the SQLite backup API for a target that is a
    database (its WAL and connections are honoured), and by replacing the file for a target that is not a database at
    all, whose stale ``-wal``/``-shm`` are removed with it. Restoring over the *live* database is `agimaestro
    restore`'s job, not this function's: it keeps the damaged file.
    """
    if not backup_path.is_file():
        raise RuntimeError(f"Backup file does not exist: {backup_path}")

    with tempfile.TemporaryDirectory(prefix="agimaestro-restore-verify-") as tmp_dir:
        test_restore = Path(tmp_dir) / "restored.db"
        src_conn = sqlite3.connect(backup_path)
        try:
            dst_conn = sqlite3.connect(test_restore)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
        finally:
            src_conn.close()

        integrity = check_database_integrity(test_restore)
        if not integrity["ok"]:
            raise RuntimeError(f"Restored backup failed integrity check: {integrity}")

        conn = connect(test_restore)
        try:
            tables = {
                str(r[0])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            required_tables = {
                "projects",
                "audit_runs",
                "audit_snapshots",
                "candidate_findings",
                "audit_verification_runs",
                "finding_verification_results",
                "verification_dispatch_queue",
                "audit_quality_metrics",
                "findings",
                "finding_history",
                "decisions",
                "execution_approvals",
                "execution_runs",
                "finding_executions",
                "skill_inventory",
                "audit_events",
                "model_dispatches",
                "model_budget_usage",
                "model_budget_reservations",
            }
            missing = required_tables - tables
            if missing:
                raise RuntimeError(f"Restored backup is missing tables: {sorted(missing)}")
            counts = {
                t: int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
                for t in sorted(required_tables)
            }
        finally:
            conn.close()

        if restore_target is not None:
            restore_target.parent.mkdir(parents=True, exist_ok=True)
            if restore_target.exists() and not _is_sqlite_database(restore_target):
                # A target that is no database at all — the damaged file a restore exists for — cannot be written
                # through the backup API, so the verified copy replaces it beside it, in one rename. The target's own
                # -wal/-shm belong to the file being replaced: left beside the new one, SQLite would replay them onto
                # it and corrupt the copy the verification just proved good.
                _remove_sidecars(restore_target)
                _copy_file_through_sqlite(test_restore, restore_target)
            else:
                src_conn2 = sqlite3.connect(test_restore)
                try:
                    dst_conn2 = sqlite3.connect(restore_target)
                    try:
                        src_conn2.backup(dst_conn2)
                    finally:
                        dst_conn2.close()
                finally:
                    src_conn2.close()

    return {
        "verified": True,
        "backup_path": str(backup_path),
        "restored_to": str(restore_target) if restore_target else None,
        "table_counts": counts,
    }


def backup_and_verify(
    db_path: Path,
    backup_dir: Path | None = None,
    *,
    jsonl_path: Path | None = None,
    app_home: Path | None = None,
) -> dict[str, Any]:
    """`agimaestro backup`: create a verified online backup, then verify that it restores cleanly.

    The answer is :func:`verify_backup_restore`'s document — the one the command prints — so the command and the
    GUI's ``maintenance.backup`` operation cannot disagree about what a backup is (ADR 0019 §2.1).
    """
    backup_path = backup_database(db_path, backup_dir=backup_dir, jsonl_path=jsonl_path, app_home=app_home)
    return verify_backup_restore(backup_path)


def _is_sqlite_database(path: Path) -> bool:
    """Whether a file is an SQLite database SQLite can read: it opens read-only and answers a ``sqlite_master`` query.

    An empty file counts as one (SQLite creates a database in it), and a file that is not SQLite at all — the damaged
    database a restore has to replace — does not.
    """
    if not Path(path).is_file():
        return False
    try:
        conn = sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True)
    except sqlite3.Error:
        return False
    try:
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
    except sqlite3.DatabaseError:
        return False
    finally:
        conn.close()
    return True


def _verifiable_backup(home: Path) -> tuple[Path, dict[str, Any]]:
    """The newest backup in the data directory that verifies, and its verification document.

    Newest first, and every backup is verified the way `agimaestro verify-backup` verifies one: an integrity check
    and a test restore into a temporary file. A file that does not verify is skipped (it is not a restore point), and
    the ``damaged-*`` copies a restore keeps for inspection are never candidates.
    """
    from agi_maestro import paths

    root = paths.backups_dir(Path(home))
    candidates: list[tuple[float, str, Path]] = []
    if root.is_dir():
        for entry in root.rglob("*.db"):
            if entry.is_symlink() or not entry.is_file() or entry.name.startswith("damaged-"):
                continue
            try:
                candidates.append((entry.stat().st_mtime, str(entry), entry))
            except OSError:
                continue
    candidates.sort(reverse=True)
    rejected: list[str] = []
    for _modified, _name, entry in candidates:
        try:
            return entry, verify_backup_restore(entry)
        except Exception as exc:  # noqa: BLE001 - a backup that does not verify is skipped, and named
            rejected.append(f"{entry.name}: {sanitize_exception(exc)[:160]}")
    detail = "; ".join(rejected) if rejected else f"there is no backup in {root}"
    raise RuntimeError(
        f"No backup in {root} verifies, so there is nothing to restore ({detail}). "
        "`agimaestro backup` writes one when the database can still be opened."
    )


def restore_database(
    db_path: Path,
    backup_path: Path | None = None,
    *,
    app_home: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Put a verified backup in place of the database file, and migrate it forward (ADR 0005).

    This is the one path that works on a database :func:`initialize` refuses — corrupted, written by a newer version,
    or left half-migrated by a failed upgrade — so it runs before any connection to the database is opened. In order:

    1. the backup is verified (integrity, required tables, test restore) — ``backup_path`` when it is given, else the
       newest backup under ``backups/`` that verifies;
    2. a self-contained staging copy is written next to the database and integrity-checked;
    3. the damaged database is moved to ``backups/damaged-<timestamp>.db`` together with its ``-wal`` and ``-shm``
       files, because a stale write-ahead log replayed onto the restored copy corrupts it again — by rename, or by a
       copy and a delete when the backups live on another volume; a move that fails with it puts every file back;
    4. the staging copy takes the database's place in one rename, and
    5. :func:`initialize` brings the restored file to the current schema.

    A failure before step 4 leaves the database exactly as it was; the answer names the backup, the damaged file and
    the migration. The caller stops the Engine first: this function opens and replaces files, and on Windows a process
    that still holds the database makes the rename fail (which is reported, never guessed at).
    """
    from agi_maestro import paths

    db_path = Path(db_path)
    home = Path(app_home) if app_home is not None else paths.app_home()
    moment = now or datetime.now(timezone.utc)
    verification: dict[str, Any]
    if backup_path is not None:
        backup_path = Path(backup_path).expanduser()
        if not backup_path.is_file():
            raise RuntimeError(f"Backup file does not exist: {backup_path}")
        verification = verify_backup_restore(backup_path)
    else:
        backup_path, verification = _verifiable_backup(home)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    staging = db_path.with_name(db_path.name + ".restoring")
    _copy_file_through_sqlite(backup_path, staging)
    integrity = check_database_integrity(staging)
    if not integrity.get("ok"):
        staging.unlink(missing_ok=True)
        raise RuntimeError(f"The restored copy failed its integrity check: {integrity}")
    backup_root = paths.backups_dir(home)
    damaged: str | None = None
    # Every file moved aside, in the order it was moved: the undo below needs all of them, not just the database.
    moved: list[tuple[Path, Path]] = []
    if db_path.exists():
        backup_root.mkdir(parents=True, exist_ok=True)
        stamp = moment.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = backup_root / f"damaged-{stamp}.db"
        attempt = 1
        while target.exists():
            target = backup_root / f"damaged-{stamp}-{attempt}.db"
            attempt += 1
        aside_of = [(db_path, target)] + [
            (sidecar, Path(f"{target}{suffix}"))
            for sidecar, suffix in zip(_sidecar_paths(db_path), ("-wal", "-shm"))
        ]
        try:
            for original, aside in aside_of:
                if original.exists():
                    _move_file(original, aside)
                    moved.append((original, aside))
        except OSError as exc:
            staging.unlink(missing_ok=True)
            unchanged = _move_files_back(moved)
            raise RuntimeError(
                f"{db_path} could not be moved aside ({sanitize_exception(exc)[:200]}): stop the Engine "
                "(`agimaestro engine stop`) and run the restore again"
                + ("; nothing was changed." if unchanged else
                   f"; the undo failed too, so part of the database is in {backup_root} — copy it back to "
                   f"{db_path}, with its -wal and -shm, before using the installation.")
            ) from exc
        damaged = str(target)
    try:
        os.replace(staging, db_path)
    except OSError as exc:
        # Put the damaged database back with its write-ahead log and shared memory, so a refused rename neither
        # leaves the installation without a database nor drops the transactions the log still holds.
        put_back = True
        if damaged is not None:
            back_aside = [(db_path, Path(damaged))] + [
                (Path(f"{db_path}{suffix}"), Path(f"{damaged}{suffix}"))
                for suffix in ("-wal", "-shm") if Path(f"{damaged}{suffix}").exists()
            ]
            put_back = _move_files_back(back_aside)
        staging.unlink(missing_ok=True)
        state = (
            "the database is back in place, unchanged." if put_back
            else f"the damaged database is at {damaged} with its -wal and -shm; copy it back to {db_path} "
                 "before using the installation."
        )
        raise RuntimeError(
            f"{db_path} could not be replaced ({sanitize_exception(exc)[:200]}): stop the Engine "
            f"(`agimaestro engine stop`) and close the GUI, then run the restore again; {state}"
        ) from exc
    _remove_sidecars(db_path)
    migrated = initialize(db_path, backup=False)
    return {
        "restored": True,
        "database": str(db_path),
        "backup": str(backup_path),
        "damaged": damaged,
        "verification": {"table_counts": verification.get("table_counts") or {}},
        "migration": migrated,
    }


def record_model_dispatch(
    conn: sqlite3.Connection,
    *,
    task_type: str,
    task_risk: str,
    requested_model: str,
    observed_model: str | None = None,
    reasoning_level: str | None = None,
    model_identity_source: str = "UNVERIFIED",
    model_attestation_status: str = "MODEL_ATTESTATION_INCOMPLETE",
    routing_policy_version: str = "1.0.0-task-model-policy",
    audit_run_id: str | None = None,
    verification_run_id: str | None = None,
    finding_fingerprint: str | None = None,
    conversation_id: str | None = None,
    input_tokens: int = 0,
    output_tokens: int = 0,
    thinking_tokens: int = 0,
    total_tokens: int = 0,
    execution_duration: float = 0.0,
    fallback_reason: str | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    permission_capability_status: str = "READ_ONLY_UNVERIFIED",
    dispatch_status: str = "SUCCESS",
    decision_reason: str | None = None,
    idempotency_key: str | None = None,
    dispatch_id: str | None = None,
    budget_scope_id: str | None = None,
    quota_pool: str | None = None,
    budget_kind: str | None = None,
    project_key: str | None = None,
) -> str:
    """Record an LLM dispatch with complete model routing and token accounting metadata.

    ``budget_scope_id``, ``quota_pool`` and ``budget_kind`` are what the per-job budget counts by (ADR 0015 §8,
    migration 29): the Engine job's id (or the foreground CLI process's own id), the pool the candidate draws from
    and the budget kind the dispatch belongs to.

    ``project_key`` is the project the dispatch was made for (ADR 0016 §2, migration 31): the dashboard groups by
    it, and NULL means unattributed (a measurement, or a foreground command that names no project).
    """
    disp_id = dispatch_id or f"disp-{uuid.uuid4().hex[:12]}"
    conn.execute(
        """INSERT INTO model_dispatches (
            dispatch_id, audit_run_id, verification_run_id, finding_fingerprint,
            task_type, task_risk, requested_model, observed_model, reasoning_level,
            model_identity_source, model_attestation_status, routing_policy_version,
            conversation_id, input_tokens, output_tokens, thinking_tokens, total_tokens,
            execution_duration, fallback_reason, error_code, error_message,
            permission_capability_status, dispatch_status, decision_reason, idempotency_key,
            budget_scope_id, quota_pool, budget_kind, project_key
        ) VALUES (
            ?, ?, ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?, ?
        ) ON CONFLICT(idempotency_key) DO UPDATE SET
            observed_model=excluded.observed_model,
            model_attestation_status=excluded.model_attestation_status,
            input_tokens=excluded.input_tokens,
            output_tokens=excluded.output_tokens,
            thinking_tokens=excluded.thinking_tokens,
            total_tokens=excluded.total_tokens,
            execution_duration=excluded.execution_duration,
            dispatch_status=excluded.dispatch_status,
            error_code=excluded.error_code,
            error_message=excluded.error_message,
            budget_scope_id=excluded.budget_scope_id,
            quota_pool=excluded.quota_pool,
            budget_kind=excluded.budget_kind,
            project_key=excluded.project_key,
            updated_at=CURRENT_TIMESTAMP
        """,
        (
            disp_id, audit_run_id, verification_run_id, finding_fingerprint,
            task_type, task_risk, requested_model, observed_model, reasoning_level,
            model_identity_source, model_attestation_status, routing_policy_version,
            conversation_id, int(input_tokens), int(output_tokens), int(thinking_tokens), int(total_tokens),
            float(execution_duration), fallback_reason, error_code, error_message,
            permission_capability_status, dispatch_status, decision_reason, idempotency_key,
            budget_scope_id, quota_pool, budget_kind, project_key,
        ),
    )
    return disp_id


def project_key_for_run(db_path: Path, run_id: str | None) -> str | None:
    """The project an audit run belongs to, or ``None`` when the run is unknown or the database cannot be read.

    A dispatch records the project it was made for (ADR 0016 §2); a caller that only knows the run resolves it here
    instead of guessing, and a read that fails leaves the dispatch unattributed.
    """
    if not run_id or not Path(db_path).is_file():
        return None
    try:
        with connect(Path(db_path)) as conn:
            row = conn.execute("SELECT project_key FROM audit_runs WHERE run_id=?", (str(run_id),)).fetchone()
    except sqlite3.Error:
        return None
    return str(row["project_key"]) if row is not None and row["project_key"] else None


def get_model_dispatch(conn: sqlite3.Connection, dispatch_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM model_dispatches WHERE dispatch_id = ?",
        (dispatch_id,),
    ).fetchone()
    return dict(row) if row else None


def list_model_dispatches_for_run(
    conn: sqlite3.Connection,
    audit_run_id: str,
) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM model_dispatches WHERE audit_run_id = ? ORDER BY created_at ASC",
        (audit_run_id,),
    ).fetchall()
    return [dict(r) for r in rows]
