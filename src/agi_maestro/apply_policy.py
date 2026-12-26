"""Optional APPLY auto-approval policy (human-configured, terminal only).

By default every APPLY execution needs the interactive ``agimaestro authorize-execution`` confirmation. A user who
runs the auditor like a server can opt in to a policy that lets the agent start an execution without that
confirmation, but only for findings inside limits the user chose (severity, category, check, evidence class, paths,
count, daily budget, expiry). The policy is written only by ``agimaestro apply-policy set`` (interactive terminal +
typed confirmation); no MCP tool can change it. Whatever the policy allows, the result is still only a local
review branch: nothing is merged or pushed.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import sqlite3
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

GLOBAL_KEY = "*"
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
# The evidence classes auto-approval may cover (ADR 0014 §7). E4 is never eligible: an advisory has no APPLY.
ELIGIBLE_EVIDENCE_CLASSES = ("E1", "E2", "E3")
ADVISORY_EVIDENCE_CLASS = "E4"
# The checks whose findings are never auto-approved, whatever the policy (ADR 0017 §2, §3): a benchmark finding
# always, and a UI finding that cites no verified file location.
PERF_BENCH_CHECK = "PERF-BENCH"
UI_RUNTIME_CHECK = "UI-RUNTIME"
PERF_BENCH_NEVER_AUTO_APPROVED = "PERF-BENCH findings are never auto-approved (ADR 0017 §3)"
UI_RUNTIME_NO_LOCATION_NEVER_AUTO_APPROVED = (
    "a UI-RUNTIME finding without a verified file location is never auto-approved"
)

DEFAULT_POLICY: dict[str, Any] = {
    "enabled": False,
    "max_findings": 3,
    "severities": ["LOW", "MEDIUM"],
    "categories_allow": [],
    "categories_deny": [],
    "checks_allow": [],
    "checks_deny": [],
    "evidence_classes": list(ELIGIBLE_EVIDENCE_CLASSES),
    "paths_allow": [],
    "paths_deny": [".github/**", "**/.env*", "**/*.pem", "**/*.key", "**/secrets/**"],
    "max_changed_files": 5,
    "max_per_day": 3,
    "expires_at": None,
    # Findings whose verification was not independent (same model line as the primary audit, or unknown /
    # unattested models) are human-only unless this is true.
    "allow_single_model_verification": False,
    # When true, auto-approval also requires another model *family* (ADR 0011 §3): a finding verified by another
    # line of the same family is human-only. False keeps the v1 rule (another model line is enough).
    "require_family_independence": False,
}

_INT_FIELDS = ("max_findings", "max_changed_files", "max_per_day")
_LIST_FIELDS = ("severities", "categories_allow", "categories_deny", "checks_allow", "checks_deny",
                "evidence_classes", "paths_allow", "paths_deny")
_BOOL_FIELDS = ("enabled", "allow_single_model_verification", "require_family_independence")


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS apply_policies (
            project_key TEXT PRIMARY KEY,
            policy_json TEXT NOT NULL,
            updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )"""
    )
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(execution_approvals)").fetchall()}
    if cols and "policy_snapshot" not in cols:
        conn.execute("ALTER TABLE execution_approvals ADD COLUMN policy_snapshot TEXT")


def validate_policy(policy: dict[str, Any]) -> dict[str, Any]:
    """Return a normalized copy; raise ValueError on anything malformed."""
    unknown = set(policy) - set(DEFAULT_POLICY)
    if unknown:
        raise ValueError(f"Unknown policy fields: {sorted(unknown)}")
    out: dict[str, Any] = {**DEFAULT_POLICY, **policy}
    for flag in _BOOL_FIELDS:
        if not isinstance(out[flag], bool):
            raise ValueError(f"'{flag}' must be true or false.")
    for key in _INT_FIELDS:
        val = out[key]
        if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 1000):
            raise ValueError(f"'{key}' must be an integer between 0 and 1000.")
    for key in _LIST_FIELDS:
        val = out[key]
        if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
            raise ValueError(f"'{key}' must be a list of non-empty strings.")
        out[key] = [x.strip() for x in val]
    out["severities"] = [s.upper() for s in out["severities"]]
    bad = [s for s in out["severities"] if s not in SEVERITIES]
    if bad:
        raise ValueError(f"Unknown severities {bad}; allowed: {list(SEVERITIES)}.")
    out["categories_allow"] = [_norm_category(c) for c in out["categories_allow"]]
    out["categories_deny"] = [_norm_category(c) for c in out["categories_deny"]]
    out["checks_allow"] = [_norm_category(c) for c in out["checks_allow"]]
    out["checks_deny"] = [_norm_category(c) for c in out["checks_deny"]]
    out["evidence_classes"] = [_norm_category(c) for c in out["evidence_classes"]]
    bad_classes = [c for c in out["evidence_classes"] if c not in ELIGIBLE_EVIDENCE_CLASSES]
    if bad_classes:
        raise ValueError(
            f"Unknown or ineligible evidence classes {bad_classes}; allowed: {list(ELIGIBLE_EVIDENCE_CLASSES)}. "
            f"{ADVISORY_EVIDENCE_CLASS} is never eligible: an advisory cannot be applied."
        )
    for key in ("paths_allow", "paths_deny"):
        for pat in out[key]:
            _glob_regex(pat)  # raises on an invalid pattern
    exp = out["expires_at"]
    if exp is not None:
        if not isinstance(exp, str):
            raise ValueError("'expires_at' must be an ISO timestamp or null.")
        _parse_ts(exp)
    return out


def merge_changes(base: Mapping[str, Any], changes: Mapping[str, Any]) -> dict[str, Any]:
    """``base`` with the changes `agimaestro apply-policy set` takes applied, validated.

    ``changes`` holds the command's own flags: ``enable``/``disable``, ``max_findings``, ``max_changed_files``,
    ``max_per_day``, the eight comma lists (already split into lists), ``allow_single_model``/
    ``require_cross_model``, ``require_family_independence``/``allow_line_independence``, and
    ``expires_in_days``/``no_expiry``. A flag that is absent leaves the base's value alone, exactly as an absent
    command-line option does. The answer is validated, so a change the command would refuse raises ``ValueError``.

    This is the one place the command's flags become a policy: ``agimaestro apply-policy set`` and the GUI's
    ``apply_policy.set`` both call it, so the two surfaces cannot build two different policies from one change.
    """
    new = dict(base)
    if changes.get("enable"):
        new["enabled"] = True
    if changes.get("disable"):
        new["enabled"] = False
    for field in _INT_FIELDS:
        if changes.get(field) is not None:
            new[field] = changes[field]
    for field in _LIST_FIELDS:
        value = changes.get(field)
        if value is not None:
            new[field] = list(value)
    if changes.get("expires_in_days") is not None:
        new["expires_at"] = (
            datetime.now(timezone.utc) + timedelta(days=int(changes["expires_in_days"]))
        ).isoformat()
    if changes.get("no_expiry"):
        new["expires_at"] = None
    if changes.get("allow_single_model"):
        new["allow_single_model_verification"] = True
    if changes.get("require_cross_model"):
        new["allow_single_model_verification"] = False
    if changes.get("require_family_independence"):
        new["require_family_independence"] = True
    if changes.get("allow_line_independence"):
        new["require_family_independence"] = False
    return validate_policy(new)


def policy_hash(policy: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(policy, sort_keys=True).encode("utf-8")).hexdigest()


def get_policy(conn: sqlite3.Connection, project_key: str) -> tuple[dict[str, Any], str]:
    """Effective policy for a project and where it came from (project key, '*' or 'default')."""
    ensure_schema(conn)
    for key in (project_key, GLOBAL_KEY):
        row = conn.execute("SELECT policy_json FROM apply_policies WHERE project_key=?", (key,)).fetchone()
        if row:
            try:
                return validate_policy(json.loads(row[0])), key
            except (ValueError, json.JSONDecodeError):
                # A corrupted stored policy must never widen anything: treat it as disabled.
                return {**DEFAULT_POLICY, "enabled": False}, f"{key} (INVALID, disabled)"
    return dict(DEFAULT_POLICY), "default"


def list_policies(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    ensure_schema(conn)
    rows = conn.execute(
        "SELECT project_key, policy_json, updated_by, updated_at FROM apply_policies ORDER BY project_key"
    ).fetchall()
    out = []
    for r in rows:
        try:
            policy: Any = validate_policy(json.loads(r[1]))
        except (ValueError, TypeError, json.JSONDecodeError):
            policy = {"INVALID": True, "raw": str(r[1])[:200], "effective": "disabled"}
        out.append({"project_key": r[0], "policy": policy, "updated_by": r[2], "updated_at": r[3]})
    return out


def stored_policy(conn: sqlite3.Connection, project_key: str) -> dict[str, Any] | None:
    """The policy stored under exactly this key (None if absent or unreadable)."""
    ensure_schema(conn)
    row = conn.execute("SELECT policy_json FROM apply_policies WHERE project_key=?", (project_key,)).fetchone()
    if not row:
        return None
    try:
        return validate_policy(json.loads(row[0]))
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def set_policy(conn: sqlite3.Connection, project_key: str, policy: dict[str, Any], *, updated_by: str) -> dict[str, Any]:
    ensure_schema(conn)
    normalized = validate_policy(policy)
    conn.execute(
        """INSERT INTO apply_policies(project_key, policy_json, updated_by, updated_at)
           VALUES(?, ?, ?, CURRENT_TIMESTAMP)
           ON CONFLICT(project_key) DO UPDATE SET
               policy_json=excluded.policy_json, updated_by=excluded.updated_by, updated_at=CURRENT_TIMESTAMP""",
        (project_key, json.dumps(normalized, sort_keys=True), updated_by),
    )
    return normalized


def remove_policy(conn: sqlite3.Connection, project_key: str) -> bool:
    ensure_schema(conn)
    return conn.execute("DELETE FROM apply_policies WHERE project_key=?", (project_key,)).rowcount > 0


def policy_document(conn: sqlite3.Connection, project_key: str | None = None) -> dict[str, Any]:
    """What `agimaestro apply-policy show` prints: one project's effective policy and its source, or every stored
    policy and the default. One builder for the terminal and the API's read."""
    if project_key:
        policy, source = get_policy(conn, project_key)
        return {"project_key": project_key, "effective_policy": policy, "source": source}
    return {"stored": list_policies(conn), "default": DEFAULT_POLICY}


def apply_candidates(conn: sqlite3.Connection, project_key: str, run_id: str) -> list[dict[str, Any]]:
    """Findings with an active APPLY decision for the run (exactly what an authorization would cover)."""
    rows = conn.execute(
        """SELECT f.finding_id, f.severity, f.category, f.check_id, f.subcategory, f.evidence_class, f.title,
                  f.file_path, f.line_start, f.line_end, f.ui_evidence_json,
                  COALESCE(f.model_independent, 0) AS model_independent,
                  f.model_independence_level
           FROM findings f JOIN decisions d ON d.finding_id = f.finding_id
           WHERE f.project_key=? AND d.run_id=? AND d.superseded=0 AND d.decision='APPLY'
             AND f.lifecycle='OPEN'
           ORDER BY f.finding_id""",
        (project_key, run_id),
    ).fetchall()
    return [dict(r) for r in rows]


def evaluate(
    conn: sqlite3.Connection, project_key: str, run_id: str, *, now: datetime | None = None
) -> dict[str, Any]:
    """Would the policy auto-approve the run's current APPLY decisions? Returns per-finding reasons."""
    policy, source = get_policy(conn, project_key)
    now = now or datetime.now(timezone.utc)
    reasons: list[str] = []
    if not policy["enabled"]:
        reasons.append(f"auto-approval is disabled (policy: {source})")
    if policy["expires_at"] and _parse_ts(policy["expires_at"]) <= now:
        reasons.append(f"policy expired at {policy['expires_at']}")
    candidates = apply_candidates(conn, project_key, run_id)
    try:
        anomaly = conn.execute("SELECT evidence_anomaly_json FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
    except sqlite3.OperationalError:  # database not migrated yet: no anomaly can have been recorded
        anomaly = None
    if anomaly and anomaly[0]:
        reasons.append("the verifier quoted evidence that is not in the code for another finding of this run "
                       "(evidence anomaly); fixes from this run need a terminal approval")
    if not candidates:
        reasons.append("no findings have an active APPLY decision for this run")
    if len(candidates) > policy["max_findings"]:
        reasons.append(f"{len(candidates)} findings exceed max_findings={policy['max_findings']}")
    used = _auto_approvals_since(conn, project_key, now - timedelta(days=1))
    if int(used) >= policy["max_per_day"]:
        reasons.append(f"{used} auto-approvals in the last 24h reached max_per_day={policy['max_per_day']}")

    findings = []
    for f in candidates:
        f_reasons = finding_violations(policy, f)
        findings.append({**f, "allowed": not f_reasons, "reasons": f_reasons})
    blocked = [f["finding_id"] for f in findings if not f["allowed"]]
    if blocked:
        reasons.append(f"findings outside the policy: {blocked}")
    return {
        "project_key": project_key,
        "run_id": run_id,
        "eligible": not reasons,
        "reasons": reasons,
        "policy_source": source,
        "policy_hash": policy_hash(policy),
        "policy": policy,
        "auto_approvals_last_24h": int(used),
        "findings": findings,
        "warnings": unknown_label_warnings(policy),
    }


def unknown_label_warnings(policy: dict[str, Any]) -> list[str]:
    """Policy values that name neither a catalog category nor a check (ADR 0014 §7).

    In ``categories_allow`` such a value admits nothing; in ``categories_deny`` it only matches a model's own
    subcategory, which the model may word differently. ``checks_allow`` and ``checks_deny`` name check ids only, so a
    value that is not one matches nothing at all. All of them are reported so the user can rewrite the policy.
    """
    from agi_maestro.audit_catalog import CATEGORIES, load_catalog

    known_checks = {_norm_category(c["id"]) for c in load_catalog()["checks"]}
    known = {_norm_category(c) for c in CATEGORIES} | known_checks
    out: list[str] = []
    for key, effect in (("categories_allow", "admits nothing"), ("categories_deny", "matches only a model's own label")):
        for value in policy.get(key) or []:
            if _norm_category(str(value)) not in known:
                out.append(f"{key} value '{value}' is not a catalog category or check; it {effect}")
    for key in ("checks_allow", "checks_deny"):
        for value in policy.get(key) or []:
            if _norm_category(str(value)) not in known_checks:
                out.append(f"{key} value '{value}' is not a catalog check id; it matches nothing")
    return out


def _auto_approvals_since(conn: sqlite3.Connection, project_key: str, since: datetime,
                          up_to_approval: str | None = None) -> int:
    sql = """SELECT COUNT(*) FROM execution_approvals
             WHERE project_key=? AND authorized_by LIKE 'policy:%' AND status != 'REVOKED' AND created_at >= ?"""
    params: list[Any] = [project_key, since.strftime("%Y-%m-%d %H:%M:%S")]
    if up_to_approval:
        sql += " AND rowid <= (SELECT rowid FROM execution_approvals WHERE approval_id=?)"
        params.append(up_to_approval)
    return int(conn.execute(sql, params).fetchone()[0])


def _verified_ui_location(finding: Mapping[str, Any]) -> bool:
    """Whether the finding carries a file location the UI check verified against the audited commit (ADR 0017 §2).

    The predicate is :func:`agi_maestro.runtime_context.ui_findings.verified_location`, the one the finding's own
    upsert uses, applied to the finding's UI evidence: the source must be a frame of the application's own log, and
    the evidence's file and line must both be there. A hand-edited or corrupt evidence that names the source but no
    location is no verified location, whatever the row's ``file_path`` says. The row's own ``file_path`` must be there
    too, because that is the path the policy judges and the repair loop's scope reads. A caller that passes the
    location itself instead of a row's evidence is judged by the same predicate.
    """
    from agi_maestro.runtime_context.ui_findings import verified_location

    evidence: Mapping[str, Any] = {}
    raw = finding.get("ui_evidence_json")
    if raw:
        try:
            data = json.loads(str(raw))
        except (TypeError, ValueError):
            data = None
        if isinstance(data, Mapping):
            evidence = data
    if evidence:
        candidate: Mapping[str, Any] = {
            "location_source": evidence.get("location_source"),
            "file_path": evidence.get("file_path"),
            "line": evidence.get("line"),
        }
    else:
        line = finding.get("line")
        candidate = {
            "location_source": finding.get("location_source"),
            "file_path": finding.get("file_path"),
            "line": line if line is not None else finding.get("line_start"),
        }
    if verified_location(candidate) is None:
        return False
    return bool(str(finding.get("file_path") or "").strip())


def finding_violations(policy: dict[str, Any], finding: dict[str, Any]) -> list[str]:
    out: list[str] = []
    if not int(finding.get("model_independent") or 0) and not policy.get("allow_single_model_verification"):
        out.append("verified without an independent second model (terminal approval required, or "
                   "allow_single_model_verification)")
    level = str(finding.get("model_independence_level") or "").strip().upper()
    if policy.get("require_family_independence") and level != "FAMILY":
        out.append("verified without an independent model family (terminal approval required, or "
                   "require_family_independence off)")
    sev = str(finding.get("severity") or "").upper()
    if sev not in policy["severities"]:
        out.append(f"severity {sev} not in {policy['severities']}")
    # ADR 0014 §7: the category is the check's label and check_id is the program's; subcategory is the model's own
    # free text. categories_allow admits only on the program's labels, so a model cannot write its way into a policy
    # (an old-style value such as "INJECTION" matches nothing there: the policy fails closed). categories_deny blocks
    # on any label, the model's included: denying more is never a loosening.
    cat = _norm_category(str(finding.get("category") or ""))
    check = _norm_category(str(finding.get("check_id") or ""))
    sub = _norm_category(str(finding.get("subcategory") or ""))
    owned = [label for label in (cat, check) if label]
    labels = [*owned, *([sub] if sub else [])]
    if policy["categories_allow"] and not any(label in policy["categories_allow"] for label in owned):
        out.append(f"category '{cat}' (check '{check}') not in categories_allow")
    denied = next((label for label in labels if label in policy["categories_deny"]), None)
    if denied:
        out.append(f"category '{denied}' is in categories_deny")
    # ADR 0014 §7: the check id is the program's, so checks_allow and checks_deny match it exactly. An advisory (E4)
    # is never eligible, even if a policy written by hand lists it.
    if policy["checks_allow"] and check not in policy["checks_allow"]:
        out.append(f"check '{check}' not in checks_allow")
    if check and check in policy["checks_deny"]:
        out.append(f"check '{check}' is in checks_deny")
    # ADR 0014 §3: a dependency upgrade is never eligible for auto-approval. That is stricter than "major upgrades
    # only", and deliberately so: the program cannot tell a major upgrade before the fix exists.
    if check == "SEC-DEPS":
        out.append("dependency upgrades need a terminal approval (ADR 0014 §3)")
    # ADR 0017 §3: a benchmark finding is never auto-approved, whatever the policy. Its fix is accepted by measuring
    # again, and the owner decides whether that measurement is enough.
    if check == PERF_BENCH_CHECK:
        out.append(PERF_BENCH_NEVER_AUTO_APPROVED)
    # ADR 0017 §2: a UI finding that cites no verified file location is never auto-approved either. The rule keys on
    # the location's source, not on the row's file_path: only a frame of the application's own log, correlated with
    # the hit and checked against the audited commit, is a verified location. A UI finding that has one is judged by
    # the policy like any other finding.
    if check == UI_RUNTIME_CHECK and not _verified_ui_location(finding):
        out.append(UI_RUNTIME_NO_LOCATION_NEVER_AUTO_APPROVED)
    evidence_class = str(finding.get("evidence_class") or "E2").strip().upper()
    if evidence_class == ADVISORY_EVIDENCE_CLASS:
        out.append(f"evidence class {ADVISORY_EVIDENCE_CLASS} (advisory) is never eligible for auto-approval")
    elif evidence_class not in policy["evidence_classes"]:
        out.append(f"evidence class {evidence_class} not in {policy['evidence_classes']}")
    path = str(finding.get("file_path") or "")
    out.extend(path_violations(policy, [path] if path else []))
    if not path and policy["paths_allow"]:
        out.append("finding has no file path but paths_allow is set")
    return out


def path_violations(policy: dict[str, Any], paths: list[str]) -> list[str]:
    out: list[str] = []
    for p in paths:
        if _is_unsafe_path(p):
            out.append(f"path '{p}' is absolute or leaves the repository")
            continue
        norm = _norm_path(p)
        deny = next((pat for pat in policy["paths_deny"] if _glob_regex(pat).match(norm)), None)
        if deny:
            out.append(f"path '{p}' matches paths_deny '{deny}'")
        elif policy["paths_allow"] and not any(_glob_regex(pat).match(norm) for pat in policy["paths_allow"]):
            out.append(f"path '{p}' is outside paths_allow")
    return out


def changed_files_violations(policy: dict[str, Any], files: list[str]) -> list[str]:
    """Post-execution check of what the fix actually changed (the finding paths are only where it started)."""
    out = path_violations(policy, files)
    if len(files) > policy["max_changed_files"]:
        out.insert(0, f"{len(files)} changed files exceed max_changed_files={policy['max_changed_files']}")
    return out


def review_independence_violations(policy: dict[str, Any], levels: Mapping[str, str]) -> list[str]:
    """Fixes whose cross-family diff review was only line-independent (ADR 0012 §6).

    A review on another line of the writer's own family shares the writer's blind spots, so for the auto-apply
    policy it is a single-model fix: the policy refuses to deliver it unless ``allow_single_model_verification`` is
    set. A fix with no recorded review (the chat-agent flow, or a finding no review was dispatched for) is not
    judged here, and a human-approved execution never reaches this check.
    """
    if policy.get("allow_single_model_verification"):
        return []
    out: list[str] = []
    for finding_id, level in sorted(levels.items()):
        if str(level or "").strip().upper() == "LINE":
            out.append(
                f"finding {finding_id} was reviewed only at LINE independence (terminal approval required, or "
                "allow_single_model_verification)"
            )
    return out


def auto_authorize(
    db_path: Path, *, project_key: str, run_id: str, jsonl_path: Path | None = None, ttl_seconds: int = 600
) -> dict[str, Any]:
    """Authorize the run's APPLY decisions under the stored policy, or raise PermissionError with the reasons."""
    from agi_maestro import learning
    from agi_maestro.db import authorize_execution, connect, record_event

    with connect(db_path) as conn:
        ev = evaluate(conn, project_key, run_id)
    if not ev["eligible"]:
        details = [f"{f['finding_id']}: {', '.join(f['reasons'])}" for f in ev["findings"] if not f["allowed"]]
        raise PermissionError(
            "Auto-approval refused: " + "; ".join(ev["reasons"]) + ("; " + "; ".join(details) if details else "")
            + f". A human can approve in a terminal: agimaestro authorize-execution --project {project_key} "
            f"--run-id {run_id}"
        )
    ids = [str(f["finding_id"]) for f in ev["findings"]]
    res = authorize_execution(
        db_path,
        project_key=project_key,
        run_id=run_id,
        authorized_by=f"policy:{ev['policy_source']}#{ev['policy_hash'][:12]}",
        ttl_seconds=ttl_seconds,
        confirmation="AUTHORIZE_ISOLATED_WORKTREE_EXECUTION",
        jsonl_path=jsonl_path,
        expected_finding_ids=ids,  # decisions changed since the evaluation -> nothing is authorized
    )
    snapshot = {"source": ev["policy_source"], "hash": ev["policy_hash"], "policy": ev["policy"]}
    with connect(db_path) as conn:
        ensure_schema(conn)
        # Two concurrent auto-approvals can both pass the evaluation; the one that pushes the 24h count over
        # max_per_day revokes itself (counting only approvals up to and including this one).
        since = datetime.now(timezone.utc) - timedelta(days=1, minutes=1)
        if _auto_approvals_since(conn, project_key, since, up_to_approval=res["approval_id"]) > ev["policy"]["max_per_day"]:
            conn.execute("UPDATE execution_approvals SET status='REVOKED' WHERE approval_id=?", (res["approval_id"],))
            conn.commit()
            raise PermissionError(
                f"Auto-approval refused: max_per_day={ev['policy']['max_per_day']} reached by a concurrent approval."
            )
        conn.execute(
            "UPDATE execution_approvals SET policy_snapshot=? WHERE approval_id=?",
            (json.dumps(snapshot, sort_keys=True), res["approval_id"]),
        )
        record_event(
            conn,
            "EXECUTION_AUTO_AUTHORIZED",
            project_key=project_key,
            run_id=run_id,
            level="WARNING",
            details={"approval_id": res["approval_id"], "finding_ids": ids, "policy_source": ev["policy_source"],
                     "policy_hash": ev["policy_hash"],
                     # The policy's own decisions are the `policy` channel (ADR 0016 §5): learning never counts
                     # them, so an automatic approval can never teach the program to suppress a finding.
                     "channel": learning.channel_for_policy()},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return {**res, "policy_source": ev["policy_source"], "policy_hash": ev["policy_hash"]}


def approval_policy_snapshot(conn: sqlite3.Connection, approval_id: str) -> dict[str, Any] | None:
    ensure_schema(conn)
    row = conn.execute(
        "SELECT authorized_by, policy_snapshot FROM execution_approvals WHERE approval_id=?", (approval_id,)
    ).fetchone()
    if not row or not str(row[0] or "").startswith("policy:"):
        return None
    try:
        snap = json.loads(row[1]) if row[1] else None
    except json.JSONDecodeError:
        snap = None
    # Auto-approved but the snapshot is missing/corrupt: check against the strictest reading (the defaults).
    return snap if isinstance(snap, dict) and isinstance(snap.get("policy"), dict) else {
        "source": "unknown", "hash": "", "policy": dict(DEFAULT_POLICY)}


def _norm_category(value: str) -> str:
    return " ".join(value.strip().upper().split())


def _norm_path(value: str) -> str:
    p = value.replace("\\", "/").strip()
    if not p:
        return ""
    p = posixpath.normpath(p)
    while p.startswith("./"):
        p = p[2:]
    return "" if p == "." else p.lstrip("/").lower()


def _is_unsafe_path(value: str) -> bool:
    p = value.replace("\\", "/").strip()
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        return True
    norm = posixpath.normpath(p) if p else ""
    return norm == ".." or norm.startswith("../")


_GLOB_CACHE: dict[str, re.Pattern[str]] = {}


def _glob_regex(pattern: str) -> re.Pattern[str]:
    """Gitignore-like glob: '**' spans directories, '*' and '?' stay inside one segment; case-insensitive.
    A pattern without '/' matches the file name in any directory."""
    if pattern in _GLOB_CACHE:
        return _GLOB_CACHE[pattern]
    pat = _norm_path(pattern)
    if not pat:
        raise ValueError(f"Empty path pattern: {pattern!r}")
    if "/" not in pat.rstrip("/"):
        pat = "**/" + pat
    if pat.endswith("/"):
        pat += "**"
    out = []
    i = 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    rx = re.compile("^" + "".join(out) + "$")
    _GLOB_CACHE[pattern] = rx
    return rx


def _parse_ts(value: str) -> datetime:
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid timestamp {value!r}") from exc
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
