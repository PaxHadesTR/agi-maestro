from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agi_maestro.db import ALLOWED_CONFIDENCES, ALLOWED_SEVERITIES, connect

MARKDOWN_CHECKBOX_PATTERN = re.compile(r"(^\s*[-*+]\s*\[[xX ]\]|\[[xX]\])", re.MULTILINE)


def assert_not_markdown_checkbox(value: str, context: str = "input") -> None:
    """Explicitly reject Markdown checkboxes as decision or execution authorization."""
    if MARKDOWN_CHECKBOX_PATTERN.search(value or ""):
        raise RuntimeError(
            f"Rejected {context}: Markdown checkboxes ('[x]' / '[ ]') are never valid decision or execution authorization. "
            "Use structured JSON decisions via 'save-decisions' / 'agimaestro_save_decisions' followed by explicit 'authorize-execution'."
        )


# The columns and the two decision subqueries every canonical finding row carries. The listing, the finding page and
# the report read this one SELECT, so a field cannot exist on one surface and be missing from another.
CANONICAL_FINDING_SELECT = """
            SELECT
                f.finding_id, f.project_key, f.run_id, f.fingerprint, f.title, f.category,
                f.check_id, f.subcategory, f.evidence_class,
                f.advisory_origin, f.issue_url,
                f.repro_json,
                f.benchmark_evidence_json,
                f.severity, f.confidence, f.file_path, f.symbol, f.line_start, f.line_end,
                f.evidence, f.impact, f.recommendation, f.evidence_hash, f.file_blob_hash,
                f.first_seen_run_id, f.last_seen_run_id, f.lifecycle,
                f.verification_status, f.execution_eligible, f.remediation_safe, f.verification_run_id,
                f.verified_at, f.verifier_conversation_id, f.evidence_validation_status,
                f.snapshot_id, f.base_commit_sha, f.acceptance_criteria,
                f.remediation_review, f.technical_rationale, f.model_independent,
                f.model_independence_level,
                f.merge_method, f.merged_sources_json, f.merged_into_finding_id,
                f.suppression_rule_id, f.rubric_source,
                f.created_at, f.updated_at,
                (
                    SELECT d.decision FROM decisions d
                    WHERE d.finding_id = f.finding_id AND d.superseded = 0
                    ORDER BY d.decision_id DESC LIMIT 1
                ) AS active_decision,
                (
                    SELECT d.note FROM decisions d
                    WHERE d.finding_id = f.finding_id AND d.superseded = 0
                    ORDER BY d.decision_id DESC LIMIT 1
                ) AS decision_note
            FROM findings f
"""


def _canonical_row(row: Any) -> dict[str, Any]:
    """One canonical finding row as every reader shapes it: the two booleans, and where it came from."""
    finding = dict(row)
    finding["execution_eligible"] = bool(finding.get("execution_eligible"))
    finding["remediation_safe"] = bool(finding.get("remediation_safe", 1))
    finding["source_origin"] = "CANONICAL"
    return finding


def canonical_finding_row(db_path: Path, finding_id: str) -> dict[str, Any] | None:
    """One canonical finding as the listing shapes it, a merged-away one included, or ``None``.

    The listing leaves out a finding that was merged into another (``merged_into_finding_id``), because the survivor
    is what a run shows. The finding page still has to open it — it is where "merged into" is read — so this reads the
    same SELECT for one id without that filter.
    """
    with connect(db_path) as conn:
        row = conn.execute(
            CANONICAL_FINDING_SELECT + " WHERE f.finding_id = ?", (str(finding_id),)
        ).fetchone()
    return _canonical_row(row) if row is not None else None


def list_project_findings(
    db_path: Path,
    *,
    project_key: str,
    run_id: str | None = None,
    lifecycle: str | None = None,
    severity: str | None = None,
    confidence: str | None = None,
    verification_status: str | None = None,
    include_dismissed: bool = False,
    include_candidates: bool = True,
    finding_id: str | None = None,
    limit: int = 500,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Query canonical findings and candidate findings, distinguishing verification status and execution eligibility.

    ``finding_id`` limits the answer to one finding (or one candidate), which is what the finding page reads: the
    fields are the listing's own, so the two surfaces cannot disagree.
    """
    with connect(db_path) as conn:
        sql = CANONICAL_FINDING_SELECT + """
            WHERE f.project_key = ?
              AND f.merged_into_finding_id IS NULL
        """
        params: list[Any] = [project_key]
        if finding_id:
            sql += " AND f.finding_id = ?"
            params.append(str(finding_id))
        if run_id:
            sql += " AND (f.run_id = ? OR f.last_seen_run_id = ?)"
            params.extend([run_id, run_id])
        if lifecycle:
            sql += " AND f.lifecycle = ?"
            params.append(lifecycle.upper())
        elif not include_dismissed:
            # A dismissed finding and one a learning rule suppressed are both closed to the reader by default
            # (ADR 0016 §5): `include_dismissed` is what shows either of them.
            sql += " AND f.lifecycle NOT IN ('DISMISSED', 'SUPPRESSED')"
        if severity:
            sql += " AND f.severity = ?"
            params.append(severity.upper())
        if confidence:
            sql += " AND f.confidence = ?"
            params.append(confidence.upper())
        if verification_status:
            sql += " AND f.verification_status = ?"
            params.append(verification_status.upper())

        sql += """
            ORDER BY
                CASE f.severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END,
                CASE f.confidence
                    WHEN 'CONFIRMED' THEN 1
                    WHEN 'LIKELY' THEN 2
                    ELSE 3
                END,
                f.finding_id
        """
        canonical_rows = [_canonical_row(r) for r in conn.execute(sql, params).fetchall()]

        # Include unpromoted candidate/rejected/unverifiable findings when requested
        candidate_items: list[dict[str, Any]] = []
        if include_candidates:
            cand_sql = """
                SELECT c.*,
                       r.verdict, r.verified_severity, r.verified_confidence,
                       r.technical_rationale, r.corrected_claim, r.remediation_review, r.remediation_safe,
                       r.acceptance_criteria, r.evidence_validation_status,
                       r.verification_run_id AS res_verification_run_id,
                       vr.verifier_conversation_id
                FROM candidate_findings c
                LEFT JOIN finding_verification_results r
                  ON r.result_id = (SELECT r2.result_id FROM finding_verification_results r2 WHERE r2.audit_run_id = c.run_id AND r2.candidate_finding_id = c.candidate_finding_id ORDER BY r2.result_id DESC LIMIT 1)
                LEFT JOIN audit_verification_runs vr
                  ON vr.verification_run_id = r.verification_run_id
                WHERE c.project_key = ? AND c.canonical_finding_id IS NULL
                  -- An advisory the cap dropped (or a duplicate of one) stays in candidate_findings with its
                  -- verdict as status and no canonical finding: it is not an active finding, so it never lists as one.
                  AND c.status NOT IN ('ADVISORY', 'PLAUSIBLE', 'NOT_PLAUSIBLE')
            """
            cand_params: list[Any] = [project_key]
            if run_id:
                cand_sql += " AND c.run_id = ?"
                cand_params.append(run_id)
            if finding_id:
                cand_sql += " AND c.candidate_finding_id = ?"
                cand_params.append(str(finding_id))
            cand_rows = conn.execute(cand_sql, cand_params).fetchall()

            for cr in cand_rows:
                raw_st = str(cr["status"] or "CANDIDATE")
                if raw_st == "CONFIRMED":
                    mapped_v_status = "CANDIDATE"
                elif raw_st == "PARTIALLY_CONFIRMED":
                    mapped_v_status = "PARTIALLY_VERIFIED"
                elif raw_st in ("REJECTED", "UNVERIFIABLE", "STALE", "CANDIDATE"):
                    mapped_v_status = raw_st
                else:
                    mapped_v_status = "CANDIDATE"

                mapped_lc = "REJECTED" if mapped_v_status == "REJECTED" else ("STALE" if mapped_v_status == "STALE" else "OPEN")
                eff_sev = str(cr["verified_severity"] or cr["severity"])
                eff_conf = str(cr["verified_confidence"] or cr["confidence"])

                if lifecycle and mapped_lc != lifecycle.upper():
                    continue
                if severity and eff_sev != severity.upper():
                    continue
                if confidence and eff_conf != confidence.upper():
                    continue
                if verification_status and mapped_v_status != verification_status.upper():
                    continue

                candidate_items.append({
                    "finding_id": str(cr["candidate_finding_id"]),
                    "project_key": str(cr["project_key"]),
                    "run_id": str(cr["run_id"]),
                    "fingerprint": str(cr["fingerprint"]),
                    "title": str(cr["title"]),
                    "category": str(cr["category"]),
                    "check_id": str(cr["check_id"] or "LEGACY"),
                    "subcategory": cr["subcategory"],
                    "evidence_class": str(cr["evidence_class"] or "E2"),
                    # A candidate is not a canonical finding yet: it has no advisory origin, no exported issue and no
                    # repro evidence.
                    "advisory_origin": None,
                    "issue_url": None,
                    "repro_json": None,
                    "severity": eff_sev,
                    "confidence": eff_conf,
                    "file_path": cr["file_path"],
                    "symbol": cr["symbol"],
                    "line_start": cr["line_start"],
                    "line_end": cr["line_end"],
                    "evidence": str(cr["evidence"]),
                    "impact": str(cr["impact"]),
                    "recommendation": str(cr["recommendation"]),
                    "evidence_hash": cr["evidence_sha256"],
                    "file_blob_hash": cr["file_sha256"],
                    "first_seen_run_id": str(cr["run_id"]),
                    "last_seen_run_id": str(cr["run_id"]),
                    "lifecycle": mapped_lc,
                    "verification_status": mapped_v_status,
                    "execution_eligible": False,
                    "remediation_safe": bool(cr["remediation_safe"]) if "remediation_safe" in cr.keys() and cr["remediation_safe"] is not None else True,
                    "source_origin": str(cr["source_origin"] or "PRIMARY") if "source_origin" in cr.keys() else "PRIMARY",
                    "discovered_by_conversation_id": cr["discovered_by_conversation_id"] if "discovered_by_conversation_id" in cr.keys() else None,
                    "verification_run_id": cr["res_verification_run_id"],
                    "verified_at": None,
                    "verifier_conversation_id": cr["verifier_conversation_id"],
                    "evidence_validation_status": str(cr["evidence_validation_status"] or "PENDING"),
                    "snapshot_id": str(cr["snapshot_id"]),
                    "base_commit_sha": str(cr["base_commit_sha"]),
                    "acceptance_criteria": cr["acceptance_criteria"],
                    "remediation_review": cr["remediation_review"],
                    "technical_rationale": cr["technical_rationale"],
                    "created_at": str(cr["created_at"]),
                    "updated_at": str(cr["updated_at"]),
                    "active_decision": None,
                    "decision_note": None,
                })

    combined = canonical_rows + candidate_items
    # Runtime evidence (ADR 0016 §3): a finding whose location a signature maps to carries ``runtime_seen`` and ranks
    # higher inside its own severity and confidence. It only ever raises a rank: nothing is hidden or dismissed.
    from agi_maestro import learning
    from agi_maestro.runtime_signals import usage as runtime_usage

    runtime_usage.attach_runtime_seen(db_path, project_key, combined)
    # The learned rank (ADR 0016 §5): the project's history of the finding's check and similar-finding group, exposed
    # as ``learned_rank`` and used to order the findings inside their severity band. The severity stays the first key,
    # so the score never crosses a band: a CRITICAL finding and one with runtime signals keep their band.
    learning.attach_learned_rank(db_path, project_key, combined)
    canonical_rows.sort(key=learning.rank_order_key)
    candidate_items.sort(key=learning.rank_order_key)
    combined = canonical_rows + candidate_items
    start = max(0, int(offset))
    return combined[start : start + max(0, int(limit))]


# How a verification independence level reads in the report (ADR 0011 §3).
INDEPENDENCE_LEVEL_LABELS = {
    "LINE": "independent model line",
    "FAMILY": "independent model family",
}


def independence_level_text(level: Any) -> str:
    """``FAMILY`` as ``FAMILY (independent model family)``; ``UNKNOWN`` for a row written before migration 4."""
    value = str(level or "").strip().upper()
    if not value:
        return "UNKNOWN"
    label = INDEPENDENCE_LEVEL_LABELS.get(value)
    return f"{value} ({label})" if label else value


def format_location(finding: dict[str, Any]) -> str:
    file_path = finding.get("file_path") or "(repository-level)"
    line_start = finding.get("line_start")
    line_end = finding.get("line_end")
    symbol = finding.get("symbol")
    loc = file_path
    if line_start is not None and line_end is not None and line_end != line_start:
        loc = f"{file_path}:L{line_start}-L{line_end}"
    elif line_start is not None:
        loc = f"{file_path}:L{line_start}"
    if symbol:
        loc = f"{loc} (`{symbol}`)"
    return loc


# The class a finding recorded before the evidence classes existed has (ADR 0014 §7).
DEFAULT_EVIDENCE_CLASS = "E2"
ADVISORY_EVIDENCE_CLASS = "E4"
ADVISORY_NOTE = (
    "Advisories are not applied; DEFER, DISMISS or SKIP them. To turn chosen advisories into GitHub issues, export "
    "them from the run's page in the app, or run `agimaestro advisories export --project <key> --ids <id,id,...>` in "
    "a terminal; it never happens automatically."
)
# ADR 0014 §3: removing a secret from the code does not revoke it, and the program never rewrites git history. The
# note sits under every SEC-SECRETS finding, resolved by a fix or not.
SECRET_ROTATION_NOTE = (
    "Revoke and rotate this credential: removing it from the code does not revoke it, and it stays in the git "
    "history. AGI Maestro never rewrites git history."
)


def evidence_class_of(finding: dict[str, Any]) -> str:
    """The finding's evidence class; ``E2`` for a row written before the classes existed."""
    return str(finding.get("evidence_class") or DEFAULT_EVIDENCE_CLASS)


def _run_text(run: Any, key: str) -> str:
    """One text field of a run row, whether it is a dict or a ``sqlite3.Row``; empty when it is absent or NULL."""
    try:
        return str(run[key] or "").strip()
    except (KeyError, IndexError, TypeError):
        return ""


def _run_int(run: Any, key: str) -> int:
    """One integer field of a run row, whether it is a dict or a ``sqlite3.Row``; 0 when it is absent or NULL."""
    try:
        value = run[key]
    except (KeyError, IndexError, TypeError):
        return 0
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _stored_scope(run: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """The run's stored scope result and why it could not be read (empty when it was read).

    A run recorded before migration 17 has no ``scope_json``: that is not an error, it is a full-scope run.
    """
    raw = _run_text(run, "scope_json")
    if not raw:
        return None, ""
    try:
        stored = json.loads(raw)
    except ValueError as exc:
        return None, str(exc)
    if not isinstance(stored, dict):
        return None, "the stored scope is not a JSON object"
    return stored, ""


def _stopped_passes(run: dict[str, Any], db_path: Path | None) -> list[str]:
    """The passes a run's time budget stopped, from its ``PRIMARY_PASS_TIMEOUT`` events (ADR 0014 §5)."""
    run_id = _run_text(run, "run_id")
    if db_path is None or not run_id:
        return []
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                "SELECT details FROM audit_events WHERE run_id=? AND event_type='PRIMARY_PASS_TIMEOUT' "
                "ORDER BY rowid",
                (run_id,),
            ).fetchall()
    except Exception:  # noqa: BLE001 - the report must never fail on its own scope section
        return []
    keys: list[str] = []
    for row in rows:
        try:
            details = json.loads(str(row["details"] or "{}"))
        except (TypeError, ValueError):
            continue
        if not isinstance(details, dict):
            continue
        for key in details.get("passes") or []:
            if str(key) not in keys:
                keys.append(str(key))
    return keys


def _failed_passes(run: dict[str, Any], db_path: Path | None) -> list[dict[str, Any]]:
    """The passes that did not finish, from the run's ``PRIMARY_PASS_FAILED`` events (ADR 0015 §3).

    A pass that failed on a broken answer, a backend error or a provider quota is not a pass that found nothing: the
    run went on with the passes that did finish, and the report names the ones that did not, each with its checks and
    its reason, so a clean result is never mistaken for full coverage. A pass the time budget stopped is listed by
    :func:`_stopped_passes` and left out here. An event written before the pass details existed gives the pass keys
    and reasons from its ``errors`` lines.
    """
    run_id = _run_text(run, "run_id")
    if db_path is None or not run_id:
        return []
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                "SELECT details FROM audit_events WHERE run_id=? AND event_type='PRIMARY_PASS_FAILED' "
                "ORDER BY rowid",
                (run_id,),
            ).fetchall()
            # A pass that failed in one attempt and finished in a later one has run: only the last word counts.
            finished = {
                str(row["pass_name"])
                for row in conn.execute(
                    "SELECT pass_name FROM audit_primary_passes WHERE run_id=? AND status='FINISHED'", (run_id,)
                ).fetchall()
            }
    except Exception:  # noqa: BLE001 - the report must never fail on its own scope section
        return []
    timed_out = set(_stopped_passes(run, db_path)) | finished
    failed: dict[str, dict[str, Any]] = {}
    for row in rows:
        try:
            details = json.loads(str(row["details"] or "{}"))
        except (TypeError, ValueError):
            continue
        if not isinstance(details, dict):
            continue
        entries = [one for one in details.get("failed_passes") or [] if isinstance(one, dict)]
        if not entries:
            for line in details.get("errors") or []:
                key, _, reason = str(line).partition(": ")
                entries.append({"pass": key, "checks": [], "reason": reason})
        for entry in entries:
            key = str(entry.get("pass") or "").strip()
            if key and key not in timed_out:
                failed[key] = {
                    "pass": key,
                    "checks": [str(check) for check in entry.get("checks") or []],
                    "reason": str(entry.get("reason") or "").strip(),
                    "quota": bool(entry.get("quota")),
                }
    return list(failed.values())


def _repo_changed_lines(run: dict[str, Any], db_path: Path | None) -> list[str]:
    """The scope lines for a repository that changed while the primary passes ran (``AUDIT_REPO_CHANGED``).

    The run's snapshot was taken at its start; when the commit or the working tree changed until the passes
    finished, the free deterministic tools ran again on the new state and the snapshot was replaced. The report says
    so, because the scope (a diff) was computed on the earlier state.
    """
    run_id = _run_text(run, "run_id")
    if db_path is None or not run_id:
        return []
    try:
        with connect(db_path) as conn:
            rows = conn.execute(
                "SELECT details FROM audit_events WHERE run_id=? AND event_type='AUDIT_REPO_CHANGED' ORDER BY rowid",
                (run_id,),
            ).fetchall()
    except Exception:  # noqa: BLE001 - the report must never fail on its own scope section
        return []
    lines: list[str] = []
    for row in rows:
        try:
            details = json.loads(str(row["details"] or "{}"))
        except (TypeError, ValueError):
            continue
        if not isinstance(details, dict):
            continue
        tools = ", ".join(f"`{tool}`" for tool in details.get("tools_rerun") or []) or "_none_"
        lines.append(
            "- **Repository Changed During the Primary Audit:** "
            f"{details.get('reason') or details.get('code') or 'the commit or the working tree changed'} "
            f"Tools run again on the new state: {tools}."
        )
    return lines


def _scope_lines(run: dict[str, Any]) -> list[str]:
    """The scope of the run: what it diffed against, or why it audited the whole repository (ADR 0014 §5).

    A diff-scope run shows its base and the number of changed files, and how many findings the diff filter dropped.
    A full-scope run shows the reason it is full, which is the fallback reason when a diff profile fell back. An
    unreadable ``scope_json`` is a line in the section, never an exception: the user still gets the findings.
    """
    scope_value = _run_text(run, "scope") or "full"
    stored, error = _stored_scope(run)
    lines: list[str] = []
    if scope_value == "diff":
        if stored is None:
            lines.append(f"- **Scope:** `diff` — the stored scope could not be read: {error or 'no scope_json'}")
        else:
            base = str(stored.get("base") or _run_text(run, "scope_base"))
            files = stored.get("files") if isinstance(stored.get("files"), dict) else {}
            lines.append(f"- **Scope:** `diff against {base[:10]} ({len(files)} files changed)`")
        lines.append(f"- **Out-of-Scope Findings Dropped:** `{_run_int(run, 'out_of_scope_count')}`")
        return lines
    reason = str((stored or {}).get("reason") or "").strip()
    lines.append(f"- **Scope:** `full`" + (f" — {reason}" if reason else ""))
    return lines


def _json_list(raw: Any) -> list[Any]:
    """A JSON array stored in a text column, or an empty list when it cannot be read."""
    try:
        value = json.loads(str(raw or "[]"))
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _json_object(raw: Any) -> dict[str, Any]:
    """A JSON object stored in a text column, or an empty mapping when it cannot be read."""
    try:
        value = json.loads(str(raw or "{}"))
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _code_span(value: Any) -> str:
    """One untrusted string as a Markdown code span, with backticks and control characters neutralized.

    A suppression entry or excerpt is repository content: a backtick in it would end the span and let the rest of
    the line render as Markdown, so it is replaced, exactly as the report neutralizes repository text elsewhere.
    """
    from agi_maestro.rubrics import sanitize_terminal_text

    text = sanitize_terminal_text(str(value).replace("\r", "?").replace("\n", "?")).replace("`", "'")
    return f"`{text}`"


def _benchmark_scope_lines(
    run: dict[str, Any], db_path: Path | None, resolved: dict[str, Any]
) -> list[str]:
    """The ``PERF-BENCH`` check of the run: what it measured, and every benchmark it skipped or could not measure.

    The run's ``program_check_runs`` record (migration 40) says whether the check ran at all and why it did not: no
    runtime context, no declared benchmark, a busy measurement lock, or an error. The record's document says what each
    benchmark measured, so an ``unmeasured`` benchmark is listed with its reason — it is never a finding, so this is
    the only place the report can say it was not measured (ADR 0017 §3). A profile that does not list the check has
    no line, and a run recorded before this part has no record: the section says so instead of implying coverage.
    """
    from agi_maestro.benchmarks.findings import CHECK_ID

    if CHECK_ID not in [str(check) for check in resolved.get("program_checks") or []]:
        return []
    record: dict[str, Any] | None = None
    run_id = _run_text(run, "run_id")
    if db_path is not None and run_id:
        try:
            with connect(db_path) as conn:
                row = conn.execute(
                    "SELECT * FROM program_check_runs WHERE run_id=? AND check_id=?", (run_id, CHECK_ID)
                ).fetchone()
                record = dict(row) if row is not None else None
        except Exception:  # noqa: BLE001 - a missing table is a line in the section, never an exception
            record = None
    if record is None:
        return ["- **Benchmarks:** `not run` — no record for this run"]
    status = str(record.get("status") or "")
    details = _json_object(record.get("details_json"))
    if status != "RAN":
        reason = str(record.get("reason") or "").strip()
        label = "skipped" if status == "SKIPPED" else "error"
        return [f"- **Benchmarks:** `{label}`" + (f" — {reason}" if reason else "")]
    base = str(details.get("base") or "")
    head = str(details.get("head") or "")
    exclusive = "exclusive" if details.get("exclusive") else "not exclusive"
    lines = [
        f"- **Benchmarks:** `ran` — base `{base[:10] or 'none'}`, head `{head[:10] or 'none'}`, host {exclusive}"
    ]
    for entry in details.get("benchmarks") or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "")
        measured = str(entry.get("status") or "")
        severity = str(entry.get("severity") or "").strip()
        reason = str(entry.get("reason") or "").strip()
        detail = f"`{measured}`" + (f" {severity}" if severity else "") + (f" — {reason}" if reason else "")
        lines.append(f"  - `{name}`: {detail}")
    return lines


def _ui_runtime_scope_lines(
    run: dict[str, Any], db_path: Path | None, resolved: dict[str, Any]
) -> list[str]:
    """The ``UI-RUNTIME`` check of the run: what the browser saw, and why it did not run when it did not.

    The run's ``program_check_runs`` record says whether the check ran at all and why it did not: no runtime context,
    a missing browser image or asset, a stale declaration, or an error. The record's document says which pages the
    crawl visited and how many hits it found, so a run that found nothing says so instead of leaving the reader to
    wonder. A profile that does not list the check has no line.
    """
    from agi_maestro.runtime_context.ui_check import CHECK_ID

    if CHECK_ID not in [str(check) for check in resolved.get("program_checks") or []]:
        return []
    record: dict[str, Any] | None = None
    run_id = _run_text(run, "run_id")
    if db_path is not None and run_id:
        try:
            with connect(db_path) as conn:
                row = conn.execute(
                    "SELECT * FROM program_check_runs WHERE run_id=? AND check_id=?", (run_id, CHECK_ID)
                ).fetchone()
                record = dict(row) if row is not None else None
        except Exception:  # noqa: BLE001 - a missing table is a line in the section, never an exception
            record = None
    if record is None:
        return ["- **UI runtime:** `not run` — no record for this run"]
    status = str(record.get("status") or "")
    details = _json_object(record.get("details_json"))
    if status != "RAN":
        reason = str(record.get("reason") or "").strip()
        label = "skipped" if status == "SKIPPED" else "error"
        return [f"- **UI runtime:** `{label}`" + (f" — {reason}" if reason else "")]
    pages = [str(page) for page in details.get("pages") or []]
    hits = [hit for hit in details.get("hits") or [] if isinstance(hit, dict)]
    kinds: dict[str, int] = {}
    for hit in hits:
        kind = str(hit.get("kind") or "")
        kinds[kind] = kinds.get(kind, 0) + 1
    summary = ", ".join(f"{kind} {count}" for kind, count in sorted(kinds.items())) or "none"
    lines = [
        f"- **UI runtime:** `ran` — {len(pages)} page(s) crawled, {len(hits)} hit(s): {summary}"
    ]
    if details.get("truncated"):
        lines.append("  - the runner stopped at its hit cap; the list is not complete")
    return lines


def _tool_run_lines(run: dict[str, Any], db_path: Path | None, resolved: dict[str, Any]) -> list[str]:
    """The profile's tools and what each did in this run (ADR 0014 §4, steps 5a and 5b).

    Every tool of the profile is listed with its status: ``ran`` with its mode, version, hit count, the hits the
    repository suppressed, the repository configuration files that were ignored and the note the run recorded (the OSV
    database dates, a tool's warnings), or why it did not run. A tool without a record for this run is listed as not
    run, so the section never implies coverage the run did not have. Only the checks the profile asked for are named:
    a tool that serves two checks and ran for one of them must not read as if it covered both. The
    repository-suppressed hits follow as ``file:line rule``, up to 20.
    """
    from agi_maestro.tool_runner import TOOL_STATUS_LABELS, load_tools, tool_runs_for

    try:
        specs = load_tools()
    except Exception:  # noqa: BLE001 - the report must never fail on its own scope section
        return []
    wanted = [str(check_id) for check_id in resolved.get("tool_checks") or []]
    tools = [spec for spec in specs.values() if any(check in wanted for check in spec.serves)]
    if not tools:
        return ["- **Tools:** _none_"]
    records: dict[str, dict[str, Any]] = {}
    run_id = _run_text(run, "run_id")
    if db_path is not None and run_id:
        try:
            with connect(db_path) as conn:
                for record in tool_runs_for(conn, run_id):
                    records[str(record["tool"])] = record
        except Exception:  # noqa: BLE001 - a missing table is a line in the section, never an exception
            records = {}
    # The suppression files the run used, per tool (ADR 0014 §4, step 8b): an approved file is no longer an
    # ignored repository config, so the section shows it as used instead. A file the run recorded an error for was
    # never parsed, so it stays an ignored repository config and is not listed as used.
    from agi_maestro.repo_suppressions import used_suppression_files

    suppressions = resolved.get("repo_suppressions")
    lines = ["- **Tools:**"]
    suppressed: list[str] = []
    for spec in tools:
        served = ", ".join(check for check in spec.serves if check in wanted)
        record = records.get(spec.name)
        if record is None:
            lines.append(f"  - `{spec.name}` (`{served}`): `not run` — no record for this run")
            continue
        status = str(record.get("status") or "")
        label = TOOL_STATUS_LABELS.get(status, status.lower() or "unknown")
        if status != "RAN":
            reason = str(record.get("reason") or "").strip()
            lines.append(f"  - `{spec.name}` (`{served}`): `{label}`" + (f" — {reason}" if reason else ""))
            continue
        hits = _json_list(record.get("hits_json"))
        suppressed_hits = _json_list(record.get("suppressed_json"))
        ignored = [str(one) for one in _json_list(record.get("ignored_configs_json"))]
        detail = [
            str(record.get("mode") or "unknown mode"),
            f"version `{record.get('version') or '-'}`",
            f"{len(hits)} hit(s)",
        ]
        detail.append(_suppressed_by_source(suppressed_hits))
        if ignored:
            detail.append("ignored repository config: " + ", ".join(f"`{one}`" for one in ignored))
        used = sorted(used_suppression_files(suppressions, spec.name))
        if used:
            detail.append("used approved suppression file: " + ", ".join(f"`{one}`" for one in used))
        # A run's note (the OSV database dates, a tool's warnings) is part of the record, so the section shows it.
        note = str(record.get("reason") or "").strip()
        if note:
            detail.append(note)
        lines.append(f"  - `{spec.name}` (`{served}`): `{label}` — " + ", ".join(detail))
        for hit in suppressed_hits:
            if isinstance(hit, dict):
                source = str(hit.get("by") or "marker")
                location = f"{hit.get('file') or '?'}:{hit.get('line') or '?'}"
                suppressed.append(
                    f"{_code_span(location)} {_code_span(hit.get('rule') or '?')} (by {source})"
                )
    if suppressed:
        lines.append(f"- **Repository-Suppressed Hits:** {len(suppressed)}")
        for one in suppressed[:20]:
            lines.append(f"  - {one}")
    return lines


def _suppressed_by_source(suppressed_hits: list[Any]) -> str:
    """The suppressed-hit count split by its source: inline markers, then each approved file (ADR 0014 §4).

    A run recorded before the file suppressions existed has records without a ``by``: those hits were all marked
    by an inline marker, so ``marker`` is what the record means.
    """
    counts: dict[str, int] = {}
    for hit in suppressed_hits:
        if isinstance(hit, dict):
            source = str(hit.get("by") or "marker")
            counts[source] = counts.get(source, 0) + 1
    if not counts:
        return "0 repository-suppressed"
    parts: list[str] = []
    if "marker" in counts:
        parts.append(f"{counts['marker']} by inline markers")
    for source in sorted(one for one in counts if one != "marker"):
        parts.append(f"{counts[source]} by {source} (approved)")
    return "repository-suppressed: " + ", ".join(parts)


def _rubric_lines(run: dict[str, Any], resolved: dict[str, Any]) -> list[str]:
    """The rubrics of the run: what was used, the repository's state, what was refused and what was not applied.

    The run's own record (``profile_json``, ADR 0014 §6) is what it audited with, so the section shows the state the
    repository file had at run time, not the state it has now. A run recorded before rubrics existed has no record
    and shows nothing.
    """
    from agi_maestro.rubrics import RUBRICS_FILE

    record = resolved.get("rubrics")
    if not isinstance(record, dict):
        return []
    project_key = _run_text(run, "project_key")
    lines: list[str] = []
    used = [one for one in record.get("used") or [] if isinstance(one, dict)]
    if used:
        lines.append("- **Rubrics:**")
        for one in used:
            checks = ", ".join(f"`{check}`" for check in one.get("checks") or [])
            lines.append(f"  - `{one.get('source')}` `{one.get('id')}` → {checks or '_none_'}")
    else:
        lines.append("- **Rubrics:** _none_")
    user = record.get("user") if isinstance(record.get("user"), dict) else {}
    if user.get("error"):
        lines.append(f"- **Rubric Source Not Used:** `user` — {user['error']}")
    repository = record.get("repository") if isinstance(record.get("repository"), dict) else {}
    if repository.get("error"):
        lines.append(f"- **Rubric Source Not Used:** `repository` — {repository['error']}")
    state = str(repository.get("state") or "absent")
    digest = str(repository.get("hash") or "")
    if state == "approved":
        lines.append(f"- **Repository Rubrics:** `approved` (sha256 `{digest[:16]}`)")
    elif state == "absent":
        lines.append(f"- **Repository Rubrics:** `absent` — no `{RUBRICS_FILE}` at the repository root")
    else:
        command = (
            f"`agimaestro rubrics approve --project {project_key}`" if project_key
            else "`agimaestro rubrics approve --project <key>`"
        )
        lines.append(f"- **Repository Rubrics:** `{state}` — not used; approve them with {command}")
    refused = [one for one in record.get("refused") or [] if isinstance(one, dict)]
    if refused:
        lines.append(f"- **Refused Rubric Entries:** {len(refused)}")
        for one in refused[:20]:
            lines.append(f"  - `{one.get('source')}` {one.get('id') or '(no id)'}: {one.get('reason')}")
    not_applied = [one for one in record.get("not_applied") or [] if isinstance(one, dict)]
    if not_applied:
        lines.append(f"- **Rubrics Not Applied:** {len(not_applied)}")
        for one in not_applied[:20]:
            checks = ", ".join(f"`{check}`" for check in one.get("checks") or [])
            lines.append(
                f"  - `{one.get('source')}` `{one.get('id') or '(no id)'}` → {checks or '_none_'}: "
                f"{one.get('reason')}"
            )
    return lines


def _suppression_lines(run: dict[str, Any], resolved: dict[str, Any]) -> list[str]:
    """The repository suppression files of the run: their approval state, and what was refused (ADR 0014 §4).

    The run's own record (``profile_json``, step 8b) is what it honored, so the section shows the state the files
    had at run time, not the state they have now. A run recorded before the file suppressions existed has no
    record and shows nothing. A file the run could not use is listed with its error, as the rubric lines list a
    source that was not used, and every entry or excerpt is a code span with backticks neutralized.
    """
    from agi_maestro.repo_suppressions import GITLEAKSIGNORE_FILE, NOT_APPROVABLE_REASON, SEMGREPIGNORE_FILE

    record = resolved.get("repo_suppressions")
    if not isinstance(record, dict):
        return []
    project_key = _run_text(run, "project_key")
    lines: list[str] = []
    state = str(record.get("state") or "absent")
    digest = str(record.get("hash") or "")
    if state == "approved":
        lines.append(f"- **Repository Suppressions:** `approved` (sha256 `{digest[:16]}`)")
    elif state == "absent":
        lines.append(
            f"- **Repository Suppressions:** `absent` — no `{GITLEAKSIGNORE_FILE}`, `{SEMGREPIGNORE_FILE}` or ruff "
            "per-file-ignores table at the repository root"
        )
    else:
        command = (
            f"`agimaestro suppressions approve --project {project_key}`" if project_key
            else "`agimaestro suppressions approve --project <key>`"
        )
        lines.append(f"- **Repository Suppressions:** `{state}` — not used; approve them with {command}")
    refused = [one for one in record.get("refused") or [] if isinstance(one, dict)]
    if refused:
        lines.append(f"- **Refused Suppression Entries:** {len(refused)}")
        for one in refused[:20]:
            where = f"{one.get('file')}:{one.get('line')}" if one.get("line") else str(one.get("file") or "?")
            parts = [_code_span(where)]
            if one.get("entry"):
                parts.append(_code_span(one.get("entry")))
            lines.append(f"  - {' '.join(parts)}: {one.get('reason')}")
    file_errors = [one for one in record.get("file_errors") or [] if isinstance(one, dict)]
    for one in file_errors[:20]:
        lines.append(
            f"- **Suppression File Not Used:** {_code_span(one.get('path') or '?')} — {one.get('error')}"
        )
    not_approvable = [one for one in record.get("not_approvable") or [] if isinstance(one, dict)]
    if not_approvable:
        lines.append(f"- **Repository Configs Not Approvable:** {len(not_approvable)}")
        for one in not_approvable[:20]:
            lines.append(f"  - `{one.get('path')}`: {NOT_APPROVABLE_REASON}")
    return lines


def _scope_section(run: dict[str, Any], *, db_path: Path | None = None) -> list[str]:
    """The Scope section: the profile the run recorded, its passes and checks, and the scope (ADR 0014 §5).

    The run's own resolved profile (``profile_json``, migration 16) is what it audited, so it wins over the name; a
    run recorded before that column is resolved by its ``profile`` name, and a run with neither is ``standard``. A
    catalog that cannot be loaded never fails the report: the reason is written in the section instead, so the user
    still gets the findings.

    The scope, the budget and the passes the budget stopped come from the run's own record (migration 17): a
    diff-scope run shows its base, its changed-file count and the findings the diff filter dropped.

    The profile's tools come from the run's ``tool_runs`` records (migration 18): each is listed with its status, and
    the hits the repository suppressed are listed with it. E3 is recorded and shown, but nothing runs it yet: the
    section says so rather than implying the run covered it.

    The rubrics come from the run's own record too (ADR 0014 §6): the ones used, the repository file's state and
    hash, the refused entries and the rubrics that were not applied, with the reason. The repository suppression
    files come from the same record (ADR 0014 §4, step 8b): their approval state, the entries they refused, the
    files that could not be used with their error, and the repository configuration files that are not approvable
    at all.
    """
    from agi_maestro.audit_catalog import DEFAULT_PROFILE, CatalogError, resolve_profile
    from agi_maestro.audit_scope import discovery_share_seconds
    from agi_maestro.db import run_profile_json

    profile_name = _run_text(run, "profile")
    profile_hash = _run_text(run, "profile_hash")
    lines = ["## 4. Scope", ""]
    if profile_name:
        lines.append(f"- **Profile:** `{profile_name}` | **Profile Hash:** `{profile_hash or '-'}`")
    else:
        lines.append(
            f"- **Profile:** `{DEFAULT_PROFILE} (recorded before profiles)` | **Profile Hash:** `-`"
        )
        profile_name = DEFAULT_PROFILE
    stored = run_profile_json(run)
    try:
        resolved = stored if stored is not None else resolve_profile(profile_name)
    except CatalogError as exc:
        lines.append(f"- **Profile could not be resolved:** {exc}")
        lines.extend(_scope_lines(run))
        lines.append("")
        return lines
    lines.append("- **Passes:**")
    for one_pass in resolved.get("passes") or []:
        check_ids = ", ".join(f"`{check['id']}`" for check in one_pass.get("checks") or [])
        lines.append(f"  - `{one_pass['key']}` — {one_pass['title']}: {check_ids}")
    program_checks = ", ".join(f"`{check_id}`" for check_id in resolved.get("program_checks") or [])
    lines.append(f"- **Program Checks:** {program_checks or '_none_'}")
    lines.extend(_scope_lines(run))
    lines.append(f"- **Discovery Tier:** `{resolved.get('discovery_tier') or 'default'}`")
    evidence_classes = [str(one) for one in resolved.get("evidence") or []]
    evidence = ", ".join(f"`{one}`" for one in evidence_classes)
    lines.append(f"- **Evidence Classes:** {evidence or '_none_'}")
    lines.append(f"- **Time Target:** `{resolved.get('time_target_minutes') or '-'} min`")
    budget = _run_int(run, "budget_seconds")
    if not budget:
        try:
            budget = int(resolved.get("time_target_minutes") or 0) * 60
        except (TypeError, ValueError):
            budget = 0
    if budget:
        lines.append(f"- **Budget:** `{budget} s` | **Discovery Share:** `{discovery_share_seconds(budget)} s`")
    stopped = _stopped_passes(run, db_path)
    if stopped:
        lines.append(
            "- **Passes Stopped by the Time Budget:** "
            + ", ".join(f"`{key}` (stopped at the time budget)" for key in stopped)
        )
    failed_passes = _failed_passes(run, db_path)
    if failed_passes:
        lines.append(
            "- **Audit Coverage:** `PARTIAL` — "
            f"{len(failed_passes)} pass(es) did not finish, so their checks were not covered by this run"
        )
        lines.append("- **Passes That Did Not Finish:**")
        for failed in failed_passes:
            checks = ", ".join(f"`{check}`" for check in failed["checks"])
            reason = failed["reason"] or "no reason recorded"
            quota = " (provider quota exhausted)" if failed["quota"] else ""
            lines.append(
                f"  - `{failed['pass']}`{quota}: {reason}" + (f" — checks not covered: {checks}" if checks else "")
            )
    lines.extend(_repo_changed_lines(run, db_path))
    tool_checks = ", ".join(f"`{check_id}`" for check_id in resolved.get("tool_checks") or [])
    lines.append(f"- **Tool Checks:** {tool_checks or '_none_'}")
    lines.extend(_tool_run_lines(run, db_path, resolved))
    lines.extend(_benchmark_scope_lines(run, db_path, resolved))
    lines.extend(_ui_runtime_scope_lines(run, db_path, resolved))
    lines.extend(_rubric_lines(run, resolved))
    lines.extend(_suppression_lines(run, resolved))
    if "E3" in evidence_classes:
        lines.append(
            "- **E3 (reproducible evidence):** eligible findings (E2, HIGH or CRITICAL, pytest in a container) get a "
            "repro test first: red twice before the fix, green twice after"
        )
    else:
        # The profile's own evidence list is the gate the repro phase reads (ADR 0014 §3, step 7): a run that does
        # not list E3 never runs it, so the section says so instead of leaving the user to wonder why. The two lines
        # are exclusive: saying both left a standard-profile report contradicting itself.
        lines.append(
            "- **E3 (reproducible evidence):** not in this profile; use pre-release or security-deep for "
            "repro-first fixes"
        )
    lines.extend(_advisory_cap_lines(run))
    lines.append("")
    return lines


def _advisory_cap_lines(run: dict[str, Any]) -> list[str]:
    """How many advisories the run's noise cap dropped (ADR 0014 §3).

    The dropped advisories are not stored as findings, so the count is the only record of them. A run recorded before
    migration 20 has no column and shows nothing. The line names no cap value: today's ``[audit] max_advisories`` is
    not the cap the run was audited with, and printing it beside an old count stated an impossible cap.
    """
    capped = _run_int(run, "advisories_capped")
    if capped <= 0:
        return []
    return [f"- **Advisories Over the Cap:** {capped} advisories over the run's advisory cap were not kept"]


def _tool_recheck_line(finding: dict[str, Any], db_path: Path | None) -> str:
    """The tool's fix acceptance as the repair record kept it (ADR 0014 §3, step 5c).

    The repair loop stores the recheck on the attempt that passed it, and the attempt list is the finding's
    ``finding_repair_records`` row, so the report can say "re-checked with <tool> <version>: gone". A finding no
    repair loop touched, or one whose last recheck did not pass, has no line.
    """
    if db_path is None:
        return ""
    finding_id = str(finding.get("finding_id") or "").strip()
    if not finding_id:
        return ""
    try:
        with connect(db_path) as conn:
            row = conn.execute(
                """SELECT r.attempts_json FROM finding_repair_records r
                   JOIN execution_runs e ON e.exec_id = r.exec_id
                   WHERE r.finding_id=? AND e.run_id=?
                   ORDER BY r.record_id DESC LIMIT 1""",
                (finding_id, str(finding.get("run_id") or "")),
            ).fetchone()
    except Exception:  # noqa: BLE001 - a report never fails on its own record
        return ""
    if row is None:
        return ""
    for attempt in reversed(_json_list(row["attempts_json"])):
        if not isinstance(attempt, dict) or attempt.get("tool_recheck") != "passed":
            continue
        detail = attempt.get("tool_recheck_detail")
        detail = detail if isinstance(detail, dict) else {}
        tool = str(detail.get("tool") or "").strip()
        if not tool:
            continue
        version = str(detail.get("version") or "").strip()
        named = f"`{tool}`" + (f" `{version}`" if version else "")
        return f"- **Tool Re-check:** re-checked with {named}: gone"
    return ""


def repro_evidence_of(finding: dict[str, Any]) -> dict[str, Any]:
    """The finding's pinned repro evidence (``repro_json``, migration 21), or an empty mapping when it has none or it
    cannot be read (ADR 0014 §3 E3)."""
    raw = finding.get("repro_json")
    if not raw:
        return {}
    try:
        data = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _repro_line(finding: dict[str, Any]) -> str:
    """The E3 repro as the report shows it (ADR 0014 §3 E3, §4): a finding with repro evidence says the test was red
    twice before the fix and green twice after, or that the fix is still pending when only the red runs exist."""
    evidence = repro_evidence_of(finding)
    if not evidence:
        return ""
    path = str(evidence.get("path") or "").strip()
    if not path:
        return ""
    if evidence.get("green"):
        return f"- **Reproduced:** `{path}`: red twice before the fix, green twice after"
    return f"- **Reproduced:** `{path}`: red twice; fix pending"


def _measurement_number(value: Any) -> str:
    """One number of a benchmark measurement as the report shows it: six significant digits, ``-`` when absent."""
    if value is None or isinstance(value, bool):
        return "-"
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return "-"


def _benchmark_line(finding: dict[str, Any]) -> str:
    """The benchmark measurement as the report shows it (ADR 0017 §3, "Evidence: E1").

    A ``PERF-BENCH`` finding is repository-scoped, so its numbers are its evidence: the base and head commits, the
    medians, the paired ratio and its MAD, the budget, the seed and whether the host was held exclusively. A finding
    of any other check, or one whose evidence cannot be read, has no line.
    """
    from agi_maestro.benchmarks.findings import CHECK_ID, evidence_of

    if str(finding.get("check_id") or "").strip().upper() != CHECK_ID:
        return ""
    evidence = evidence_of(finding)
    if not evidence:
        return ""
    unit = str(evidence.get("unit") or "")
    direction = "lower" if str(evidence.get("direction") or "lower") == "lower" else "higher"
    budget = evidence.get("budget") if isinstance(evidence.get("budget"), dict) else None
    budget_text = (
        f"{budget.get('stat')} {budget.get('value')} {budget.get('unit')}" if budget else "none"
    )
    base = str(evidence.get("base_commit") or "")
    head = str(evidence.get("head_commit") or "")
    parts = [
        f"`{evidence.get('name')}` (`{evidence.get('metric')}`) in `{unit}`, {direction} is better",
        f"base `{base[:10] or 'none'}` median `{_measurement_number(evidence.get('base_median'))}` {unit}",
        f"head `{head[:10] or 'none'}` median `{_measurement_number(evidence.get('head_median'))}` {unit}",
        f"ratio `x{_measurement_number(evidence.get('ratio_median'))}` "
        f"(MAD `{_measurement_number(evidence.get('ratio_mad'))}`)",
        f"budget `{budget_text}`",
        f"seed `{evidence.get('seed') if evidence.get('seed') is not None else '-'}`",
        f"host `{'exclusive' if evidence.get('exclusive') else 'not exclusive'}`",
    ]
    return "- **Benchmark:** " + " | ".join(parts)


def _merge_line(finding: dict[str, Any]) -> str:
    """The merge as the report shows it (ADR 0016 §4): which method matched, and every source it joined.

    A finding that was never merged has no line. A merged one names the method (``family``, ``similarity`` or
    ``fingerprint_drift``) and each source's check, class and id, so the reader can see that the tool hit and the
    agent's finding are one defect and that the tool recheck still runs.
    """
    from agi_maestro import finding_merge

    method = finding_merge.merge_method_of(finding)
    if not method:
        return ""
    sources = finding_merge.merge_sources_text(finding)
    return f"`{method}`" + (f" — sources: {sources}" if sources else "")


def _matching_stats(run: dict[str, Any], db_path: Path | None) -> dict[str, Any] | None:
    """The matching facts the run's own finalization recorded, or ``None`` when it recorded none.

    ``verification.py`` writes them into the ``VERIFIED_REPORT_FINALIZED`` event's ``stats``: ``match_provider`` and
    ``match_model`` name the provider that really matched, ``match_threshold`` the similarity it compared against and
    ``match_fallback_reason`` why it was not the provider the stored choice names (ADR 0021 §5). The event is the
    run's own record, so the report never claims what the choice would select now.
    """
    run_id = _run_text(run, "run_id")
    if db_path is None or not run_id:
        return None
    try:
        with connect(db_path) as conn:
            row = conn.execute(
                "SELECT details FROM audit_events WHERE run_id=? AND event_type='VERIFIED_REPORT_FINALIZED' "
                "ORDER BY rowid DESC LIMIT 1",
                (run_id,),
            ).fetchone()
    except Exception:  # noqa: BLE001 - the report must never fail on its own matching section
        return None
    if row is None:
        return None
    try:
        details = json.loads(str(row["details"] or "{}"))
    except (TypeError, ValueError):
        return None
    if not isinstance(details, dict):
        return None
    stats = details.get("stats")
    return stats if isinstance(stats, dict) else None


def _matching_section(run: dict[str, Any], db_path: Path | None) -> list[str]:
    """The Matching Method section: which provider and model matched this run, and why it was not the chosen one.

    ADR 0021 §3: every report says which method matched. The facts are the run's own finalization event, so the
    section names what really served — the remote provider, the interchangeable local model or the deterministic
    method — and the reason a fallback served when one did.
    """
    lines = ["## 8. Matching Method", ""]
    stats = _matching_stats(run, db_path)
    provider = str((stats or {}).get("match_provider") or "").strip()
    if not provider:
        lines.append("_This run recorded no matching method._")
        lines.append("")
        return lines
    model = str(stats.get("match_model") or "").strip()
    threshold = stats.get("match_threshold")
    line = f"- **Provider:** `{provider}` | **Model:** `{model or '-'}`"
    if isinstance(threshold, (int, float)) and not isinstance(threshold, bool):
        line += f" | **Threshold:** `{threshold}`"
    lines.append(line)
    reason = str(stats.get("match_fallback_reason") or "").strip()
    if reason:
        lines.append(f"- **Fallback:** {reason}")
    notice = str(stats.get("merge_notice") or "").strip()
    if notice:
        lines.append(f"- **Notice:** {notice}")
    lines.append("")
    return lines


def _authorization_status_line(active_approval: dict[str, Any] | None) -> str:
    """The Execution Authorization Status as the report shows it (ADR 0015 §3).

    The row's status is what the approval was recorded as, and only the executor and the CLI turn a lapsed one into
    ``EXPIRED`` when they use it; a report regenerated from the database would otherwise show an authorization the next
    execution refuses. The renderer never writes the row: it reads ``expires_at`` and says what it sees.
    """
    if not active_approval:
        return "NOT AUTHORIZED"
    approval_id = str(active_approval.get("approval_id") or "")
    status = str(active_approval.get("status") or "")
    raw = str(active_approval.get("expires_at") or "").strip()
    if not raw:
        return f"{status} ({approval_id})"
    try:
        expires = datetime.fromisoformat(raw)
    except ValueError:
        return f"{status} ({approval_id})"
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) >= expires:
        return f"EXPIRED ({approval_id}) at {expires.isoformat()}: authorize execution again"
    return f"{status} ({approval_id}) valid until {expires.isoformat()}"


def _render_review_markdown(
    project: dict[str, Any],
    run: dict[str, Any],
    vrun: dict[str, Any] | None,
    active_approval: dict[str, Any] | None,
    all_findings: list[dict[str, Any]],
    output_path: Path | None = None,
    db_path: Path | None = None,
) -> str:
    """Pure markdown rendering logic for review report."""
    # A dismissed finding and one a learning rule suppressed are both closed (ADR 0016 §5): neither is a defect,
    # and each has its own section at the end of the report.
    active_findings = [
        f for f in all_findings
        if f["lifecycle"] not in ("DISMISSED", "SUPPRESSED") and f["verification_status"] != "REJECTED"
    ]
    # ADR 0014 §3 and §7: the defects can be acted on, the advisories (E4) cannot be applied.
    defect_findings = [f for f in active_findings if evidence_class_of(f) != ADVISORY_EVIDENCE_CLASS]
    advisory_findings = [f for f in active_findings if evidence_class_of(f) == ADVISORY_EVIDENCE_CLASS]
    rejected_findings = [f for f in all_findings if f["verification_status"] == "REJECTED"]
    single_model = sum(1 for f in active_findings if f.get("model_independent") == 0)
    dismissed_findings = [f for f in all_findings if f["lifecycle"] == "DISMISSED"]
    suppressed_findings = [f for f in all_findings if f["lifecycle"] == "SUPPRESSED"]

    # Build Severity x Confidence matrix for active findings
    matrix: dict[str, dict[str, int]] = {
        sev: {conf: 0 for conf in ALLOWED_CONFIDENCES} for sev in ALLOWED_SEVERITIES
    }
    for f in active_findings:
        matrix[f["severity"]][f["confidence"]] += 1

    from agi_maestro.verification import ADVISORY_ORIGIN_LABELS, derive_verification_trust
    from agi_maestro.runtime_signals import usage as runtime_usage

    v_state = vrun["status"] if vrun else "NOT_STARTED"
    v_conv = vrun["verifier_conversation_id"] if vrun and vrun["verifier_conversation_id"] else "PENDING"
    trust = derive_verification_trust(run, vrun, db_path=db_path)

    project_key = str(project.get("project_key", ""))
    run_id = str(run.get("run_id", ""))

    lines: list[str] = [
        f"# AGI Maestro Review Report — `{project['display_name']}` (`{project_key}`)",
        "",
        f"- **Run ID:** `{run_id}`",
        f"- **Run Status:** `{run['status']}`",
        f"- **Second-Pass Verification Status:** `{v_state}` (Verifier Conversation: `{v_conv}`)",
        f"- **Verification Independence:** Conversation Independence Verified: `{trust['conversation_independence_verified']}` | Model Independence Status: `{trust['model_independence_status']}` (`{trust['verification_trust_mode']}`) | Independence Level: `{independence_level_text(trust['model_independence_level'])}` | Primary Attestation: `{trust['primary_attestation_status']}` | Verifier Attestation: `{trust['verifier_attestation_status']}`",
        *([f"- **Single-Model Findings:** {single_model} active finding(s) were verified without model independence; "
           "the auto-approval policy skips them."] if single_model else []),
        f"- **Repository:** `{project['repo_path']}`",
        f"- **Snapshot ID:** `{run['snapshot_id'] or 'N/A'}`",
        f"- **Base Commit:** `{run['base_commit'] or 'N/A'}`",
        f"- **Working Tree Hash:** `{run['working_tree_hash'] or 'N/A'}`",
        f"- **Active Findings:** `{len(active_findings)}` | **Rejected by Verifier:** `{len(rejected_findings)}` | **Suppressed Dismissed Duplicates:** `{len(dismissed_findings)}` | **Suppressed by a Learning Rule:** `{len(suppressed_findings)}`",
        f"- **Execution Authorization Status:** `{_authorization_status_line(active_approval)}`",
        "",
        "> [!IMPORTANT]",
        "> **Mandatory Two-Pass Verification & Two-Step Execution Governance:**",
        "> 1. **Second-Pass Verification Gate:** Primary findings are non-executable candidates until verified in a separate Antigravity conversation, validated by the deterministic Evidence Verification Gate, and canonically finalized (`READY_FOR_REVIEW`).",
        "> 2. **Save Decisions (`APPLY` | `DEFER` | `DISMISS` | `SKIP`):** Only canonically `VERIFIED` findings with `execution_eligible=True` can receive `APPLY`. Saving decisions does not execute code changes.",
        "> 3. **Authorize Execution:** Execution in an isolated Git worktree requires a separate, explicit authorization command (`authorize-execution` or MCP `agimaestro_authorize_execution`).",
        "> 4. **No Checkbox Authorization:** Editing or checking Markdown checkboxes in this file is informational only and **never** authorizes code execution.",
        "",
        "## 1. Severity vs. Confidence Matrix (Active Findings)",
        "",
        "| Severity \\ Confidence | `CONFIRMED` | `LIKELY` | `SPECULATIVE` | **Total** |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for sev in ALLOWED_SEVERITIES:
        c_conf = matrix[sev]["CONFIRMED"]
        c_like = matrix[sev]["LIKELY"]
        c_spec = matrix[sev]["SPECULATIVE"]
        total = c_conf + c_like + c_spec
        lines.append(f"| **{sev}** | {c_conf} | {c_like} | {c_spec} | **{total}** |")

    lines.extend(["", "## 2. Defects (E1-E3)", ""])
    if not defect_findings:
        lines.append("_No active defects for this audit run._")
    else:
        for idx, f in enumerate(defect_findings, start=1):
            decision_badge = f["active_decision"] or "UNDECIDED"
            v_badge = f.get("verification_status", "LEGACY_UNVERIFIED")
            elig_badge = "YES" if f.get("execution_eligible") else "NO"
            indep_badge = {1: "YES", 0: "NO"}.get(f.get("model_independent"), "UNKNOWN")
            indep_level = independence_level_text(f.get("model_independence_level"))
            lines.extend([
                f"### [{idx}] `{f['finding_id']}` — {f['title']}",
                f"- **Verification Status:** `{v_badge}` | **Execution Eligible:** `{elig_badge}` | **Model-Independent:** `{indep_badge}` (`{indep_level}`) | **Evidence Gate:** `{f.get('evidence_validation_status', 'UNCHECKED')}`",
                f"- **Severity:** `{f['severity']}` | **Confidence:** `{f['confidence']}` | **Check:** `{f.get('check_id') or 'LEGACY'}` | **Evidence Class:** `{evidence_class_of(f)}` | **Category:** `{f['category']}` | **Subcategory:** `{f.get('subcategory') or '-'}`",
                f"- **Lifecycle:** `{f['lifecycle']}` | **Saved Decision:** `{decision_badge}`"
                + (f" ({f['decision_note']})" if f.get("decision_note") else ""),
                f"- **Fingerprint:** `{f['fingerprint']}`",
                f"- **Location:** {format_location(f)}",
                *([f"- **Merged:** {_merge_line(f)}"] if _merge_line(f) else []),
                *([f"- **Runtime Evidence:** {runtime_usage.runtime_seen_text(f.get('runtime_seen'))}"]
                  if f.get("runtime_seen") else []),
                *([f"- **After-Deploy Watch:** {runtime_usage.watch_text(f.get('runtime_watch'))}"]
                  if f.get("runtime_watch") else []),
                f"- **Evidence:** {f['evidence']}",
                f"- **Impact:** {f['impact']}",
                f"- **Recommendation:** {f['recommendation']}",
            ])
            if not f.get("remediation_safe", True):
                lines.extend([
                    "> [!WARNING]",
                    "> **Remediation Proposal Rejected as Unsafe:** The proposed fix was rejected as unsafe or regression-inducing by the verifier. Automated execution is blocked (`execution_eligible: NO`). Manual remediation required.",
                ])
            if f.get("technical_rationale"):
                lines.append(f"- **Verifier Technical Rationale:** {f['technical_rationale']}")
            if f.get("remediation_review"):
                lines.append(f"- **Remediation Review:** {f['remediation_review']}")
            if f.get("acceptance_criteria"):
                lines.append(f"- **Acceptance Criteria:** {f['acceptance_criteria']}")
            recheck = _tool_recheck_line(f, db_path)
            if recheck:
                lines.append(recheck)
            repro_line = _repro_line(f)
            if repro_line:
                lines.append(repro_line)
            benchmark_line = _benchmark_line(f)
            if benchmark_line:
                lines.append(benchmark_line)
            # ADR 0014 §3: a secret is revoked and rotated by the user, whether the fix removed it or not.
            if str(f.get("check_id") or "").strip().upper() == "SEC-SECRETS":
                lines.extend(["> [!WARNING]", f"> {SECRET_ROTATION_NOTE}"])
            lines.append("")

    lines.extend(["## 3. Advisories (E4)", "", ADVISORY_NOTE, ""])
    if not advisory_findings:
        lines.append("_No advisories for this audit run._")
    else:
        for f in advisory_findings:
            origin = str(f.get("advisory_origin") or "").strip()
            origin_text = ADVISORY_ORIGIN_LABELS.get(origin, "came in as an advisory")
            lines.extend([
                f"### `{f['finding_id']}` — {f['title']}",
                f"- **Origin:** {origin_text} | **Check:** `{f.get('check_id') or 'LEGACY'}` "
                f"| **Category:** `{f['category']}` | **Evidence Class:** `{evidence_class_of(f)}`",
                f"- **Verified Severity:** `{f['severity']}` | **Confidence:** `{f['confidence']}` "
                f"| **Verification Status:** `{f.get('verification_status', 'LEGACY_UNVERIFIED')}`",
                f"- **Location:** {format_location(f)}",
                f"- **Impact:** {f['impact']}",
                f"- **Recommendation:** {f['recommendation']}",
            ])
            if f.get("issue_url"):
                lines.append(f"- **Exported Issue:** {f['issue_url']}")
            lines.append("")
    lines.append("")

    lines.extend(_scope_section(run, db_path=db_path))

    anomaly_raw = run["evidence_anomaly_json"] if "evidence_anomaly_json" in run.keys() else None
    if anomaly_raw:
        try:
            anomaly = json.loads(anomaly_raw)
        except (TypeError, ValueError):
            anomaly = {}
        lines.extend([
            "## Evidence Anomaly",
            "",
            "> [!WARNING]",
            "> The verifier quoted evidence that could not be found in the code for the findings below. They were",
            "> rejected individually; the remaining findings of this run are kept, but they can only be fixed with a",
            "> terminal approval (no auto-approval). Re-run the audit with `audit-now` if in doubt.",
            "",
        ])
        for fid, info in sorted(anomaly.items()):
            lines.append(f"- **`{fid}`** — {info.get('title', '')} (`{info.get('file_path', '')}`): "
                         f"`{info.get('code', '')}` {info.get('reason', '')}")
        lines.append("")

    lines.extend(["## 5. Rejected Candidate Claims", ""])
    if not rejected_findings:
        lines.append("_No candidate claims were rejected in this run._")
    else:
        for f in rejected_findings:
            lines.append(
                f"- **`{f['finding_id']}`** (`REJECTED`) — {f['title']} at {format_location(f)}"
                + (f" — _Rationale:_ {f['technical_rationale']}" if f.get("technical_rationale") else "")
            )

    lines.extend(["", "## 6. Suppressed Dismissed Findings", ""])
    if not dismissed_findings:
        lines.append("_No dismissed findings were suppressed in this run._")
    else:
        lines.append(
            "These findings matched a previously `DISMISSED` fingerprint with no material code or evidence changes and remain suppressed:"
        )
        lines.append("")
        for f in dismissed_findings:
            lines.append(
                f"- **`{f['finding_id']}`** (`{f['severity']}` / `{f['confidence']}`) — {f['title']} at {format_location(f)}"
            )

    # The learning rules' own section (ADR 0016 §5): a suppressed finding is still created and still shown here,
    # never among the defects, and the rule that suppressed it is named so it can be undone.
    lines.extend(["", "## 7. Suppressed by a Learning Rule", ""])
    if not suppressed_findings:
        lines.append("_No finding was suppressed by a learning rule in this run._")
    else:
        lines.append(
            "These findings match a pattern the user dismissed at least three times over at least two runs and never "
            "applied. They are still created and still listed here; `agimaestro learning rules` shows the rules and "
            "`agimaestro learning undo <rule_id>` reopens them."
        )
        lines.append("")
        for f in suppressed_findings:
            rule_id = str(f.get("suppression_rule_id") or "").strip()
            lines.append(
                f"- **`{f['finding_id']}`** (`{f['severity']}` / `{f['confidence']}`) — {f['title']} at "
                f"{format_location(f)}"
                + (f" — rule `{rule_id}` (`agimaestro learning undo {rule_id}`)" if rule_id else "")
            )

    lines.extend(_matching_section(run, db_path))

    report_text = "\n".join(lines).rstrip() + "\n"
    from agi_maestro.redaction import redact_report_text

    report_text = redact_report_text(report_text)  # evidence quotes may contain live secrets from the audited code
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(report_text, encoding="utf-8")
    return report_text


def refresh_run_report(db_path: Path, *, project_key: str, run_id: str) -> Path | None:
    """Write a finalized run's report file again from the database, or answer ``None`` when the run has no file."""
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT report_path FROM audit_runs WHERE run_id=? AND project_key=?", (run_id, project_key)
        ).fetchone()
    stored = str(row["report_path"] or "").strip() if row is not None else ""
    if not stored:
        return None
    folder = Path(stored)
    target = folder / "review-report.md" if folder.is_dir() else folder
    if not target.is_file():
        return None  # the retention removed it, or it was never written: a refresh never brings one back
    generate_review_report(db_path, project_key=project_key, run_id=run_id, output_path=target)
    return target


def generate_review_report(
    db_path: Path,
    *,
    project_key: str,
    run_id: str,
    output_path: Path | None = None,
) -> str:
    """Render a comprehensive Markdown review report distinguishing verification status, severity, and confidence."""
    with connect(db_path) as conn:
        project = conn.execute(
            "SELECT * FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()
        if not project:
            raise RuntimeError(f"Unknown project: {project_key}")
        run = conn.execute(
            "SELECT * FROM audit_runs WHERE run_id=? AND project_key=?",
            (run_id, project_key),
        ).fetchone()
        if not run:
            raise RuntimeError(f"Unknown audit run '{run_id}' for project '{project_key}'.")
        vrun = conn.execute(
            "SELECT * FROM audit_verification_runs WHERE audit_run_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        active_approval = conn.execute(
            """SELECT approval_id, approved_finding_ids, status, expires_at
               FROM execution_approvals
               WHERE project_key=? AND run_id=? AND status='AUTHORIZED'
               ORDER BY created_at DESC, rowid DESC LIMIT 1""",
            (project_key, run_id),
        ).fetchone()

    all_findings = list_project_findings(
        db_path,
        project_key=project_key,
        run_id=run_id,
        include_dismissed=True,
        include_candidates=True,
        limit=1_000_000,  # the review report lists every finding
    )
    return _render_review_markdown(
        project=dict(project),
        run=dict(run),
        vrun=dict(vrun) if vrun else None,
        active_approval=dict(active_approval) if active_approval else None,
        all_findings=all_findings,
        output_path=output_path,
        db_path=db_path,
    )
