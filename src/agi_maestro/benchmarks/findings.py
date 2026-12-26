"""The E1 findings of a run's benchmark measurements (ADR 0017 §3, "Evidence: E1").

A measurement is a deterministic program result, so ``PERF-BENCH`` produces E1 findings, exactly as a tool's hits do.
This module turns the run's ``benchmark_measurements`` rows into canonical findings, following
:func:`agi_maestro.tool_runner.upsert_tool_findings`'s model:

- **one finding per measurement** whose status is ``regression``, ``budget_violation`` or
  ``regression_and_budget_violation``, with the fingerprint ``(check_id, benchmark name, metric)``;
- **no file location**: the finding is repository-scoped, so SARIF exports it with
  ``properties.scope = "repository"`` and the auto-approval policy never treats it as a located fix;
- **the text is the program's own**: the title and the evidence are built from the measurement's numbers and the
  declaration's name, metric and unit, never from repository text. The name and the metric are validated by the
  declaration's own patterns (``^[A-Za-z0-9_.-]{1,64}$`` and ``^[A-Za-z0-9_.:/\\[\\]-]{1,128}$``), so neither can carry
  Markdown or a control character;
- **the evidence is the measurement**: ``findings.benchmark_evidence_json`` carries the measurement's id, the base and
  head commits, the seed, the medians, the ratio and its MAD, the budget and whether the host was held exclusively,
  and ``benchmark_measurements.finding_id`` is set to the finding's id;
- **the same fingerprint seen again updates the finding** (new measurement id, numbers and severity), a later full run
  in which the benchmark measured ``ok`` resolves it as gone, an ``unmeasured`` benchmark leaves it as it is, and a
  diff-scope run never resolves one;
- **``execution_eligible`` is 1 when the measurement has a base commit**: the repair loop may try to fix it, and the
  recheck measures again (ADR 0017 §3). A finding with no base (a budget violation only) has no file scope and no
  measurement to compare a fix against, so it is recorded ``execution_eligible = 0`` and its fix is the owner's by
  hand; the next audit's measurement resolves it.

A ``PERF-BENCH`` finding is never auto-approved, whatever the policy (``apply_policy.finding_violations``).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any, Mapping

from agi_maestro.benchmarks import stats

# The check, its category and its evidence class (ADR 0017 §3, "Evidence: E1").
CHECK_ID = "PERF-BENCH"
CATEGORY = "performance"
EVIDENCE_CLASS = "E1"
CONFIDENCE = "CONFIRMED"
VERIFIER = "control-plane:benchmark"
# The statuses that are a finding. `ok` resolves one and `unmeasured` never is one.
FINDING_STATUSES: tuple[str, ...] = (
    stats.REGRESSION,
    stats.BUDGET_VIOLATION,
    stats.REGRESSION_AND_BUDGET_VIOLATION,
)
# The lifecycles a re-measurement never reopens: the user decided, or a learning rule suppressed it.
KEPT_LIFECYCLES: tuple[str, ...] = ("DISMISSED", "SUPPRESSED", "DEFERRED")
# The history reasons this module writes.
REASON_FOUND = "BENCHMARK_REGRESSION"
REASON_FOUND_AGAIN = "BENCHMARK_REGRESSION_AGAIN"
REASON_GONE = "BENCHMARK_MEASURED_OK"


# --- the fingerprint and the numbers ----------------------------------------------------------------------------------

def benchmark_fingerprint(project_key: str, name: str, metric: str) -> str:
    """The finding fingerprint of one benchmark: ``sha256(project_key:PERF-BENCH:name:metric)``, 32 hex digits.

    The fingerprint is ``(check_id, benchmark name, metric)`` (ADR 0017 §3): the same benchmark measured again is the
    same finding, whatever its numbers are, and two metrics of one benchmark are two findings.
    """
    seed = f"{project_key}:{CHECK_ID}:{name}:{metric}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def severity_of(measurement: Mapping[str, Any]) -> str:
    """The finding's severity, from the measurement's own numbers (ADR 0017 §3, "Severity").

    A budget violation, or a regression whose paired median ratio is at least :data:`stats.HIGH_RATIO`, is ``HIGH``; a
    smaller regression is ``MEDIUM``. The stored row keeps the status and the ratio, not the severity, so the rule is
    applied here again — it is the same rule :func:`agi_maestro.benchmarks.stats.evaluate` applied when it measured.
    """
    status = str(measurement.get("status") or "")
    if status in (stats.BUDGET_VIOLATION, stats.REGRESSION_AND_BUDGET_VIOLATION):
        return stats.HIGH
    try:
        ratio = float(measurement.get("ratio_median"))
    except (TypeError, ValueError):
        return stats.MEDIUM
    return stats.HIGH if ratio >= stats.HIGH_RATIO else stats.MEDIUM


def _number(value: Any) -> str:
    """A measurement's number as the report shows it: six significant digits, never a float's full repr."""
    if value is None or isinstance(value, bool):
        return "-"
    try:
        return f"{float(value):g}"
    except (TypeError, ValueError):
        return "-"


def _short(commit: Any) -> str:
    """A commit as the report names it: its first ten characters, or ``none``."""
    text = str(commit or "").strip()
    return text[:10] if text else "none"


def _budget_of(measurement: Mapping[str, Any]) -> dict[str, Any] | None:
    """The measurement's budget as ``{"stat", "value", "unit"}``, or ``None`` when it has none."""
    budget = measurement.get("budget")
    if budget is None:
        # A raw `benchmark_measurements` row carries the budget as JSON in `budget_json`.
        budget = measurement.get("budget_json")
    if isinstance(budget, str):
        try:
            budget = json.loads(budget)
        except ValueError:
            return None
    return dict(budget) if isinstance(budget, Mapping) else None


def _has_base(measurement: Mapping[str, Any]) -> bool:
    """Whether the measurement compared the head against a base commit (ADR 0017 §3).

    A measurement with no base checks the budget alone: nothing names the regression's origin, so the finding has no
    file scope and no fix can be measured against a base.
    """
    return bool(str(measurement.get("base_commit") or "").strip())


def finding_text(measurement: Mapping[str, Any]) -> dict[str, str]:
    """The finding's prose for one measurement: the program's numbers, never repository text.

    The title names the regression and/or the budget the head exceeds, with the medians, the base commit and the
    ratio; the evidence carries the whole measurement, so a reader can check the verdict without the database.
    """
    name = str(measurement.get("name") or "")
    metric = str(measurement.get("metric") or "")
    unit = str(measurement.get("unit") or "")
    status = str(measurement.get("status") or "")
    direction = str(measurement.get("direction") or stats.LOWER)
    base_commit = _short(measurement.get("base_commit"))
    head_commit = _short(measurement.get("head_commit"))
    base_median = _number(measurement.get("base_median"))
    head_median = _number(measurement.get("head_median"))
    ratio = _number(measurement.get("ratio_median"))
    ratio_mad = _number(measurement.get("ratio_mad"))
    seed = measurement.get("seed")
    exclusive = bool(measurement.get("exclusive"))
    budget = _budget_of(measurement)
    regressed = status in (stats.REGRESSION, stats.REGRESSION_AND_BUDGET_VIOLATION)
    violated = status in (stats.BUDGET_VIOLATION, stats.REGRESSION_AND_BUDGET_VIOLATION)
    parts: list[str] = []
    if regressed:
        parts.append(
            f"Benchmark {name} regressed: {metric} median {head_median} {unit} vs {base_median} {unit} "
            f"at {base_commit} (x{ratio})"
        )
    if violated and budget is not None:
        parts.append(
            f"Benchmark {name} exceeds its budget {budget.get('stat')} "
            f"{_number(budget.get('value'))} {budget.get('unit')}"
        )
    title = " and ".join(parts) or f"Benchmark {name} is slower than its budget"
    budget_text = (
        f"{budget.get('stat')} {_number(budget.get('value'))} {budget.get('unit')}"
        if budget is not None
        else "none"
    )
    evidence = (
        f"Measured in the container sandbox: `{name}` ({metric}) in {unit}, "
        f"{'lower' if direction == stats.LOWER else 'higher'} is better. "
        f"Base `{base_commit}`: median {base_median} {unit}; head `{head_commit}`: median {head_median} {unit}; "
        f"paired median ratio x{ratio} (MAD {ratio_mad}); seed {seed if seed is not None else '-'}; "
        f"the host was {'held exclusively' if exclusive else 'not held exclusively'}. "
        f"Budget: {budget_text}. Status: `{status}`."
    )
    return {
        "title": title,
        "evidence": evidence,
        "impact": (
            "The path the benchmark measures takes longer than it did at the base commit, or longer than the "
            "project's budget allows: the cost is paid on every request that reaches it."
        ),
        "recommendation": (
            "Find what the change added to the measured path and take it out, or bring the path back under its "
            "budget. The fix is accepted when a new measurement against the same base is not `unmeasured`, does not "
            "regress, has a paired median ratio of at most 1.05, and the head meets the budget (ADR 0017 §3)."
            if _has_base(measurement)
            else (
                "The benchmark has no base commit, so only its budget is checked and no fix can be measured against "
                "a base: the fix is the owner's by hand, and the next audit's measurement resolves it."
            )
        ),
        "acceptance_criteria": (
            "1. A new measurement against the same base is not `unmeasured`. 2. It does not regress, and its paired "
            "median ratio is at most 1.05. 3. With a budget, the head meets it. 4. The project's tests pass and the "
            "diff review approves."
        ),
        "remediation_review": (
            "Only the code on the measured path may change for this finding; the benchmark's declaration and its "
            "argv are the owner's."
        ),
        "technical_rationale": (
            f"Deterministic: the program measured `{name}` in the container sandbox, {stats.PAIRS} pairs against the "
            "base commit, and applied ADR 0017 §3's rules in order."
        ),
    }


def benchmark_evidence(measurement: Mapping[str, Any], fingerprint: str) -> str:
    """The finding's ``benchmark_evidence_json``: the measurement, as the report and a reader of the row see it."""
    budget = _budget_of(measurement)
    return json.dumps(
        {
            "check_id": CHECK_ID,
            "measurement_id": str(measurement.get("measurement_id") or ""),
            "name": str(measurement.get("name") or ""),
            "metric": str(measurement.get("metric") or ""),
            "unit": str(measurement.get("unit") or ""),
            "direction": str(measurement.get("direction") or stats.LOWER),
            "base_commit": measurement.get("base_commit"),
            "head_commit": measurement.get("head_commit"),
            "seed": measurement.get("seed"),
            "base_median": measurement.get("base_median"),
            "head_median": measurement.get("head_median"),
            "ratio_median": measurement.get("ratio_median"),
            "ratio_mad": measurement.get("ratio_mad"),
            "budget": budget,
            "status": str(measurement.get("status") or ""),
            "reason": measurement.get("reason"),
            "exclusive": bool(measurement.get("exclusive")),
            "fingerprint": fingerprint,
        },
        sort_keys=True,
        ensure_ascii=False,
    )


def evidence_of(finding: Mapping[str, Any]) -> dict[str, Any]:
    """A finding's benchmark evidence, or an empty mapping when it has none or it cannot be read."""
    raw = finding.get("benchmark_evidence_json")
    if not raw:
        return {}
    try:
        data = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


# --- the upsert -------------------------------------------------------------------------------------------------------

def _history(
    conn: Any, finding_id: str, project_key: str, run_id: str, previous: str | None, new: str, reason: str
) -> None:
    conn.execute(
        """INSERT INTO finding_history(finding_id, project_key, run_id, from_lifecycle, to_lifecycle, actor, reason)
           VALUES(?, ?, ?, ?, ?, 'control-plane', ?)""",
        (finding_id, project_key, run_id, previous, new, reason),
    )


def _rubric_source_for(resolved_profile: Any) -> str | None:
    """The rubric source that added, enabled or supplied text for ``PERF-BENCH``, or ``None`` (ADR 0016 §5)."""
    if resolved_profile is None:
        return None
    from agi_maestro import rubrics

    return rubrics.rubric_source_for(resolved_profile, CHECK_ID)


def _is_merge_survivor(row: Any) -> bool:
    """Whether the row is a merge survivor: it joined another source and was not itself merged away (ADR 0016 §4)."""
    from agi_maestro.finding_merge import merge_method_of, merged_sources

    if str(row["merged_into_finding_id"] or "").strip():
        return False
    return bool(merge_method_of(dict(row)) or merged_sources(dict(row)))


def _refresh_merged_benchmark_finding(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    finding_id: str,
    evidence_json: str,
    execution_eligible: bool,
) -> str | None:
    """Refresh the benchmark evidence of the finding a measurement was merged into (ADR 0016 §4).

    The merged finding keeps its own prose, its own check and its own lifecycle: only the measurement's evidence and
    the run that last saw it change, so a reader of the row sees the current numbers. A dismissed, suppressed or
    deferred finding stays that way, as a tool finding does. A target that is itself merged away is followed to the
    live survivor, so a chained archive is never reopened. ``execution_eligible`` is the measurement's own: a finding
    with no base commit is never eligible, because no fix can be measured against a base (ADR 0017 §3).
    """
    from agi_maestro.db import resolve_live_finding

    row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    if row is None:
        return None
    merged_into = str(row["merged_into_finding_id"] or "").strip()
    if merged_into:
        row = resolve_live_finding(conn, merged_into)
        if row is None:
            return None
        finding_id = str(row["finding_id"])
    previous = str(row["lifecycle"])
    new = previous if previous in KEPT_LIFECYCLES else "OPEN"
    conn.execute(
        """UPDATE findings SET benchmark_evidence_json=?, last_seen_run_id=?, lifecycle=?, execution_eligible=?,
               updated_at=CURRENT_TIMESTAMP WHERE finding_id=?""",
        (evidence_json, audit_run_id, new, 1 if new == "OPEN" and execution_eligible else 0, finding_id),
    )
    if previous != new:
        _history(
            conn, finding_id, project_key, audit_run_id, previous, new,
            REASON_FOUND_AGAIN if previous == "RESOLVED" else REASON_FOUND,
        )
    return finding_id


def _upsert_benchmark_finding(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    verification_run_id: str,
    snapshot_id: str | None,
    base_commit_sha: str | None,
    measurement: Mapping[str, Any],
    fingerprint: str,
    resolved_profile: Any = None,
) -> str | None:
    """Create or refresh one benchmark finding, and return its id (``None`` only when a merge target is gone).

    The caller decides whether the id is OPEN: a dismissed, suppressed or deferred finding keeps its lifecycle, and
    the measurement is still its evidence.
    """
    from agi_maestro.db import compute_finding_id, find_finding_by_alias, resolve_live_finding

    text = finding_text(measurement)
    evidence_json = benchmark_evidence(measurement, fingerprint)
    values: dict[str, Any] = {
        "finding_id": "",
        "project_key": project_key,
        "run_id": audit_run_id,
        "fingerprint": fingerprint,
        "title": text["title"],
        "category": CATEGORY,
        "check_id": CHECK_ID,
        "subcategory": str(measurement.get("name") or ""),
        "evidence_class": EVIDENCE_CLASS,
        "severity": severity_of(measurement),
        "confidence": CONFIDENCE,
        "file_path": None,
        "line_start": None,
        "line_end": None,
        "evidence": text["evidence"],
        "impact": text["impact"],
        "recommendation": text["recommendation"],
        "acceptance_criteria": text["acceptance_criteria"],
        "remediation_review": text["remediation_review"],
        "technical_rationale": text["technical_rationale"],
        "first_seen_run_id": audit_run_id,
        "last_seen_run_id": audit_run_id,
        "verification_run_id": verification_run_id,
        "verified_by_run_id": verification_run_id,
        "verifier_conversation_id": VERIFIER,
        "snapshot_id": snapshot_id,
        "base_commit_sha": base_commit_sha,
        "benchmark_evidence_json": evidence_json,
        "rubric_source": _rubric_source_for(resolved_profile),
        # A finding with no base commit has no file scope and no measurement to compare a fix against: the repair
        # loop must not try to fix it (ADR 0017 §3).
        "execution_eligible": 1 if _has_base(measurement) else 0,
    }
    existing = conn.execute(
        "SELECT * FROM findings WHERE project_key=? AND fingerprint=?", (project_key, fingerprint)
    ).fetchone()
    if existing is not None:
        merged_into = str(existing["merged_into_finding_id"] or "").strip()
        if merged_into:
            # The measurement was merged into another finding (ADR 0016 §4): refresh that finding's benchmark
            # evidence instead of reopening the archived row, which would leave an OPEN finding no listing shows.
            target = resolve_live_finding(conn, merged_into)
            if target is None:
                return None
            return _refresh_merged_benchmark_finding(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                finding_id=str(target["finding_id"]),
                evidence_json=evidence_json,
                execution_eligible=_has_base(measurement),
            )
    else:
        # The fingerprint may have been merged away under another row: `finding_aliases` resolves it to the survivor,
        # so the measurement refreshes that finding instead of inserting a row the archived one still holds.
        existing = find_finding_by_alias(conn, project_key, fingerprint)
        if existing is not None and _is_merge_survivor(existing):
            return _refresh_merged_benchmark_finding(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                finding_id=str(existing["finding_id"]),
                evidence_json=evidence_json,
                execution_eligible=_has_base(measurement),
            )
    if existing is None:
        finding_id = compute_finding_id(project_key, fingerprint)[:96]
        if conn.execute("SELECT 1 FROM findings WHERE finding_id=?", (finding_id,)).fetchone():
            finding_id = f"{finding_id[:88]}-{uuid.uuid4().hex[:6]}"
        values["finding_id"] = finding_id
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint,
                   title, category, check_id, subcategory, evidence_class, severity, confidence, file_path,
                   evidence, impact, recommendation, acceptance_criteria, remediation_review,
                   technical_rationale,
                   symbol, line_start, line_end, evidence_hash, file_blob_hash,
                   first_seen_run_id, last_seen_run_id, lifecycle,
                   verification_status, execution_eligible, remediation_safe,
                   verification_run_id, verified_by_run_id, verified_at, verifier_conversation_id,
                   evidence_validation_status, snapshot_id, base_commit_sha, model_independent,
                   benchmark_evidence_json, rubric_source
               ) VALUES(
                   :finding_id, :project_key, :run_id, :fingerprint,
                   :title, :category, :check_id, :subcategory, :evidence_class, :severity, :confidence,
                   :file_path,
                   :evidence, :impact, :recommendation, :acceptance_criteria, :remediation_review,
                   :technical_rationale,
                   NULL, :line_start, :line_end, NULL, NULL,
                   :first_seen_run_id, :last_seen_run_id, 'OPEN',
                   'VERIFIED', :execution_eligible, 1,
                   :verification_run_id, :verified_by_run_id, CURRENT_TIMESTAMP, :verifier_conversation_id,
                   'PASSED', :snapshot_id, :base_commit_sha, 1,
                   :benchmark_evidence_json, :rubric_source)""",
            values,
        )
        _history(conn, finding_id, project_key, audit_run_id, None, "OPEN", REASON_FOUND)
        return finding_id

    finding_id = str(existing["finding_id"])
    previous = str(existing["lifecycle"])
    # A dismissed, suppressed or deferred finding stays that way (the user decided, or a learning rule suppressed it,
    # ADR 0016 §5); a resolved one that is back is a regression, exactly as the tool finding handles it.
    new = previous if previous in KEPT_LIFECYCLES else "OPEN"
    values["finding_id"] = finding_id
    values["lifecycle"] = new
    # The repair loop may try to fix it only when the measurement has a base: part C2 verifies the fix by measuring
    # again against that base (ADR 0017 §3).
    values["execution_eligible"] = 1 if new == "OPEN" and _has_base(measurement) else 0
    conn.execute(
        """UPDATE findings SET run_id=:run_id, title=:title, category=:category, check_id=:check_id,
               subcategory=:subcategory, evidence_class=:evidence_class, advisory_origin=NULL, severity=:severity,
               confidence=:confidence, file_path=:file_path, line_start=:line_start, line_end=:line_end,
               evidence=:evidence, impact=:impact, recommendation=:recommendation,
               acceptance_criteria=:acceptance_criteria, remediation_review=:remediation_review,
               technical_rationale=:technical_rationale, last_seen_run_id=:last_seen_run_id,
               lifecycle=:lifecycle, verification_status='VERIFIED', execution_eligible=:execution_eligible,
               remediation_safe=1, verification_run_id=:verification_run_id,
               verified_by_run_id=:verified_by_run_id, verified_at=CURRENT_TIMESTAMP,
               verifier_conversation_id=:verifier_conversation_id, evidence_validation_status='PASSED',
               snapshot_id=:snapshot_id, base_commit_sha=:base_commit_sha, model_independent=1,
               benchmark_evidence_json=:benchmark_evidence_json, rubric_source=:rubric_source,
               updated_at=CURRENT_TIMESTAMP
           WHERE finding_id=:finding_id""",
        values,
    )
    if previous != new:
        _history(
            conn, finding_id, project_key, audit_run_id, previous, new,
            REASON_FOUND_AGAIN if previous == "RESOLVED" else REASON_FOUND,
        )
    return finding_id


def _run_is_diff_scope(run: Any) -> bool:
    """Whether the run was diff-scoped: its stored scope, or its ``scope`` column when the scope JSON is unreadable."""
    from agi_maestro.db import run_scope

    if run is None:
        return False
    if run_scope(run) is not None:
        return True
    try:
        return str(run["scope"] or "").strip() == "diff"
    except (KeyError, IndexError):
        return False


def _resolve_gone_benchmark_findings(
    conn: Any, *, project_key: str, audit_run_id: str, measured_ok: set[str]
) -> list[str]:
    """Resolve an open benchmark finding whose benchmark measured ``ok`` in this run.

    Only a full-scope run calls this: a diff-scope run did not measure the whole project, so a benchmark it did not
    measure may still be slow. ``measured_ok`` holds the fingerprints of the benchmarks that measured ``ok``; an
    ``unmeasured`` benchmark is not in it, so its finding is left exactly as it is (ADR 0017 §3).

    The finding's own fingerprint, its aliases and the fingerprint its evidence recorded all count (ADR 0016 §4): a
    merge may have changed the row's fingerprint, so the row's own value alone would never match the measurement.
    """
    from agi_maestro.finding_merge import aliases_of

    if not measured_ok:
        return []
    rows = conn.execute(
        """SELECT finding_id, fingerprint, lifecycle, check_id, benchmark_evidence_json FROM findings
           WHERE project_key=? AND lifecycle='OPEN' AND benchmark_evidence_json IS NOT NULL""",
        (project_key,),
    ).fetchall()
    resolved: list[str] = []
    for row in rows:
        evidence = evidence_of(dict(row))
        if not evidence:
            continue
        if str(evidence.get("check_id") or row["check_id"] or "") != CHECK_ID:
            continue
        own = {str(row["fingerprint"])}
        own.update(aliases_of(conn, project_key, str(row["finding_id"])))
        recorded = str(evidence.get("fingerprint") or "").strip()
        if recorded:
            own.add(recorded)
        if not own & measured_ok:
            continue
        conn.execute(
            "UPDATE findings SET lifecycle='RESOLVED', updated_at=CURRENT_TIMESTAMP WHERE finding_id=?",
            (row["finding_id"],),
        )
        _history(conn, str(row["finding_id"]), project_key, audit_run_id, "OPEN", "RESOLVED", REASON_GONE)
        resolved.append(str(row["finding_id"]))
    return resolved


def upsert_benchmark_findings(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    verification_run_id: str,
    snapshot_id: str | None,
    base_commit_sha: str | None,
    resolved_profile: Any = None,
) -> list[str]:
    """Turn the run's benchmark measurements into canonical E1 findings. Returns the ids that are OPEN.

    One finding per measurement whose status is a regression, a budget violation or both; the fingerprint is
    ``(check_id, benchmark name, metric)``, so the same benchmark measured again updates its finding instead of adding
    one. A finding whose measurement has a base commit is recorded with ``execution_eligible=1``: the repair loop may
    try to fix it, and the recheck measures again against that base (ADR 0017 §3). A finding with no base (a budget
    violation only) is recorded ``execution_eligible=0``: it has no file scope and no measurement to compare a fix
    against, so its fix is the owner's by hand and the next audit's measurement resolves it. A dismissed, suppressed
    or deferred finding keeps ``execution_eligible=0``.

    An ``unmeasured`` benchmark is never a finding and never resolves one. A later full run in which the benchmark
    measured ``ok`` resolves its finding as gone, exactly as a tool hit that disappeared; a diff-scope run never
    resolves one. ``resolved_profile`` is the run's resolved profile: it sets ``rubric_source`` when a rubric added,
    enabled or supplied text for ``PERF-BENCH``, so the automatic suppression never touches the finding (ADR 0016 §5).
    """
    run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (audit_run_id,)).fetchone()
    diff_scope = _run_is_diff_scope(run)
    rows = conn.execute(
        "SELECT * FROM benchmark_measurements WHERE run_id=? ORDER BY name, metric", (audit_run_id,)
    ).fetchall()
    open_ids: list[str] = []
    measured_ok: set[str] = set()
    for row in rows:
        measurement = dict(row)
        name = str(measurement.get("name") or "")
        metric = str(measurement.get("metric") or "")
        fingerprint = benchmark_fingerprint(project_key, name, metric)
        status = str(measurement.get("status") or "")
        if status == stats.OK:
            measured_ok.add(fingerprint)
            continue
        if status not in FINDING_STATUSES:
            continue  # unmeasured: never a finding, and it never resolves one
        finding_id = _upsert_benchmark_finding(
            conn,
            project_key=project_key,
            audit_run_id=audit_run_id,
            verification_run_id=verification_run_id,
            snapshot_id=snapshot_id,
            base_commit_sha=base_commit_sha,
            measurement=measurement,
            fingerprint=fingerprint,
            resolved_profile=resolved_profile,
        )
        if not finding_id:
            continue
        # The measurement is the finding's evidence (ADR 0017 §3): the row names the finding it belongs to.
        conn.execute(
            "UPDATE benchmark_measurements SET finding_id=? WHERE measurement_id=?",
            (finding_id, str(measurement.get("measurement_id") or "")),
        )
        lifecycle = conn.execute(
            "SELECT lifecycle FROM findings WHERE finding_id=?", (finding_id,)
        ).fetchone()
        if lifecycle is not None and str(lifecycle["lifecycle"]) == "OPEN" and finding_id not in open_ids:
            open_ids.append(finding_id)
    if not diff_scope:
        _resolve_gone_benchmark_findings(
            conn, project_key=project_key, audit_run_id=audit_run_id, measured_ok=measured_ok
        )
    return open_ids


__all__ = [
    "CATEGORY",
    "CHECK_ID",
    "CONFIDENCE",
    "EVIDENCE_CLASS",
    "FINDING_STATUSES",
    "KEPT_LIFECYCLES",
    "REASON_FOUND",
    "REASON_FOUND_AGAIN",
    "REASON_GONE",
    "VERIFIER",
    "benchmark_evidence",
    "benchmark_fingerprint",
    "evidence_of",
    "finding_text",
    "severity_of",
    "upsert_benchmark_findings",
]
