/**
 * View-model mappings for the Run and report screen (/ui/runs/<run_id>).
 *
 * Wire field names match the real builders:
 * - GET /api/v1/runs/<run_id>: EngineApi.run_document() (audit_runs row)
 * - GET /api/v1/findings?run_id=...: EngineApi.findings_document() /
 *   review.list_project_findings() / learning.attach_learned_rank() /
 *   runtime_signals.usage.attach_runtime_seen()
 */

export const RUN_KEYS = Object.freeze({
  root: Object.freeze({
    runId: "run_id",
    projectKey: "project_key",
    triggerSource: "trigger_source",
    status: "status",
    baseCommit: "base_commit",
    startedAt: "started_at",
    finishedAt: "finished_at",
    primaryModel: "primary_model",
    primaryModelAttestation: "primary_model_attestation",
    profile: "profile",
    scope: "scope",
    scopeBase: "scope_base",
    scopeJson: "scope_json",
    outOfScopeCount: "out_of_scope_count",
    advisoriesCapped: "advisories_capped",
    engineJobId: "engine_job_id",
    error: "error",
    reportPath: "report_path",
    reportPublication: "report_publication",
    activeApplyCount: "active_apply_count",
  }),
});

export const REPORT_PUBLICATION_KEYS = Object.freeze({
  publication: Object.freeze({
    status: "status",
    path: "path",
    branch: "branch",
    commitSha: "commit_sha",
    jobId: "job_id",
    error: "error",
    publishedAt: "published_at",
  }),
});

export const FINDINGS_KEYS = Object.freeze({
  root: Object.freeze({
    projectKey: "project_key",
    runId: "run_id",
    count: "count",
    offset: "offset",
    nextOffset: "next_offset",
    findings: "findings",
  }),
  finding: Object.freeze({
    findingId: "finding_id",
    projectKey: "project_key",
    runId: "run_id",
    title: "title",
    category: "category",
    checkId: "check_id",
    evidenceClass: "evidence_class",
    advisoryOrigin: "advisory_origin",
    issueUrl: "issue_url",
    severity: "severity",
    confidence: "confidence",
    filePath: "file_path",
    symbol: "symbol",
    lineStart: "line_start",
    lineEnd: "line_end",
    lifecycle: "lifecycle",
    verificationStatus: "verification_status",
    executionEligible: "execution_eligible",
    remediationSafe: "remediation_safe",
    activeDecision: "active_decision",
    decisionNote: "decision_note",
    sourceOrigin: "source_origin",
    learnedRank: "learned_rank",
    runtimeSeen: "runtime_seen",
    updatedAt: "updated_at",
  }),
  learnedRank: Object.freeze({
    score: "score",
    basis: "basis",
    applies: "applies",
    dismissals: "dismissals",
    projectDecisions: "project_decisions",
    globalApplies: "global_applies",
    globalDismissals: "global_dismissals",
  }),
  runtimeSeen: Object.freeze({
    count: "count",
    lastSeenAt: "last_seen_at",
    signatures: "signatures",
  }),
});

const SEVERITY_ORDER = {
  CRITICAL: 1,
  HIGH: 2,
  MEDIUM: 3,
  LOW: 4,
};

function asObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : null;
}

function asText(value) {
  if (value === null || value === undefined) {
    return "";
  }
  return String(value).trim();
}

function finiteNumber(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function severityRank(severity) {
  const key = String(severity || "").toUpperCase();
  return Object.prototype.hasOwnProperty.call(SEVERITY_ORDER, key) ? SEVERITY_ORDER[key] : 9;
}

export function extractRunExecutionApproval(rawDoc) {
  const root = asObject(rawDoc);
  if (!root) {
    return null;
  }
  const candidate =
    asObject(root.execution_approval) ||
    asObject(root.pending_approval) ||
    asObject(root.active_approval) ||
    asObject(root.approval);
  if (candidate) {
    const status = asText(candidate.status).toUpperCase();
    if (status && status !== "AUTHORIZED") {
      return null;
    }
    if (candidate.consumed_at) {
      return null;
    }
    const expiresAt = candidate.expires_at || null;
    if (expiresAt) {
      const parsed = Date.parse(String(expiresAt));
      if (!Number.isNaN(parsed) && parsed <= Date.now()) {
        return null;
      }
    }
    const approvalId = asText(candidate.approval_id);
    if (approvalId || status === "AUTHORIZED" || candidate.exists === true) {
      return {
        approvalId,
        status: status || "AUTHORIZED",
        expiresAt,
        approvedFindingIds: Array.isArray(candidate.approved_finding_ids)
          ? candidate.approved_finding_ids.map((id) => asText(id)).filter(Boolean)
          : [],
      };
    }
  }
  if (root.has_execution_approval === true || root.has_approval === true) {
    return {
      approvalId: asText(root.approval_id),
      status: "AUTHORIZED",
      expiresAt: root.approval_expires_at || null,
      approvedFindingIds: [],
    };
  }
  const approvalId = asText(root.approval_id);
  if (approvalId) {
    return {
      approvalId,
      status: "AUTHORIZED",
      expiresAt: root.approval_expires_at || null,
      approvedFindingIds: [],
    };
  }
  if (asText(root[RUN_KEYS.root.status]).toUpperCase() === "APPROVED") {
    return {
      approvalId: "",
      status: "AUTHORIZED",
      expiresAt: null,
      approvedFindingIds: [],
    };
  }
  return null;
}

/**
 * One run's publication into the audited repository (ADR 0020 §6), or `null` when the run was never queued.
 *
 * `status` is `pending`, `published` or `parked`; a parked publication carries the reason the push failed and the
 * job that owns it, so the run screen can say published or parked and link the job.
 */
export function mapReportPublication(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const status = asText(obj[REPORT_PUBLICATION_KEYS.publication.status]).toLowerCase();
  if (!status) {
    return null;
  }
  return {
    status,
    path: asText(obj[REPORT_PUBLICATION_KEYS.publication.path]),
    branch: asText(obj[REPORT_PUBLICATION_KEYS.publication.branch]),
    commitSha: asText(obj[REPORT_PUBLICATION_KEYS.publication.commitSha]),
    jobId: asText(obj[REPORT_PUBLICATION_KEYS.publication.jobId]) || null,
    error: asText(obj[REPORT_PUBLICATION_KEYS.publication.error]),
    publishedAt: obj[REPORT_PUBLICATION_KEYS.publication.publishedAt] || null,
  };
}

export function mapRunDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return null;
  }
  let parsedScope = null;
  const rawScopeJson = root[RUN_KEYS.root.scopeJson];
  if (typeof rawScopeJson === "string" && rawScopeJson.trim()) {
    try {
      const loaded = JSON.parse(rawScopeJson);
      if (loaded && typeof loaded === "object") {
        parsedScope = loaded;
      }
    } catch {
      parsedScope = null;
    }
  }
  const executionApproval = extractRunExecutionApproval(root);
  const rejectedCountRaw = finiteNumber(
    root.rejected_remediations_count ?? root.unsafe_remediations_count
  );
  return {
    runId: asText(root[RUN_KEYS.root.runId]),
    projectKey: asText(root[RUN_KEYS.root.projectKey]),
    triggerSource: asText(root[RUN_KEYS.root.triggerSource]),
    status: asText(root[RUN_KEYS.root.status]),
    baseCommit: asText(root[RUN_KEYS.root.baseCommit]),
    startedAt: root[RUN_KEYS.root.startedAt] || null,
    finishedAt: root[RUN_KEYS.root.finishedAt] || null,
    primaryModel: asText(root[RUN_KEYS.root.primaryModel]),
    primaryModelAttestation: asText(root[RUN_KEYS.root.primaryModelAttestation]),
    profile: asText(root[RUN_KEYS.root.profile]),
    scope: asText(root[RUN_KEYS.root.scope]),
    scopeBase: asText(root[RUN_KEYS.root.scopeBase]),
    scopeDetails: parsedScope,
    outOfScopeCount: finiteNumber(root[RUN_KEYS.root.outOfScopeCount]) || 0,
    advisoriesCapped: Boolean(root[RUN_KEYS.root.advisoriesCapped]),
    engineJobId: asText(root[RUN_KEYS.root.engineJobId]) || null,
    error: asText(root[RUN_KEYS.root.error]),
    hasReportPath: Boolean(asText(root[RUN_KEYS.root.reportPath])),
    reportPublication: mapReportPublication(root[RUN_KEYS.root.reportPublication]),
    executionApproval,
    rejectedRemediationsCount: rejectedCountRaw !== null ? Math.max(0, rejectedCountRaw) : 0,
    activeApplyCount: Math.max(0, finiteNumber(root[RUN_KEYS.root.activeApplyCount]) || 0),
  };
}

export function mapFindingRow(raw) {
  const row = asObject(raw);
  if (!row) {
    return null;
  }
  const rawRank = asObject(row[FINDINGS_KEYS.finding.learnedRank]);
  const rawSeen = asObject(row[FINDINGS_KEYS.finding.runtimeSeen]);

  const learnedRank = rawRank
    ? {
        score: finiteNumber(rawRank[FINDINGS_KEYS.learnedRank.score]),
        basis: asText(rawRank[FINDINGS_KEYS.learnedRank.basis]),
        applies: finiteNumber(rawRank[FINDINGS_KEYS.learnedRank.applies]) || 0,
        dismissals: finiteNumber(rawRank[FINDINGS_KEYS.learnedRank.dismissals]) || 0,
        projectDecisions: finiteNumber(rawRank[FINDINGS_KEYS.learnedRank.projectDecisions]) || 0,
        globalApplies: finiteNumber(rawRank[FINDINGS_KEYS.learnedRank.globalApplies]) || 0,
        globalDismissals: finiteNumber(rawRank[FINDINGS_KEYS.learnedRank.globalDismissals]) || 0,
      }
    : null;

  const runtimeSeen = rawSeen
    ? {
        count: finiteNumber(rawSeen[FINDINGS_KEYS.runtimeSeen.count]) || 0,
        lastSeenAt: rawSeen[FINDINGS_KEYS.runtimeSeen.lastSeenAt] || null,
        signatures: finiteNumber(rawSeen[FINDINGS_KEYS.runtimeSeen.signatures]) || 0,
      }
    : null;

  const lineStart = finiteNumber(row[FINDINGS_KEYS.finding.lineStart]);
  const lineEnd = finiteNumber(row[FINDINGS_KEYS.finding.lineEnd]);
  const filePath = asText(row[FINDINGS_KEYS.finding.filePath]);
  let location = filePath;
  if (filePath && lineStart !== null) {
    location = lineEnd !== null && lineEnd !== lineStart
      ? `${filePath}:${lineStart}-${lineEnd}`
      : `${filePath}:${lineStart}`;
  }

  return {
    findingId: asText(row[FINDINGS_KEYS.finding.findingId]),
    projectKey: asText(row[FINDINGS_KEYS.finding.projectKey]),
    runId: asText(row[FINDINGS_KEYS.finding.runId]),
    title: asText(row[FINDINGS_KEYS.finding.title]),
    category: asText(row[FINDINGS_KEYS.finding.category]),
    checkId: asText(row[FINDINGS_KEYS.finding.checkId]),
    evidenceClass: asText(row[FINDINGS_KEYS.finding.evidenceClass]),
    advisoryOrigin: asText(row[FINDINGS_KEYS.finding.advisoryOrigin]),
    issueUrl: asText(row[FINDINGS_KEYS.finding.issueUrl]),
    severity: asText(row[FINDINGS_KEYS.finding.severity]).toUpperCase(),
    confidence: asText(row[FINDINGS_KEYS.finding.confidence]).toUpperCase(),
    filePath,
    symbol: asText(row[FINDINGS_KEYS.finding.symbol]),
    lineStart,
    lineEnd,
    location,
    lifecycle: asText(row[FINDINGS_KEYS.finding.lifecycle]).toUpperCase(),
    verificationStatus: asText(row[FINDINGS_KEYS.finding.verificationStatus]).toUpperCase(),
    executionEligible: Boolean(row[FINDINGS_KEYS.finding.executionEligible]),
    remediationSafe:
      row[FINDINGS_KEYS.finding.remediationSafe] === undefined ||
      row[FINDINGS_KEYS.finding.remediationSafe] === null
        ? true
        : Boolean(row[FINDINGS_KEYS.finding.remediationSafe]),
    activeDecision: asText(row[FINDINGS_KEYS.finding.activeDecision]).toUpperCase() || null,
    decisionNote: asText(row[FINDINGS_KEYS.finding.decisionNote]),
    sourceOrigin: asText(row[FINDINGS_KEYS.finding.sourceOrigin]),
    learnedRank,
    runtimeSeen,
    updatedAt: row[FINDINGS_KEYS.finding.updatedAt] || null,
  };
}

export function mapFindingsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      projectKey: "",
      runId: "",
      count: 0,
      offset: 0,
      nextOffset: null,
      findings: [],
    };
  }
  const rawFindings = Array.isArray(root[FINDINGS_KEYS.root.findings])
    ? root[FINDINGS_KEYS.root.findings]
    : [];
  const findings = rawFindings.map(mapFindingRow).filter(Boolean);
  const nextOffsetRaw = root[FINDINGS_KEYS.root.nextOffset];
  return {
    projectKey: asText(root[FINDINGS_KEYS.root.projectKey]),
    runId: asText(root[FINDINGS_KEYS.root.runId]),
    count: finiteNumber(root[FINDINGS_KEYS.root.count]) ?? findings.length,
    offset: finiteNumber(root[FINDINGS_KEYS.root.offset]) ?? 0,
    nextOffset: finiteNumber(nextOffsetRaw),
    findings,
  };
}

const FINDING_ANCHOR_PREFIX = "finding-";

export function findingAnchorId(findingId) {
  return `${FINDING_ANCHOR_PREFIX}${encodeURIComponent(String(findingId || ""))}`;
}

export function normalizeFindingAnchor(hash) {
  const raw = String(hash || "").replace(/^#/, "");
  if (!raw) {
    return "";
  }
  if (raw.startsWith(FINDING_ANCHOR_PREFIX)) {
    return findingAnchorId(raw.slice(FINDING_ANCHOR_PREFIX.length));
  }
  return raw;
}

export function isFindingToDecide(finding) {
  if (!finding) {
    return false;
  }
  if (finding.activeDecision) {
    return false;
  }
  const lc = String(finding.lifecycle || "").toUpperCase();
  const ver = String(finding.verificationStatus || "").toUpperCase();
  if (lc !== "OPEN") {
    return false;
  }
  if (ver === "REJECTED" || ver === "STALE") {
    return false;
  }
  return true;
}

export const RECOVERABLE_VERIFICATION_STATUSES = Object.freeze([
  "VERIFICATION_FAILED",
  "VERIFICATION_BLOCKED",
]);

export function isVerificationRecoverableRun(run) {
  if (!run || typeof run !== "object") {
    return false;
  }
  if (!run.projectKey || !run.runId) {
    return false;
  }
  const status = asText(run.status).toUpperCase();
  return RECOVERABLE_VERIFICATION_STATUSES.includes(status);
}

const RUN_TRIGGER_KEYS = Object.freeze({
  scheduled: "runTrigger.scheduled",
  user_adhoc: "runTrigger.adhoc",
});

/** What started a run, in words; a source this build does not know keeps its own name. */
export function runTriggerLabel(source, translate) {
  const raw = String(source || "");
  const key = RUN_TRIGGER_KEYS[raw];
  return key ? translate(key) : raw;
}

/**
 * The run's active APPLY decision count for the header's Authorize button (ADR 0018 §3).
 *
 * The page holds only the first rows of a large run, and findings are severity-sorted, so a run whose only APPLY
 * finding sits on a later page would lose its button. `GET /runs/<run_id>` counts the whole run with the query the
 * authorization preview uses, and the loaded rows can only add to it: the larger count is the truthful one.
 */
export function countRunApplyFindings(run, findings) {
  const serverCount =
    run && typeof run.activeApplyCount === "number" && Number.isFinite(run.activeApplyCount)
      ? Math.max(0, run.activeApplyCount)
      : 0;
  return Math.max(serverCount, countActiveApplyFindings(findings));
}

export function countActiveApplyFindings(findings) {
  if (!Array.isArray(findings)) {
    return 0;
  }
  let count = 0;
  for (const finding of findings) {
    if (finding && String(finding.activeDecision || "").toUpperCase() === "APPLY") {
      count += 1;
    }
  }
  return count;
}

export function isRejectedRemediationFinding(finding) {
  if (!finding || typeof finding !== "object") {
    return false;
  }
  const lc = String(finding.lifecycle || "").toUpperCase();
  const ver = String(finding.verificationStatus || "").toUpperCase();
  return lc === "OPEN" && ver === "VERIFIED" && finding.remediationSafe === false;
}

export function countRejectedRemediationFindings(findings) {
  if (!Array.isArray(findings)) {
    return 0;
  }
  let count = 0;
  for (const finding of findings) {
    if (isRejectedRemediationFinding(finding)) {
      count += 1;
    }
  }
  return count;
}

export function hasRejectedRemediations(run, findings) {
  if (countRejectedRemediationFindings(findings) > 0) {
    return true;
  }
  return Boolean(run && typeof run.rejectedRemediationsCount === "number" && run.rejectedRemediationsCount > 0);
}

export function hasActiveRunApproval(run, localApproval = null) {
  const check = (approval) => {
    if (!approval || typeof approval !== "object") {
      return false;
    }
    const status = asText(approval.status).toUpperCase();
    if (status && status !== "AUTHORIZED") {
      return false;
    }
    if (approval.expiresAt) {
      const parsed = Date.parse(String(approval.expiresAt));
      if (!Number.isNaN(parsed) && parsed <= Date.now()) {
        return false;
      }
    }
    return true;
  };
  if (run && check(run.executionApproval)) {
    return true;
  }
  return check(localApproval);
}

export function canStartRunExecution(
  run,
  { hasActiveExecutionJob = false, localApproval = null } = {}
) {
  if (!run || !run.projectKey) {
    return false;
  }
  const status = asText(run.status).toUpperCase();
  if (status === "EXECUTING" || hasActiveExecutionJob) {
    return false;
  }
  return hasActiveRunApproval(run, localApproval);
}

/** The evidence class of an advisory: an opinion with a direction, never a defect (ADR 0014 §3). */
export const ADVISORY_EVIDENCE_CLASS = "E4";

/**
 * The lifecycles in which an advisory is no longer open, exactly `verification.CLOSED_ADVISORY_LIFECYCLES`.
 *
 * `advisories.list_open_advisories` — the query `export_plan` reads — excludes every one of them, so the checklist
 * must too: a closed advisory the server refuses would make the whole preview `400 invalid: Not an open advisory`.
 */
export const CLOSED_ADVISORY_LIFECYCLES = Object.freeze([
  "DISMISSED",
  "DEFERRED",
  "SKIPPED",
  "RESOLVED",
  "ARCHIVED",
  "REJECTED",
  "SUPPRESSED",
]);

export function isAdvisoryFinding(finding) {
  if (!finding || typeof finding !== "object") {
    return false;
  }
  return String(finding.evidenceClass || "").toUpperCase() === ADVISORY_EVIDENCE_CLASS;
}

/**
 * Whether the server would export this finding as an advisory: open, and promoted.
 *
 * `GET /api/v1/findings` returns canonical rows in every lifecycle and the run's unpromoted candidates, and
 * `export_plan` refuses both. An advisory is open when its lifecycle is not one of `CLOSED_ADVISORY_LIFECYCLES`, and
 * promoted when it carries an `advisory_origin` — a candidate that was never promoted has none, and
 * `list_open_advisories` never lists it (ADR 0014 §3).
 */
export function isOpenAdvisory(finding) {
  if (!isAdvisoryFinding(finding)) {
    return false;
  }
  const lifecycle = String(finding.lifecycle || "").toUpperCase();
  if (CLOSED_ADVISORY_LIFECYCLES.indexOf(lifecycle) !== -1) {
    return false;
  }
  return Boolean(String(finding.advisoryOrigin || "").trim());
}

/**
 * The run's advisories, as the export checklist lists them.
 *
 * Only the advisories the server would export are listed — open and promoted, the same filter `export_plan` applies —
 * so the checklist can never name one the preview refuses. An advisory that already carries an `issue_url` was
 * exported before: it stays in the list, disabled, and the preview skips it (the terminal's `advisories export` never
 * opens a second issue). The issue's address is read only to decide that; the GUI never renders it.
 */
export function collectRunAdvisories(findings) {
  const rows = Array.isArray(findings) ? findings : [];
  const advisories = [];
  const exportable = [];
  for (const row of rows) {
    if (!isOpenAdvisory(row)) {
      continue;
    }
    const entry = {
      findingId: row.findingId,
      title: row.title || row.findingId,
      severity: row.severity,
      confidence: row.confidence,
      location: row.location,
      origin: row.advisoryOrigin,
      exported: Boolean(row.issueUrl),
    };
    advisories.push(entry);
    if (!entry.exported) {
      exportable.push(entry);
    }
  }
  return {
    advisories,
    exportable,
    exportedCount: advisories.length - exportable.length,
  };
}
