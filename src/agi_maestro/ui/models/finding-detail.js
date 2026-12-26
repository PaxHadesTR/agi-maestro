/**
 * View-model mapping for the Finding detail screen (/ui/findings/<id>).
 *
 * Wire field names match the real builders:
 * - GET /api/v1/findings/<id>: EngineApi.finding_document() /
 *   finding_detail.finding_document() / finding_merge._source_record() /
 *   review.list_project_findings()
 */

export const FINDING_DETAIL_KEYS = Object.freeze({
  root: Object.freeze({
    findingId: "finding_id",
    projectKey: "project_key",
    runId: "run_id",
    title: "title",
    category: "category",
    checkId: "check_id",
    subcategory: "subcategory",
    evidenceClass: "evidence_class",
    severity: "severity",
    confidence: "confidence",
    filePath: "file_path",
    symbol: "symbol",
    lineStart: "line_start",
    lineEnd: "line_end",
    evidence: "evidence",
    impact: "impact",
    recommendation: "recommendation",
    acceptanceCriteria: "acceptance_criteria",
    technicalRationale: "technical_rationale",
    lifecycle: "lifecycle",
    verificationStatus: "verification_status",
    executionEligible: "execution_eligible",
    activeDecision: "active_decision",
    decisionNote: "decision_note",
    sourceOrigin: "source_origin",
    firstSeenRunId: "first_seen_run_id",
    lastSeenRunId: "last_seen_run_id",
    verifiedAt: "verified_at",
    updatedAt: "updated_at",
    evidenceSources: "evidence_sources",
    filePointer: "file_pointer",
    decisions: "decisions",
    merges: "merges",
    repairs: "repairs",
    rechecks: "rechecks",
    runtimeSeen: "runtime_seen",
    runtimeWatch: "runtime_watch",
    learnedRank: "learned_rank",
  }),
  filePointer: Object.freeze({
    path: "path",
    symbol: "symbol",
    lineStart: "line_start",
    lineEnd: "line_end",
    blobHash: "blob_hash",
  }),
  evidenceSources: Object.freeze({
    tool: "tool",
    repro: "repro",
    benchmark: "benchmark",
  }),
  decision: Object.freeze({
    decisionId: "decision_id",
    runId: "run_id",
    decision: "decision",
    note: "note",
    actor: "actor",
    actorKind: "actor_kind",
    channel: "channel",
    superseded: "superseded",
    createdAt: "created_at",
  }),
  merges: Object.freeze({
    into: "into",
    method: "method",
    from: "from",
  }),
  mergeSource: Object.freeze({
    findingId: "finding_id",
    role: "role",
    origin: "origin",
    checkId: "check_id",
    evidenceClass: "evidence_class",
    lifecycle: "lifecycle",
  }),
  repair: Object.freeze({
    execId: "exec_id",
    status: "status",
    finalWriter: "final_writer",
    testIsolation: "test_isolation",
    attempts: "attempts",
    review: "review",
    escalated: "escalated",
    e3: "e3",
    createdAt: "created_at",
    updatedAt: "updated_at",
    execution: "execution",
  }),
  repairAttempt: Object.freeze({
    attempt: "attempt",
    model: "model",
    outcome: "outcome",
    reason: "reason",
  }),
  repairReview: Object.freeze({
    reviewer: "reviewer",
    verdict: "verdict",
    independence: "independence",
    issues: "issues",
  }),
  repairExecution: Object.freeze({
    runId: "run_id",
    status: "status",
    startedAt: "started_at",
    finishedAt: "finished_at",
  }),
  recheck: Object.freeze({
    kind: "kind",
    status: "status",
    detail: "detail",
    attempt: "attempt",
    execId: "exec_id",
    at: "at",
  }),
  runtimeSeen: Object.freeze({
    count: "count",
    lastSeenAt: "last_seen_at",
    signatures: "signatures",
  }),
  runtimeWatch: Object.freeze({
    mergedAt: "merged_at",
    goneAt: "gone_at",
    signatures: "signatures",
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
});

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

function nonEmptyObject(value) {
  const obj = asObject(value);
  return obj && Object.keys(obj).length > 0 ? obj : null;
}

export function formatFilePointer(pointer) {
  if (!pointer || !pointer.path) {
    return "";
  }
  const path = pointer.path;
  if (pointer.lineStart !== null) {
    if (pointer.lineEnd !== null && pointer.lineEnd !== pointer.lineStart) {
      return `${path}:${pointer.lineStart}-${pointer.lineEnd}`;
    }
    return `${path}:${pointer.lineStart}`;
  }
  return path;
}

export function mapFindingDetailDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return null;
  }

  const rawFp = asObject(root[FINDING_DETAIL_KEYS.root.filePointer]);
  const fpPath = asText(rawFp ? rawFp[FINDING_DETAIL_KEYS.filePointer.path] : root[FINDING_DETAIL_KEYS.root.filePath]);
  const fpSymbol = asText(rawFp ? rawFp[FINDING_DETAIL_KEYS.filePointer.symbol] : root[FINDING_DETAIL_KEYS.root.symbol]);
  const fpLineStart = finiteNumber(
    rawFp ? rawFp[FINDING_DETAIL_KEYS.filePointer.lineStart] : root[FINDING_DETAIL_KEYS.root.lineStart]
  );
  const fpLineEnd = finiteNumber(
    rawFp ? rawFp[FINDING_DETAIL_KEYS.filePointer.lineEnd] : root[FINDING_DETAIL_KEYS.root.lineEnd]
  );
  const fpBlobHash = asText(rawFp ? rawFp[FINDING_DETAIL_KEYS.filePointer.blobHash] : "");

  const filePointer = {
    path: fpPath,
    symbol: fpSymbol,
    lineStart: fpLineStart,
    lineEnd: fpLineEnd,
    blobHash: fpBlobHash,
    formatted: formatFilePointer({
      path: fpPath,
      lineStart: fpLineStart,
      lineEnd: fpLineEnd,
    }),
  };

  const rawEvSources = asObject(root[FINDING_DETAIL_KEYS.root.evidenceSources]) || {};
  const evidenceSources = {
    tool: nonEmptyObject(rawEvSources[FINDING_DETAIL_KEYS.evidenceSources.tool]),
    repro: nonEmptyObject(rawEvSources[FINDING_DETAIL_KEYS.evidenceSources.repro]),
    benchmark: nonEmptyObject(rawEvSources[FINDING_DETAIL_KEYS.evidenceSources.benchmark]),
  };

  const rawDecisions = Array.isArray(root[FINDING_DETAIL_KEYS.root.decisions])
    ? root[FINDING_DETAIL_KEYS.root.decisions]
    : [];
  const decisions = rawDecisions
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => {
      const hasChannel = Object.prototype.hasOwnProperty.call(
        row,
        FINDING_DETAIL_KEYS.decision.channel
      );
      const rawChannel = hasChannel
        ? row[FINDING_DETAIL_KEYS.decision.channel]
        : row[FINDING_DETAIL_KEYS.decision.actorKind];
      const cleanChannel = asText(rawChannel).toLowerCase();
      const channel = cleanChannel && cleanChannel !== "unknown" ? cleanChannel : null;
      return {
        decisionId: finiteNumber(row[FINDING_DETAIL_KEYS.decision.decisionId]),
        runId: asText(row[FINDING_DETAIL_KEYS.decision.runId]) || null,
        decision: asText(row[FINDING_DETAIL_KEYS.decision.decision]).toUpperCase(),
        note: asText(row[FINDING_DETAIL_KEYS.decision.note]),
        actor: asText(row[FINDING_DETAIL_KEYS.decision.actor]),
        actorKind: asText(row[FINDING_DETAIL_KEYS.decision.actorKind]).toLowerCase() || "unknown",
        channel,
        superseded: Boolean(row[FINDING_DETAIL_KEYS.decision.superseded]),
        createdAt: row[FINDING_DETAIL_KEYS.decision.createdAt] || null,
      };
    });

  const rawMerges = asObject(root[FINDING_DETAIL_KEYS.root.merges]) || {};
  const rawMergeFrom = Array.isArray(rawMerges[FINDING_DETAIL_KEYS.merges.from])
    ? rawMerges[FINDING_DETAIL_KEYS.merges.from]
    : [];
  const merges = {
    into: asText(rawMerges[FINDING_DETAIL_KEYS.merges.into]) || null,
    method: asText(rawMerges[FINDING_DETAIL_KEYS.merges.method]),
    from: rawMergeFrom
      .map((item) => asObject(item))
      .filter(Boolean)
      .map((src) => ({
        findingId: asText(src[FINDING_DETAIL_KEYS.mergeSource.findingId]),
        role: asText(src[FINDING_DETAIL_KEYS.mergeSource.role]).toLowerCase(),
        origin: asText(src[FINDING_DETAIL_KEYS.mergeSource.origin]).toLowerCase(),
        checkId: asText(src[FINDING_DETAIL_KEYS.mergeSource.checkId]),
        evidenceClass: asText(src[FINDING_DETAIL_KEYS.mergeSource.evidenceClass]).toUpperCase(),
        lifecycle: asText(src[FINDING_DETAIL_KEYS.mergeSource.lifecycle]).toUpperCase(),
      })),
  };

  const rawRepairs = Array.isArray(root[FINDING_DETAIL_KEYS.root.repairs])
    ? root[FINDING_DETAIL_KEYS.root.repairs]
    : [];
  const repairs = rawRepairs
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((rec) => {
      const rawAttempts = Array.isArray(rec[FINDING_DETAIL_KEYS.repair.attempts])
        ? rec[FINDING_DETAIL_KEYS.repair.attempts]
        : [];
      const attempts = rawAttempts
        .map((item) => asObject(item))
        .filter(Boolean)
        .map((att) => ({
          attempt: finiteNumber(att[FINDING_DETAIL_KEYS.repairAttempt.attempt]),
          model: asText(att[FINDING_DETAIL_KEYS.repairAttempt.model]),
          outcome: asText(att[FINDING_DETAIL_KEYS.repairAttempt.outcome]),
          reason: asText(att[FINDING_DETAIL_KEYS.repairAttempt.reason]),
        }));

      const rawReview = asObject(rec[FINDING_DETAIL_KEYS.repair.review]);
      const review = rawReview
        ? {
            reviewer: asText(rawReview[FINDING_DETAIL_KEYS.repairReview.reviewer]),
            verdict: asText(rawReview[FINDING_DETAIL_KEYS.repairReview.verdict]),
            independence: asText(rawReview[FINDING_DETAIL_KEYS.repairReview.independence]),
            issues: Array.isArray(rawReview[FINDING_DETAIL_KEYS.repairReview.issues])
              ? rawReview[FINDING_DETAIL_KEYS.repairReview.issues]
              : [],
          }
        : null;

      const rawExec = asObject(rec[FINDING_DETAIL_KEYS.repair.execution]);
      const execution = rawExec
        ? {
            runId: asText(rawExec[FINDING_DETAIL_KEYS.repairExecution.runId]) || null,
            status: asText(rawExec[FINDING_DETAIL_KEYS.repairExecution.status]),
            startedAt: rawExec[FINDING_DETAIL_KEYS.repairExecution.startedAt] || null,
            finishedAt: rawExec[FINDING_DETAIL_KEYS.repairExecution.finishedAt] || null,
          }
        : null;

      return {
        execId: asText(rec[FINDING_DETAIL_KEYS.repair.execId]),
        status: asText(rec[FINDING_DETAIL_KEYS.repair.status]),
        finalWriter: asText(rec[FINDING_DETAIL_KEYS.repair.finalWriter]),
        testIsolation: asText(rec[FINDING_DETAIL_KEYS.repair.testIsolation]),
        attempts,
        review,
        escalated: Boolean(rec[FINDING_DETAIL_KEYS.repair.escalated]),
        e3: nonEmptyObject(rec[FINDING_DETAIL_KEYS.repair.e3]),
        createdAt: rec[FINDING_DETAIL_KEYS.repair.createdAt] || null,
        updatedAt: rec[FINDING_DETAIL_KEYS.repair.updatedAt] || null,
        execution,
      };
    });

  const rawRechecks = Array.isArray(root[FINDING_DETAIL_KEYS.root.rechecks])
    ? root[FINDING_DETAIL_KEYS.root.rechecks]
    : [];
  const rechecks = rawRechecks
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((rc) => ({
      kind: asText(rc[FINDING_DETAIL_KEYS.recheck.kind]).toLowerCase(),
      status: asText(rc[FINDING_DETAIL_KEYS.recheck.status]),
      detail: nonEmptyObject(rc[FINDING_DETAIL_KEYS.recheck.detail]),
      attempt: finiteNumber(rc[FINDING_DETAIL_KEYS.recheck.attempt]),
      execId: asText(rc[FINDING_DETAIL_KEYS.recheck.execId]),
      at: rc[FINDING_DETAIL_KEYS.recheck.at] || null,
    }));

  const rawSeen = asObject(root[FINDING_DETAIL_KEYS.root.runtimeSeen]);
  const runtimeSeen = rawSeen
    ? {
        count: finiteNumber(rawSeen[FINDING_DETAIL_KEYS.runtimeSeen.count]) ?? 0,
        lastSeenAt: rawSeen[FINDING_DETAIL_KEYS.runtimeSeen.lastSeenAt] || null,
        signatures: finiteNumber(rawSeen[FINDING_DETAIL_KEYS.runtimeSeen.signatures]) ?? 0,
      }
    : null;

  const rawWatch = asObject(root[FINDING_DETAIL_KEYS.root.runtimeWatch]);
  const runtimeWatch = rawWatch
    ? {
        mergedAt: rawWatch[FINDING_DETAIL_KEYS.runtimeWatch.mergedAt] || null,
        goneAt: rawWatch[FINDING_DETAIL_KEYS.runtimeWatch.goneAt] || null,
        signatures: finiteNumber(rawWatch[FINDING_DETAIL_KEYS.runtimeWatch.signatures]) ?? 0,
      }
    : null;

  const rawRank = asObject(root[FINDING_DETAIL_KEYS.root.learnedRank]);
  const learnedRank = rawRank
    ? {
        score: finiteNumber(rawRank[FINDING_DETAIL_KEYS.learnedRank.score]),
        basis: asText(rawRank[FINDING_DETAIL_KEYS.learnedRank.basis]).toLowerCase(),
        applies: finiteNumber(rawRank[FINDING_DETAIL_KEYS.learnedRank.applies]) ?? 0,
        dismissals: finiteNumber(rawRank[FINDING_DETAIL_KEYS.learnedRank.dismissals]) ?? 0,
        projectDecisions: finiteNumber(rawRank[FINDING_DETAIL_KEYS.learnedRank.projectDecisions]) ?? 0,
        globalApplies: finiteNumber(rawRank[FINDING_DETAIL_KEYS.learnedRank.globalApplies]) ?? 0,
        globalDismissals: finiteNumber(rawRank[FINDING_DETAIL_KEYS.learnedRank.globalDismissals]) ?? 0,
      }
    : null;

  return {
    findingId: asText(root[FINDING_DETAIL_KEYS.root.findingId]),
    projectKey: asText(root[FINDING_DETAIL_KEYS.root.projectKey]),
    runId: asText(root[FINDING_DETAIL_KEYS.root.runId]),
    title: asText(root[FINDING_DETAIL_KEYS.root.title]),
    category: asText(root[FINDING_DETAIL_KEYS.root.category]),
    checkId: asText(root[FINDING_DETAIL_KEYS.root.checkId]),
    subcategory: asText(root[FINDING_DETAIL_KEYS.root.subcategory]),
    evidenceClass: asText(root[FINDING_DETAIL_KEYS.root.evidenceClass]).toUpperCase(),
    severity: asText(root[FINDING_DETAIL_KEYS.root.severity]).toUpperCase(),
    confidence: asText(root[FINDING_DETAIL_KEYS.root.confidence]).toUpperCase(),
    evidence: asText(root[FINDING_DETAIL_KEYS.root.evidence]),
    impact: asText(root[FINDING_DETAIL_KEYS.root.impact]),
    recommendation: asText(root[FINDING_DETAIL_KEYS.root.recommendation]),
    acceptanceCriteria: asText(root[FINDING_DETAIL_KEYS.root.acceptanceCriteria]),
    technicalRationale: asText(root[FINDING_DETAIL_KEYS.root.technicalRationale]),
    lifecycle: asText(root[FINDING_DETAIL_KEYS.root.lifecycle]).toUpperCase(),
    verificationStatus: asText(root[FINDING_DETAIL_KEYS.root.verificationStatus]).toUpperCase(),
    executionEligible: Boolean(root[FINDING_DETAIL_KEYS.root.executionEligible]),
    activeDecision: asText(root[FINDING_DETAIL_KEYS.root.activeDecision]).toUpperCase() || null,
    decisionNote: asText(root[FINDING_DETAIL_KEYS.root.decisionNote]),
    sourceOrigin: asText(root[FINDING_DETAIL_KEYS.root.sourceOrigin]),
    firstSeenRunId: asText(root[FINDING_DETAIL_KEYS.root.firstSeenRunId]) || null,
    lastSeenRunId: asText(root[FINDING_DETAIL_KEYS.root.lastSeenRunId]) || null,
    verifiedAt: root[FINDING_DETAIL_KEYS.root.verifiedAt] || null,
    updatedAt: root[FINDING_DETAIL_KEYS.root.updatedAt] || null,
    filePointer,
    evidenceSources,
    decisions,
    merges,
    repairs,
    rechecks,
    runtimeSeen,
    runtimeWatch,
    learnedRank,
  };
}
