/**
 * View-model mapping for the Job detail screen (/ui/jobs/<id>).
 *
 * Wire field names match the real builder:
 * - GET /api/v1/jobs/<id>: EngineApi.job_document() / jobs.job_document() /
 *   budget.usage_document()
 */

export const JOB_DETAIL_PAGE_KEYS = Object.freeze({
  root: Object.freeze({
    jobId: "job_id",
    kind: "kind",
    projectKey: "project_key",
    state: "state",
    step: "step",
    priority: "priority",
    attempts: "attempts",
    maxAttempts: "max_attempts",
    wakeCount: "wake_count",
    notBefore: "not_before",
    pid: "pid",
    cancelRequested: "cancel_requested",
    createdAt: "created_at",
    startedAt: "started_at",
    finishedAt: "finished_at",
    updatedAt: "updated_at",
    error: "error",
    command: "command",
    scheduleId: "schedule_id",
    parentJobId: "parent_job_id",
    dedupeKey: "dedupe_key",
    leaseOwner: "lease_owner",
    leaseExpiresAt: "lease_expires_at",
    heartbeatAt: "heartbeat_at",
    payload: "payload",
    result: "result",
    budget: "budget",
    verificationBudget: "verification_budget",
    steps: "steps",
    logTail: "log_tail",
  }),
  step: Object.freeze({
    name: "name",
    state: "state",
    startedAt: "started_at",
    finishedAt: "finished_at",
  }),
  budget: Object.freeze({
    scope: "scope",
    kind: "kind",
    pools: "pools",
    defaultLimits: "default_limits",
  }),
  budgetPool: Object.freeze({
    pool: "pool",
    requests: "requests",
    tokens: "tokens",
    costUsd: "cost_usd",
    limits: "limits",
  }),
  budgetLimits: Object.freeze({
    maxRequests: "max_requests",
    maxTokens: "max_tokens",
    maxCostUsd: "max_cost_usd",
  }),
});

export const EXECUTION_RESULT_KEYS = Object.freeze({
  payload: Object.freeze({
    projectKey: "project_key",
    runId: "run_id",
    approvalId: "approval_id",
    execId: "exec_id",
    trigger: "trigger",
  }),
  result: Object.freeze({
    status: "status",
    execId: "exec_id",
    projectKey: "project_key",
    runId: "run_id",
    verifiedFindingIds: "verified_finding_ids",
    rolledBackFindingIds: "rolled_back_finding_ids",
    skippedReconciliationIds: "skipped_reconciliation_ids",
    reviewBranch: "review_branch",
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

function asStringArray(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map((item) => asText(item)).filter(Boolean);
}

function mapBudget(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const rawPools = Array.isArray(obj[JOB_DETAIL_PAGE_KEYS.budget.pools])
    ? obj[JOB_DETAIL_PAGE_KEYS.budget.pools]
    : [];
  const pools = rawPools
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((pool) => {
      const limits = asObject(pool[JOB_DETAIL_PAGE_KEYS.budgetPool.limits]) || {};
      return {
        pool: asText(pool[JOB_DETAIL_PAGE_KEYS.budgetPool.pool]),
        requests: finiteNumber(pool[JOB_DETAIL_PAGE_KEYS.budgetPool.requests]) || 0,
        tokens: finiteNumber(pool[JOB_DETAIL_PAGE_KEYS.budgetPool.tokens]) || 0,
        costUsd: finiteNumber(pool[JOB_DETAIL_PAGE_KEYS.budgetPool.costUsd]) || 0,
        limits: {
          maxRequests: finiteNumber(limits[JOB_DETAIL_PAGE_KEYS.budgetLimits.maxRequests]),
          maxTokens: finiteNumber(limits[JOB_DETAIL_PAGE_KEYS.budgetLimits.maxTokens]),
          maxCostUsd: finiteNumber(limits[JOB_DETAIL_PAGE_KEYS.budgetLimits.maxCostUsd]),
        },
      };
    });

  return {
    scope: asText(obj[JOB_DETAIL_PAGE_KEYS.budget.scope]),
    kind: asText(obj[JOB_DETAIL_PAGE_KEYS.budget.kind]),
    pools,
  };
}

export const EXECUTION_JOB_KIND = "execution";
export const DELIVERY_JOB_KIND = "delivery";
export const ACTIVE_EXECUTION_JOB_STATES = Object.freeze([
  "QUEUED",
  "RUNNING",
  "WAITING",
  "NEEDS_ATTENTION",
]);
export const RESUMABLE_EXECUTION_STATES = Object.freeze(["NEEDS_ATTENTION", "INTERRUPTED"]);
export const DELIVERABLE_EXECUTION_STATUSES = Object.freeze(["COMPLETED", "PARTIAL"]);

export function isActiveExecutionJob(job) {
  if (!job || typeof job !== "object") {
    return false;
  }
  if (asText(job.kind).toLowerCase() !== EXECUTION_JOB_KIND) {
    return false;
  }
  return ACTIVE_EXECUTION_JOB_STATES.includes(asText(job.state).toUpperCase());
}

export function isJobRunning(job) {
  if (!job) {
    return false;
  }
  return String(job.state || "").toUpperCase() === "RUNNING";
}

export function mapExecutionResult(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const status = asText(obj[EXECUTION_RESULT_KEYS.result.status]).toUpperCase();
  const execId = asText(obj[EXECUTION_RESULT_KEYS.result.execId]);
  const projectKey = asText(obj[EXECUTION_RESULT_KEYS.result.projectKey]);
  const runId = asText(obj[EXECUTION_RESULT_KEYS.result.runId]);
  const verifiedFindingIds = asStringArray(obj[EXECUTION_RESULT_KEYS.result.verifiedFindingIds]);
  const rolledBackFindingIds = asStringArray(obj[EXECUTION_RESULT_KEYS.result.rolledBackFindingIds]);
  const skippedReconciliationIds = asStringArray(
    obj[EXECUTION_RESULT_KEYS.result.skippedReconciliationIds]
  );
  const reviewBranch = asText(obj[EXECUTION_RESULT_KEYS.result.reviewBranch]);
  if (!execId && !status && !reviewBranch && verifiedFindingIds.length === 0) {
    return null;
  }
  return {
    status,
    execId,
    projectKey,
    runId,
    verifiedFindingIds,
    rolledBackFindingIds,
    skippedReconciliationIds,
    reviewBranch,
  };
}

export function extractExecutionId(job) {
  if (!job || typeof job !== "object") {
    return "";
  }
  const payload = asObject(job.payload);
  if (payload) {
    const fromPayload = asText(payload[EXECUTION_RESULT_KEYS.payload.execId]);
    if (fromPayload) {
      return fromPayload;
    }
  }
  const result = asObject(job.result);
  if (result) {
    const fromResult = asText(result[EXECUTION_RESULT_KEYS.result.execId]);
    if (fromResult) {
      return fromResult;
    }
  }
  const command = asText(job.command);
  if (command) {
    const match = command.match(/\bapprove\s+--exec\s+([A-Za-z0-9_.:/-]+)/);
    if (match && match[1]) {
      return match[1];
    }
  }
  const step = asText(job.step);
  if (step.startsWith("execution:")) {
    const fromStep = step.slice("execution:".length).trim();
    if (fromStep) {
      return fromStep;
    }
  }
  return "";
}

export function extractExecutionRunId(job) {
  if (!job || typeof job !== "object") {
    return "";
  }
  const result = asObject(job.result);
  if (result) {
    const fromResult = asText(result[EXECUTION_RESULT_KEYS.result.runId]);
    if (fromResult) {
      return fromResult;
    }
  }
  const payload = asObject(job.payload);
  if (payload) {
    const fromPayload = asText(payload[EXECUTION_RESULT_KEYS.payload.runId]);
    if (fromPayload) {
      return fromPayload;
    }
  }
  return "";
}

export function extractExecutionProjectKey(job) {
  if (!job || typeof job !== "object") {
    return "";
  }
  const result = asObject(job.result);
  if (result) {
    const fromResult = asText(result[EXECUTION_RESULT_KEYS.result.projectKey]);
    if (fromResult) {
      return fromResult;
    }
  }
  const topLevel = asText(job.projectKey);
  if (topLevel) {
    return topLevel;
  }
  const payload = asObject(job.payload);
  if (payload) {
    const fromPayload = asText(payload[EXECUTION_RESULT_KEYS.payload.projectKey]);
    if (fromPayload) {
      return fromPayload;
    }
  }
  return "";
}

export function extractExecutionDelivery(job) {
  if (!job || typeof job !== "object") {
    return null;
  }
  const result = asObject(job.result);
  if (!result) {
    return null;
  }
  const deliveryObj = asObject(result.delivery);
  if (deliveryObj) {
    const jobId = asText(deliveryObj.job_id);
    const status = asText(deliveryObj.status).toUpperCase();
    if (jobId || status || Object.keys(deliveryObj).length > 0) {
      return {
        jobId,
        status,
        mode: asText(deliveryObj.mode),
        prUrl: asText(deliveryObj.pr_url),
        prNumber: finiteNumber(deliveryObj.pr_number),
      };
    }
  }
  const deliveryJobId = asText(result.delivery_job_id);
  if (deliveryJobId) {
    return {
      jobId: deliveryJobId,
      status: asText(result.delivery_status).toUpperCase(),
      mode: "",
      prUrl: "",
      prNumber: null,
    };
  }
  return null;
}

export function isDeliverableExecutionJob(job) {
  if (!job || typeof job !== "object") {
    return false;
  }
  if (asText(job.kind).toLowerCase() !== EXECUTION_JOB_KIND) {
    return false;
  }
  if (asText(job.state).toUpperCase() !== "SUCCEEDED") {
    return false;
  }
  const execResult = mapExecutionResult(job.result);
  if (!execResult || !execResult.execId) {
    return false;
  }
  if (!extractExecutionProjectKey(job)) {
    return false;
  }
  if (execResult.status && !DELIVERABLE_EXECUTION_STATUSES.includes(execResult.status)) {
    return false;
  }
  if (!execResult.reviewBranch && execResult.verifiedFindingIds.length === 0) {
    return false;
  }
  if (extractExecutionDelivery(job) !== null) {
    return false;
  }
  return true;
}

export function matchesDeliveryJobForExecution(job, execId) {
  const cleanExecId = asText(execId);
  if (!job || typeof job !== "object" || !cleanExecId) {
    return false;
  }
  if (asText(job.kind).toLowerCase() !== DELIVERY_JOB_KIND) {
    return false;
  }
  if (asText(job.dedupeKey) === `delivery:${cleanExecId}`) {
    return true;
  }
  const payload = asObject(job.payload);
  if (payload && asText(payload[EXECUTION_RESULT_KEYS.payload.execId]) === cleanExecId) {
    return true;
  }
  const result = asObject(job.result);
  if (result && asText(result[EXECUTION_RESULT_KEYS.result.execId]) === cleanExecId) {
    return true;
  }
  return false;
}

export function isResumableExecutionJob(job) {
  if (!job || typeof job !== "object") {
    return false;
  }
  if (asText(job.kind).toLowerCase() !== EXECUTION_JOB_KIND) {
    return false;
  }
  const state = asText(job.state).toUpperCase();
  if (!RESUMABLE_EXECUTION_STATES.includes(state)) {
    return false;
  }
  return Boolean(extractExecutionId(job));
}

export function mapJobDetailPage(doc) {
  const root = asObject(doc);
  if (!root) {
    return null;
  }

  const rawSteps = Array.isArray(root[JOB_DETAIL_PAGE_KEYS.root.steps])
    ? root[JOB_DETAIL_PAGE_KEYS.root.steps]
    : [];
  const steps = rawSteps
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((step) => ({
      name: asText(step[JOB_DETAIL_PAGE_KEYS.step.name]),
      state: asText(step[JOB_DETAIL_PAGE_KEYS.step.state]).toUpperCase(),
      startedAt: step[JOB_DETAIL_PAGE_KEYS.step.startedAt] || null,
      finishedAt: step[JOB_DETAIL_PAGE_KEYS.step.finishedAt] || null,
    }));

  const rawLogTail = Array.isArray(root[JOB_DETAIL_PAGE_KEYS.root.logTail])
    ? root[JOB_DETAIL_PAGE_KEYS.root.logTail]
    : [];
  const logTail = rawLogTail.map((line) => (line === null || line === undefined ? "" : String(line)));

  return {
    jobId: asText(root[JOB_DETAIL_PAGE_KEYS.root.jobId]),
    kind: asText(root[JOB_DETAIL_PAGE_KEYS.root.kind]),
    projectKey: asText(root[JOB_DETAIL_PAGE_KEYS.root.projectKey]),
    state: asText(root[JOB_DETAIL_PAGE_KEYS.root.state]).toUpperCase(),
    step: asText(root[JOB_DETAIL_PAGE_KEYS.root.step]),
    priority: finiteNumber(root[JOB_DETAIL_PAGE_KEYS.root.priority]) ?? 0,
    attempts: finiteNumber(root[JOB_DETAIL_PAGE_KEYS.root.attempts]) ?? 0,
    maxAttempts: finiteNumber(root[JOB_DETAIL_PAGE_KEYS.root.maxAttempts]) ?? 0,
    wakeCount: finiteNumber(root[JOB_DETAIL_PAGE_KEYS.root.wakeCount]) ?? 0,
    notBefore: root[JOB_DETAIL_PAGE_KEYS.root.notBefore] || null,
    pid: root[JOB_DETAIL_PAGE_KEYS.root.pid] ?? null,
    cancelRequested: Boolean(root[JOB_DETAIL_PAGE_KEYS.root.cancelRequested]),
    createdAt: root[JOB_DETAIL_PAGE_KEYS.root.createdAt] || null,
    startedAt: root[JOB_DETAIL_PAGE_KEYS.root.startedAt] || null,
    finishedAt: root[JOB_DETAIL_PAGE_KEYS.root.finishedAt] || null,
    updatedAt: root[JOB_DETAIL_PAGE_KEYS.root.updatedAt] || null,
    error: asText(root[JOB_DETAIL_PAGE_KEYS.root.error]),
    command: asText(root[JOB_DETAIL_PAGE_KEYS.root.command]),
    scheduleId: asText(root[JOB_DETAIL_PAGE_KEYS.root.scheduleId]),
    parentJobId: asText(root[JOB_DETAIL_PAGE_KEYS.root.parentJobId]),
    dedupeKey: asText(root[JOB_DETAIL_PAGE_KEYS.root.dedupeKey]),
    leaseOwner: asText(root[JOB_DETAIL_PAGE_KEYS.root.leaseOwner]),
    leaseExpiresAt: root[JOB_DETAIL_PAGE_KEYS.root.leaseExpiresAt] || null,
    heartbeatAt: root[JOB_DETAIL_PAGE_KEYS.root.heartbeatAt] || null,
    payload: root[JOB_DETAIL_PAGE_KEYS.root.payload] ?? null,
    result: root[JOB_DETAIL_PAGE_KEYS.root.result] ?? null,
    executionResult: mapExecutionResult(root[JOB_DETAIL_PAGE_KEYS.root.result]),
    budget: mapBudget(root[JOB_DETAIL_PAGE_KEYS.root.budget]),
    verificationBudget: mapBudget(root[JOB_DETAIL_PAGE_KEYS.root.verificationBudget]),
    steps,
    logTail,
  };
}
