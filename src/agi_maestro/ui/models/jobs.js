/**
 * View-model mappings for the Jobs and schedules screen (/ui/jobs).
 *
 * Wire field names match the real builders:
 * - GET /api/v1/jobs: EngineApi.jobs_document() / jobs.job_summary()
 * - GET /api/v1/jobs/<id>: EngineApi.job_document() / jobs.job_document() / budget.usage_document()
 * - GET /api/v1/schedules: EngineApi.schedules_document() / schedules.schedule_document()
 */

import { normalizeScheduleSpec } from "./schedule.js";

export const JOBS_KEYS = Object.freeze({
  root: Object.freeze({
    jobs: "jobs",
    count: "count",
  }),
  job: Object.freeze({
    jobId: "job_id",
    kind: "kind",
    projectKey: "project_key",
    state: "state",
    step: "step",
    priority: "priority",
    attempts: "attempts",
    maxAttempts: "max_attempts",
    notBefore: "not_before",
    pid: "pid",
    cancelRequested: "cancel_requested",
    createdAt: "created_at",
    startedAt: "started_at",
    finishedAt: "finished_at",
    updatedAt: "updated_at",
    error: "error",
  }),
});

export const JOB_DETAIL_KEYS = Object.freeze({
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

export const SCHEDULES_KEYS = Object.freeze({
  root: Object.freeze({
    schedules: "schedules",
    count: "count",
  }),
  schedule: Object.freeze({
    scheduleId: "schedule_id",
    kind: "kind",
    projectKey: "project_key",
    cron: "cron",
    description: "description",
    enabled: "enabled",
    catchUp: "catch_up",
    userOwned: "user_owned",
    nextRunAt: "next_run_at",
    lastRunAt: "last_run_at",
    lastJobId: "last_job_id",
    lastJobState: "last_job_state",
  }),
});

/** What each job kind does, in words: the kind itself is the Engine's own name and stays in the tooltip. */
export const JOB_KIND_KEYS = Object.freeze({
  advisor_report: "jobs.kind.advisorReport",
  audit: "jobs.kind.audit",
  bench_run: "jobs.kind.benchRun",
  context_check: "jobs.kind.contextCheck",
  delivery: "jobs.kind.delivery",
  embeddings_reembed: "jobs.kind.embeddingsReembed",
  execution: "jobs.kind.execution",
  maintenance: "jobs.kind.maintenance",
  model_check: "jobs.kind.modelCheck",
  model_dispatch: "jobs.kind.modelDispatch",
  model_measure: "jobs.kind.modelMeasure",
  model_review: "jobs.kind.modelReview",
  model_sync: "jobs.kind.modelSync",
  model_task: "jobs.kind.modelTask",
  notify: "jobs.kind.notify",
  remediation_replan: "jobs.kind.remediationReplan",
  report_publish: "jobs.kind.reportPublish",
  selftest: "jobs.kind.selftest",
  tools_pull: "jobs.kind.toolsPull",
  upkeep: "jobs.kind.upkeep",
  verification: "jobs.kind.verification",
});

export function jobKindLabel(kind, translate) {
  const raw = String(kind || "");
  const key = JOB_KIND_KEYS[raw];
  return key ? translate(key) : raw;
}

export const JOB_STATES = Object.freeze([
  "QUEUED",
  "RUNNING",
  "WAITING",
  "NEEDS_ATTENTION",
  "SUCCEEDED",
  "FAILED",
  "CANCELLED",
]);

export const CANCELLABLE_JOB_STATES = Object.freeze(["QUEUED", "RUNNING", "WAITING"]);

export function isJobCancellable(job) {
  if (!job || typeof job !== "object") {
    return false;
  }
  if (job.cancelRequested) {
    return false;
  }
  const state = asText(job.state).toUpperCase();
  return CANCELLABLE_JOB_STATES.includes(state);
}

export function isJobResumable(job) {
  if (!job || typeof job !== "object") {
    return false;
  }
  return asText(job.state).toUpperCase() === "NEEDS_ATTENTION";
}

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

function mapBudget(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const rawPools = Array.isArray(obj[JOB_DETAIL_KEYS.budget.pools])
    ? obj[JOB_DETAIL_KEYS.budget.pools]
    : [];
  const pools = rawPools
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((pool) => {
      const limits = asObject(pool[JOB_DETAIL_KEYS.budgetPool.limits]) || {};
      return {
        pool: asText(pool[JOB_DETAIL_KEYS.budgetPool.pool]),
        requests: finiteNumber(pool[JOB_DETAIL_KEYS.budgetPool.requests]) || 0,
        tokens: finiteNumber(pool[JOB_DETAIL_KEYS.budgetPool.tokens]) || 0,
        costUsd: finiteNumber(pool[JOB_DETAIL_KEYS.budgetPool.costUsd]) || 0,
        limits: {
          maxRequests: finiteNumber(limits[JOB_DETAIL_KEYS.budgetLimits.maxRequests]),
          maxTokens: finiteNumber(limits[JOB_DETAIL_KEYS.budgetLimits.maxTokens]),
          maxCostUsd: finiteNumber(limits[JOB_DETAIL_KEYS.budgetLimits.maxCostUsd]),
        },
      };
    });

  return {
    scope: asText(obj[JOB_DETAIL_KEYS.budget.scope]),
    kind: asText(obj[JOB_DETAIL_KEYS.budget.kind]),
    pools,
  };
}

export function formatShortJobId(jobId) {
  const raw = asText(jobId);
  if (!raw) {
    return "";
  }
  const dashIdx = raw.indexOf("-");
  if (dashIdx > 0 && dashIdx < raw.length - 1) {
    const prefix = raw.slice(0, dashIdx + 1);
    const rest = raw.slice(dashIdx + 1);
    if (rest.length > 8) {
      return `${prefix}${rest.slice(0, 8)}…`;
    }
    return raw;
  }
  return raw.length > 8 ? `${raw.slice(0, 8)}…` : raw;
}

export function mapJobsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return { jobs: [], count: 0 };
  }
  const rawList = Array.isArray(root[JOBS_KEYS.root.jobs]) ? root[JOBS_KEYS.root.jobs] : [];
  const jobs = rawList
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => ({
      jobId: asText(row[JOBS_KEYS.job.jobId]),
      kind: asText(row[JOBS_KEYS.job.kind]),
      projectKey: asText(row[JOBS_KEYS.job.projectKey]),
      state: asText(row[JOBS_KEYS.job.state]).toUpperCase(),
      step: asText(row[JOBS_KEYS.job.step]),
      priority: finiteNumber(row[JOBS_KEYS.job.priority]) ?? 0,
      attempts: finiteNumber(row[JOBS_KEYS.job.attempts]) ?? 0,
      maxAttempts: finiteNumber(row[JOBS_KEYS.job.maxAttempts]) ?? 0,
      notBefore: row[JOBS_KEYS.job.notBefore] || null,
      pid: row[JOBS_KEYS.job.pid] ?? null,
      cancelRequested: Boolean(row[JOBS_KEYS.job.cancelRequested]),
      createdAt: row[JOBS_KEYS.job.createdAt] || null,
      startedAt: row[JOBS_KEYS.job.startedAt] || null,
      finishedAt: row[JOBS_KEYS.job.finishedAt] || null,
      updatedAt: row[JOBS_KEYS.job.updatedAt] || null,
      error: asText(row[JOBS_KEYS.job.error]),
    }));

  const count = finiteNumber(root[JOBS_KEYS.root.count]);
  return { jobs, count: count !== null ? count : jobs.length };
}

export function mapJobDetailDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return null;
  }
  return {
    jobId: asText(root[JOB_DETAIL_KEYS.root.jobId]),
    kind: asText(root[JOB_DETAIL_KEYS.root.kind]),
    projectKey: asText(root[JOB_DETAIL_KEYS.root.projectKey]),
    state: asText(root[JOB_DETAIL_KEYS.root.state]).toUpperCase(),
    step: asText(root[JOB_DETAIL_KEYS.root.step]),
    priority: finiteNumber(root[JOB_DETAIL_KEYS.root.priority]) ?? 0,
    attempts: finiteNumber(root[JOB_DETAIL_KEYS.root.attempts]) ?? 0,
    maxAttempts: finiteNumber(root[JOB_DETAIL_KEYS.root.maxAttempts]) ?? 0,
    wakeCount: finiteNumber(root[JOB_DETAIL_KEYS.root.wakeCount]) ?? 0,
    notBefore: root[JOB_DETAIL_KEYS.root.notBefore] || null,
    pid: root[JOB_DETAIL_KEYS.root.pid] ?? null,
    cancelRequested: Boolean(root[JOB_DETAIL_KEYS.root.cancelRequested]),
    createdAt: root[JOB_DETAIL_KEYS.root.createdAt] || null,
    startedAt: root[JOB_DETAIL_KEYS.root.startedAt] || null,
    finishedAt: root[JOB_DETAIL_KEYS.root.finishedAt] || null,
    updatedAt: root[JOB_DETAIL_KEYS.root.updatedAt] || null,
    error: asText(root[JOB_DETAIL_KEYS.root.error]),
    command: asText(root[JOB_DETAIL_KEYS.root.command]),
    scheduleId: asText(root[JOB_DETAIL_KEYS.root.scheduleId]),
    parentJobId: asText(root[JOB_DETAIL_KEYS.root.parentJobId]),
    dedupeKey: asText(root[JOB_DETAIL_KEYS.root.dedupeKey]),
    leaseOwner: asText(root[JOB_DETAIL_KEYS.root.leaseOwner]),
    leaseExpiresAt: root[JOB_DETAIL_KEYS.root.leaseExpiresAt] || null,
    heartbeatAt: root[JOB_DETAIL_KEYS.root.heartbeatAt] || null,
    payload: root[JOB_DETAIL_KEYS.root.payload] ?? null,
    result: root[JOB_DETAIL_KEYS.root.result] ?? null,
    budget: mapBudget(root[JOB_DETAIL_KEYS.root.budget]),
    verificationBudget: mapBudget(root[JOB_DETAIL_KEYS.root.verificationBudget]),
  };
}

export function mapSchedulesDocument(doc, projectKeyFilter = null) {
  const root = asObject(doc);
  if (!root) {
    return { schedules: [], count: 0 };
  }
  const rawList = Array.isArray(root[SCHEDULES_KEYS.root.schedules])
    ? root[SCHEDULES_KEYS.root.schedules]
    : [];
  let schedules = rawList
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => {
      const cron = asText(row[SCHEDULES_KEYS.schedule.cron]);
      const spec = normalizeScheduleSpec(row.spec, cron);
      return {
        scheduleId: asText(row[SCHEDULES_KEYS.schedule.scheduleId]),
        kind: asText(row[SCHEDULES_KEYS.schedule.kind]),
        projectKey: asText(row[SCHEDULES_KEYS.schedule.projectKey]) || null,
        cron,
        spec,
        description: asText(row[SCHEDULES_KEYS.schedule.description]),
        enabled: Boolean(row[SCHEDULES_KEYS.schedule.enabled]),
        catchUp: Boolean(row[SCHEDULES_KEYS.schedule.catchUp]),
        userOwned: Boolean(row[SCHEDULES_KEYS.schedule.userOwned]),
        nextRunAt: row[SCHEDULES_KEYS.schedule.nextRunAt] || null,
        lastRunAt: row[SCHEDULES_KEYS.schedule.lastRunAt] || null,
        lastJobId: asText(row[SCHEDULES_KEYS.schedule.lastJobId]) || null,
        lastJobState: asText(row[SCHEDULES_KEYS.schedule.lastJobState]).toUpperCase() || null,
      };
    });

  if (projectKeyFilter) {
    schedules = schedules.filter((s) => s.projectKey === projectKeyFilter);
  }

  return {
    schedules,
    count: projectKeyFilter ? schedules.length : (finiteNumber(root[SCHEDULES_KEYS.root.count]) ?? schedules.length),
  };
}
