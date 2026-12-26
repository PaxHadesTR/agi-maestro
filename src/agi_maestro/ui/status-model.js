/**
 * View-model mapping for GET /api/v1/status (docs/gui-design.md, ADR 0018).
 *
 * Every field name read from the status document lives in STATUS_KEYS and
 * matches the real builders:
 * - EngineApi.status_document() / engine_document() (src/agi_maestro/engine/api.py)
 * - AuditorMCPDispatcher._handle_agimaestro_get_status() / _status_projects()
 *   (src/agi_maestro/mcp_server.py)
 * - jobs.state_counts() / jobs.job_summary() (src/agi_maestro/engine/jobs.py)
 * - verification.get_quality_report() (src/agi_maestro/verification.py)
 */

export const STATUS_KEYS = Object.freeze({
  root: Object.freeze({
    engine: "engine",
    projects: "projects",
    qualityMetrics: "quality_metrics",
  }),
  engine: Object.freeze({
    running: "running",
    version: "version",
    pid: "pid",
    apiPort: "api_port",
    uptimeSeconds: "uptime_seconds",
    startedAt: "started_at",
    counts: "counts",
    runningJobs: "running_jobs",
    autostart: "autostart",
    maintenanceRuns: "maintenance_runs",
  }),
  engineCounts: Object.freeze({
    running: "RUNNING",
    queued: "QUEUED",
    needsAttention: "NEEDS_ATTENTION",
  }),
  runningJob: Object.freeze({
    jobId: "job_id",
    kind: "kind",
    projectKey: "project_key",
    step: "step",
  }),
  engineAutostart: Object.freeze({
    installed: "installed",
    enabled: "enabled",
    otherInstallation: "other_installation",
    mechanism: "platform",
    lastResult: "last_result",
    probeFailed: "probe_failed",
  }),
  maintenanceRun: Object.freeze({
    jobId: "job_id",
    state: "state",
    startedAt: "started_at",
    finishedAt: "finished_at",
    counts: "counts",
  }),
  project: Object.freeze({
    projectKey: "project_key",
    displayName: "display_name",
    repoPath: "repo_path",
    enabled: "enabled",
    healthStatus: "health_status",
    latestRunId: "latest_run_id",
    latestRunStatus: "latest_run_status",
    latestStartedAt: "latest_started_at",
    latestFinishedAt: "latest_finished_at",
    engineJobState: "engine_job_state",
    engineJobReason: "engine_job_reason",
    lostProcess: "lost_process",
  }),
  qualityMetrics: Object.freeze({
    history: "history",
  }),
  qualityHistoryRow: Object.freeze({
    auditRunId: "audit_run_id",
    confirmedFindings: "confirmed_findings",
    partiallyConfirmedFindings: "partially_confirmed_findings",
  }),
});

const WAITING_RUN_STATUSES = new Set(["READY_FOR_REVIEW", "PENDING_APPROVAL"]);

function asObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : null;
}

function asNonEmptyString(value) {
  if (value === null || value === undefined) {
    return "";
  }
  const text = String(value).trim();
  return text;
}

function finiteNumber(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function buildFindingsByRun(statusDoc) {
  const result = new Map();
  const root = asObject(statusDoc);
  if (!root) {
    return result;
  }
  const quality = asObject(root[STATUS_KEYS.root.qualityMetrics]);
  const history = quality && Array.isArray(quality[STATUS_KEYS.qualityMetrics.history])
    ? quality[STATUS_KEYS.qualityMetrics.history]
    : [];

  for (const row of history) {
    const entry = asObject(row);
    if (!entry) {
      continue;
    }
    const runId = asNonEmptyString(entry[STATUS_KEYS.qualityHistoryRow.auditRunId]);
    if (!runId || result.has(runId)) {
      continue;
    }
    const confirmed = finiteNumber(entry[STATUS_KEYS.qualityHistoryRow.confirmedFindings]);
    const partial = finiteNumber(entry[STATUS_KEYS.qualityHistoryRow.partiallyConfirmedFindings]);
    if (confirmed !== null || partial !== null) {
      result.set(runId, (confirmed || 0) + (partial || 0));
    }
  }
  return result;
}

function mapAutostart(rawAutostart) {
  const auto = asObject(rawAutostart);
  if (!auto) {
    return null;
  }
  const enabledRaw = auto[STATUS_KEYS.engineAutostart.enabled];
  const lastResultRaw = auto[STATUS_KEYS.engineAutostart.lastResult];
  return {
    // The platform has not answered yet: nothing is known about the entry, so nothing is offered either.
    checking: auto.checking === true,
    installed: Boolean(auto[STATUS_KEYS.engineAutostart.installed]),
    otherInstallation: auto[STATUS_KEYS.engineAutostart.otherInstallation] === true,
    enabled: typeof enabledRaw === "boolean" ? enabledRaw : null,
    mechanism: asNonEmptyString(auto[STATUS_KEYS.engineAutostart.mechanism]),
    lastResult:
      lastResultRaw === null || lastResultRaw === undefined
        ? null
        : asNonEmptyString(lastResultRaw) || null,
    // A probe that could not answer knows nothing: the screen says "unknown" instead of "not installed".
    probeFailed: Boolean(auto[STATUS_KEYS.engineAutostart.probeFailed]),
  };
}

function mapMaintenanceCounts(rawCounts) {
  const obj = asObject(rawCounts);
  if (!obj) {
    return {};
  }
  const result = {};
  for (const [key, value] of Object.entries(obj)) {
    const name = asNonEmptyString(key);
    const num = finiteNumber(value);
    if (name && num !== null) {
      result[name] = num;
    }
  }
  return result;
}

function mapMaintenanceRuns(rawRuns) {
  if (!Array.isArray(rawRuns)) {
    return null;
  }
  return rawRuns
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((run) => ({
      jobId: asNonEmptyString(run[STATUS_KEYS.maintenanceRun.jobId]),
      state: asNonEmptyString(run[STATUS_KEYS.maintenanceRun.state]).toUpperCase(),
      startedAt: run[STATUS_KEYS.maintenanceRun.startedAt] || null,
      finishedAt: run[STATUS_KEYS.maintenanceRun.finishedAt] || null,
      counts: mapMaintenanceCounts(run[STATUS_KEYS.maintenanceRun.counts]),
    }));
}

function mapEngine(rawEngine) {
  const engine = asObject(rawEngine);
  if (!engine) {
    return null;
  }
  const rawCounts = asObject(engine[STATUS_KEYS.engine.counts]) || {};
  const rawRunningJobs = Array.isArray(engine[STATUS_KEYS.engine.runningJobs])
    ? engine[STATUS_KEYS.engine.runningJobs]
    : [];

  const runningJobs = rawRunningJobs
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((job) => ({
      jobId: asNonEmptyString(job[STATUS_KEYS.runningJob.jobId]),
      kind: asNonEmptyString(job[STATUS_KEYS.runningJob.kind]),
      projectKey: asNonEmptyString(job[STATUS_KEYS.runningJob.projectKey]),
      step: asNonEmptyString(job[STATUS_KEYS.runningJob.step]),
    }));

  const runningCount = finiteNumber(rawCounts[STATUS_KEYS.engineCounts.running]);
  const queuedCount = finiteNumber(rawCounts[STATUS_KEYS.engineCounts.queued]);
  const attentionCount = finiteNumber(rawCounts[STATUS_KEYS.engineCounts.needsAttention]);
  const autostart = mapAutostart(engine[STATUS_KEYS.engine.autostart]);
  const maintenanceRuns = mapMaintenanceRuns(engine[STATUS_KEYS.engine.maintenanceRuns]);

  return {
    running: Boolean(engine[STATUS_KEYS.engine.running]),
    version: asNonEmptyString(engine[STATUS_KEYS.engine.version]),
    pid: engine[STATUS_KEYS.engine.pid] ?? null,
    apiPort: engine[STATUS_KEYS.engine.apiPort] ?? null,
    uptimeSeconds: finiteNumber(engine[STATUS_KEYS.engine.uptimeSeconds]),
    startedAt: engine[STATUS_KEYS.engine.startedAt] || null,
    counts: {
      running: runningCount !== null ? runningCount : runningJobs.length,
      queued: queuedCount !== null ? queuedCount : 0,
      needsAttention: attentionCount !== null ? attentionCount : 0,
    },
    runningJobs,
    autostart,
    maintenanceRuns,
  };
}

function mapProject(rawProject, findingsByRun) {
  const project = asObject(rawProject);
  if (!project) {
    return null;
  }
  const projectKey = asNonEmptyString(project[STATUS_KEYS.project.projectKey]);
  const displayName = asNonEmptyString(project[STATUS_KEYS.project.displayName]) || projectKey;
  const repoPath = asNonEmptyString(project[STATUS_KEYS.project.repoPath]);
  const enabledRaw = project[STATUS_KEYS.project.enabled];
  const enabled = enabledRaw !== 0 && enabledRaw !== false;
  const healthStatus = asNonEmptyString(project[STATUS_KEYS.project.healthStatus]);
  const engineJobState = asNonEmptyString(project[STATUS_KEYS.project.engineJobState]) || null;
  const engineJobReason = asNonEmptyString(project[STATUS_KEYS.project.engineJobReason]) || null;
  const lostProcess = Boolean(project[STATUS_KEYS.project.lostProcess]);

  const runId = asNonEmptyString(project[STATUS_KEYS.project.latestRunId]) || null;
  const runStatus = asNonEmptyString(project[STATUS_KEYS.project.latestRunStatus]) || null;
  const startedAt = project[STATUS_KEYS.project.latestStartedAt] || null;
  const finishedAt = project[STATUS_KEYS.project.latestFinishedAt] || null;

  const latestRun = runId || runStatus
    ? {
        id: runId,
        status: runStatus,
        startedAt,
        finishedAt,
        timestamp: finishedAt || startedAt || null,
        findingsCount: runId && findingsByRun.has(runId) ? findingsByRun.get(runId) : null,
      }
    : null;

  return {
    projectKey,
    displayName,
    repoPath,
    enabled,
    healthStatus,
    engineJobState,
    engineJobReason,
    lostProcess,
    latestRun,
  };
}

/**
 * Map a raw GET /api/v1/status payload into the view model used by Shell and Overview.
 *
 * @param {any} statusDoc
 * @returns {{
 *   engine: {
 *     running: boolean,
 *     version: string,
 *     pid: number|string|null,
 *     apiPort: number|null,
 *     uptimeSeconds: number|null,
 *     startedAt: string|null,
 *     counts: {running: number, queued: number, needsAttention: number},
 *     runningJobs: Array<{jobId: string, kind: string, projectKey: string, step: string}>,
 *     autostart: {checking: boolean, installed: boolean, otherInstallation: boolean, enabled: boolean|null,
 *       mechanism: string, lastResult: string|null, probeFailed: boolean}|null,
 *     maintenanceRuns: Array<{jobId: string, state: string, startedAt: string|null, finishedAt: string|null, counts: Record<string, number>}>|null,
 *   }|null,
 *   projects: Array<{
 *     projectKey: string,
 *     displayName: string,
 *     repoPath: string,
 *     enabled: boolean,
 *     healthStatus: string,
 *     engineJobState: string|null,
 *     engineJobReason: string|null,
 *     lostProcess: boolean,
 *     latestRun: {
 *       id: string|null,
 *       status: string|null,
 *       startedAt: string|null,
 *       finishedAt: string|null,
 *       timestamp: string|null,
 *       findingsCount: number|null,
 *     }|null,
 *   }>,
 *   waitingOverviewCount: number,
 * }}
 */
export function mapStatusDocument(statusDoc) {
  const root = asObject(statusDoc);
  if (!root) {
    return {
      engine: null,
      projects: [],
      waitingOverviewCount: 0,
    };
  }

  const engine = mapEngine(root[STATUS_KEYS.root.engine]);
  const findingsByRun = buildFindingsByRun(root);
  const rawProjects = Array.isArray(root[STATUS_KEYS.root.projects])
    ? root[STATUS_KEYS.root.projects]
    : [];
  const projects = rawProjects
    .map((item) => mapProject(item, findingsByRun))
    .filter(Boolean);

  let waitingProjects = 0;
  for (const project of projects) {
    const status = String((project.latestRun && project.latestRun.status) || "").toUpperCase();
    if (WAITING_RUN_STATUSES.has(status)) {
      waitingProjects += 1;
    }
  }
  const needsAttention = engine ? engine.counts.needsAttention : 0;

  return {
    engine,
    projects,
    waitingOverviewCount: waitingProjects + needsAttention,
  };
}
