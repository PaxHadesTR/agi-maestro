/**
 * View-model mappings for the Projects list and Project detail screens.
 *
 * Wire field names match the real builders:
 * - GET /api/v1/projects: EngineApi.projects_document() / _status_projects()
 * - GET /api/v1/runs: EngineApi.runs_document() (audit_runs table)
 * - GET /api/v1/context: runtime_context.store.context_document() & declaration.spec()
 * - GET /api/v1/benchmarks: benchmarks.store.benchmarks_document() & declarations.resolve_benchmarks()
 * - GET /api/v1/learning/rules: learning.rules_document() & routing_document()
 * - GET /api/v1/projects/<key>/settings: EngineApi.project_settings_document() / project_settings.get_settings()
 */

export const PROJECTS_KEYS = Object.freeze({
  root: Object.freeze({
    projects: "projects",
    count: "count",
  }),
  project: Object.freeze({
    projectKey: "project_key",
    displayName: "display_name",
    repoPath: "repo_path",
    enabled: "enabled",
    healthStatus: "health_status",
    scheduleCron: "schedule_cron",
    latestRunId: "latest_run_id",
    latestRunStatus: "latest_run_status",
    latestStartedAt: "latest_started_at",
    latestFinishedAt: "latest_finished_at",
    engineJobId: "engine_job_id",
    engineJobState: "engine_job_state",
    engineJobReason: "engine_job_reason",
    lostProcess: "lost_process",
    repoRubric: "repo_rubric",
    repoSuppressions: "repo_suppressions",
  }),
  approval: Object.freeze({
    state: "state",
    approveCommand: "approve_command",
    count: "count",
    refusedCount: "refused_count",
    hash: "hash",
    approvedHash: "approved_hash",
  }),
});

/**
 * The `GET /ui/api/projects/discover` document (ADR 0019 §2.6): the list `agimaestro discover-projects` prints, each
 * item marked with the project already registered for its folders.
 */
export const DISCOVERED_PROJECTS_KEYS = Object.freeze({
  root: Object.freeze({
    projects: "projects",
    count: "count",
  }),
  project: Object.freeze({
    projectId: "project_id",
    name: "name",
    folders: "folders",
    configFile: "config_file",
    registered: "registered",
    projectKey: "project_key",
  }),
});

export const RUNS_KEYS = Object.freeze({
  root: Object.freeze({
    runs: "runs",
    count: "count",
  }),
  run: Object.freeze({
    runId: "run_id",
    projectKey: "project_key",
    triggerSource: "trigger_source",
    status: "status",
    baseCommit: "base_commit",
    startedAt: "started_at",
    finishedAt: "finished_at",
    primaryModel: "primary_model",
    profile: "profile",
    scope: "scope",
    error: "error",
    engineJobId: "engine_job_id",
  }),
});

export const CONTEXT_KEYS = Object.freeze({
  root: Object.freeze({
    generatedAt: "generated_at",
    projectKey: "project_key",
    count: "count",
    imagesChecked: "images_checked",
    contexts: "contexts",
  }),
  entry: Object.freeze({
    projectKey: "project_key",
    state: "state",
    reasons: "reasons",
    mode: "mode",
    spec: "spec",
    composePath: "compose_path",
    composeSha256: "compose_sha256",
    imageIds: "image_ids",
    approvedBy: "approved_by",
    approvedAt: "approved_at",
    updatedAt: "updated_at",
  }),
  specCommon: Object.freeze({
    mode: "mode",
    port: "port",
    environment: "environment",
    readiness: "readiness",
    caps: "caps",
  }),
  specImage: Object.freeze({
    image: "image",
    argv: "argv",
  }),
  specCompose: Object.freeze({
    compose: "compose",
  }),
  readiness: Object.freeze({
    path: "path",
    intervalSeconds: "interval_seconds",
    timeoutSeconds: "timeout_seconds",
    startTimeoutSeconds: "start_timeout_seconds",
  }),
  caps: Object.freeze({
    cpus: "cpus",
    memoryMb: "memory_mb",
  }),
  compose: Object.freeze({
    path: "path",
    service: "service",
    sha256: "sha256",
  }),
});

export const RUNTIME_SOURCES_KEYS = Object.freeze({
  root: Object.freeze({
    projectKey: "project_key",
    sources: "sources",
    count: "count",
    runtimeExposure: "runtime_exposure",
  }),
  source: Object.freeze({
    sourceId: "source_id",
    projectKey: "project_key",
    kind: "kind",
    spec: "spec",
    displaySpec: "display_spec",
    createdAt: "created_at",
    lastPulledAt: "last_pulled_at",
    lastError: "last_error",
  }),
});

export const RUNTIME_SOURCE_KIND_LABEL_KEYS = Object.freeze({
  docker: "projectDetail.runtimeKindDocker",
  file: "projectDetail.runtimeKindFile",
  command: "projectDetail.runtimeKindCommand",
});

export const BENCHMARKS_KEYS = Object.freeze({
  root: Object.freeze({
    generatedAt: "generated_at",
    projectKey: "project_key",
    count: "count",
    projects: "projects",
  }),
  project: Object.freeze({
    projectKey: "project_key",
    benchmarks: "benchmarks",
    uiFlows: "ui_flows",
    refused: "refused",
    repositoryState: "repository_state",
    sources: "sources",
    measurements: "measurements",
  }),
  benchmark: Object.freeze({
    name: "name",
    argv: "argv",
    parser: "parser",
    metric: "metric",
    unit: "unit",
    direction: "direction",
    timeout: "timeout",
    needsApp: "needs_app",
    source: "source",
    budget: "budget",
  }),
  budget: Object.freeze({
    stat: "stat",
    value: "value",
    unit: "unit",
  }),
  uiFlow: Object.freeze({
    name: "name",
    start: "start",
    steps: "steps",
    timeout: "timeout",
    source: "source",
  }),
  refused: Object.freeze({
    source: "source",
    kind: "kind",
    index: "index",
    name: "name",
    reason: "reason",
  }),
  measurement: Object.freeze({
    measurementId: "measurement_id",
    runId: "run_id",
    findingId: "finding_id",
    name: "name",
    metric: "metric",
    unit: "unit",
    direction: "direction",
    baseCommit: "base_commit",
    headCommit: "head_commit",
    baseMedian: "base_median",
    headMedian: "head_median",
    ratioMedian: "ratio_median",
    ratioMad: "ratio_mad",
    status: "status",
    reason: "reason",
    exclusive: "exclusive",
    createdAt: "created_at",
  }),
});

export const LEARNING_KEYS = Object.freeze({
  root: Object.freeze({
    generatedAt: "generated_at",
    projectKey: "project_key",
    autoSuppress: "auto_suppress",
    count: "count",
    activeCount: "active_count",
    rules: "rules",
    tombstones: "tombstones",
    tombstoneCount: "tombstone_count",
    routing: "routing",
  }),
  autoSuppress: Object.freeze({
    enabled: "enabled",
    projectKey: "project_key",
    notice: "notice",
    disableCommand: "disable_command",
  }),
  rule: Object.freeze({
    ruleId: "rule_id",
    projectKey: "project_key",
    checkId: "check_id",
    filePath: "file_path",
    dismissals: "dismissals",
    runs: "runs",
    applies: "applies",
    firstDismissedAt: "first_dismissed_at",
    lastDismissedAt: "last_dismissed_at",
    expiresAt: "expires_at",
    expired: "expired",
    state: "state",
    active: "active",
    suppressedFindings: "suppressed_findings",
  }),
  tombstone: Object.freeze({
    tombstoneId: "tombstone_id",
    checkId: "check_id",
    filePath: "file_path",
    ruleId: "rule_id",
    reason: "reason",
    createdAt: "created_at",
  }),
  routing: Object.freeze({
    minSamples: "min_samples",
    count: "count",
    measuredCount: "measured_count",
    pairs: "pairs",
  }),
  routingPair: Object.freeze({
    checkFamily: "check_family",
    writer: "writer",
    samples: "samples",
    verified: "verified",
    successRate: "success_rate",
    measured: "measured",
  }),
});

export const PROJECT_SETTINGS_KEYS = Object.freeze({
  root: Object.freeze({
    projectKey: "project_key",
    displayName: "display_name",
    approvalMode: "approval_mode",
    deliveryMode: "delivery_mode",
    testCommand: "test_command",
    testTimeoutSeconds: "test_timeout_seconds",
    testIsolation: "test_isolation",
    testImage: "test_image",
    allowReserveModels: "allow_reserve_models",
    fixMode: "fix_mode",
    auditProfile: "audit_profile",
    runtimeExposure: "runtime_exposure",
    reportPublish: "report_publish",
    reportPublishPath: "report_publish_path",
    reportPublishBranch: "report_publish_branch",
    embeddingsRemote: "embeddings_remote",
  }),
});

export const PROJECT_APPROVAL_MODES = Object.freeze(["simple", "strict"]);
export const PROJECT_DELIVERY_MODES = Object.freeze(["local", "pull_request", "auto_merge"]);
export const PROJECT_FIX_MODES = Object.freeze(["headless", "chat"]);
export const PROJECT_ISOLATION_MODES = Object.freeze(["auto", "process"]);
export const PROJECT_REPORT_PUBLISH_MODES = Object.freeze(["off", "on"]);
export const PROJECT_REPORT_PUBLISH_DEFAULT_PATH = "reports/agi-maestro";
export const PROJECT_REPORT_PUBLISH_DEFAULT_BRANCH = "agi-maestro-reports";
// Whether a finding's redacted text may leave the machine for the remote embedding provider (ADR 0021 §3):
// `allowed` is the default, and `never` sends nothing and uses the local model, else the deterministic method.
export const PROJECT_EMBEDDINGS_REMOTE_MODES = Object.freeze(["allowed", "never"]);
export const PROJECT_EMBEDDINGS_REMOTE_DEFAULT = "allowed";
export const PROJECT_AUDIT_PROFILES_FALLBACK = Object.freeze([
  "standard",
  "quick-pr",
  "security-deep",
  "pre-release",
]);
// The longest project name the project settings accept, matching `project_settings.MAX_DISPLAY_NAME_CHARS`.
export const PROJECT_DISPLAY_NAME_MAX = 200;
export const PROJECT_TIMEOUT_MIN = 30;
export const PROJECT_TIMEOUT_MAX = 7200;
export const PROJECT_TIMEOUT_DEFAULT = 600;
export const WAITING_REPORT_RUN_STATUSES = Object.freeze(["READY_FOR_REVIEW", "PENDING_APPROVAL"]);

export function hasWaitingReport(project) {
  if (!project || typeof project !== "object") {
    return false;
  }
  const status = asText(project.latestRun && project.latestRun.status).toUpperCase();
  return WAITING_REPORT_RUN_STATUSES.includes(status);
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

function countNestedEntries(rawEntries) {
  const obj = asObject(rawEntries);
  if (!obj) {
    return null;
  }
  let total = 0;
  for (const list of Object.values(obj)) {
    if (Array.isArray(list)) {
      total += list.length;
    }
  }
  return total;
}

function mapApproval(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return {
      state: "absent",
      approveCommand: "",
      count: null,
      fileCount: null,
      enableChecksCount: null,
      refusedCount: null,
      hash: null,
      approvedHash: null,
      error: "",
    };
  }
  const directCount = finiteNumber(obj[PROJECTS_KEYS.approval.count]);
  const altCount =
    finiteNumber(obj.entry_count) ??
    finiteNumber(obj.entries_count) ??
    finiteNumber(obj.rubric_count) ??
    finiteNumber(obj.rubrics_count) ??
    (Array.isArray(obj.rubrics) ? obj.rubrics.length : null) ??
    countNestedEntries(obj.entries);
  const fileCount =
    finiteNumber(obj.file_count) ??
    finiteNumber(obj.files_count) ??
    (Array.isArray(obj.files) ? obj.files.length : null);
  const enableChecksCount =
    finiteNumber(obj.enable_checks_count) ??
    (Array.isArray(obj.enable_checks) ? obj.enable_checks.length : null);
  const refusedCount =
    finiteNumber(obj[PROJECTS_KEYS.approval.refusedCount]) ??
    (Array.isArray(obj.refused) ? obj.refused.length : null);

  return {
    state: asText(obj[PROJECTS_KEYS.approval.state]) || "absent",
    approveCommand: asText(obj[PROJECTS_KEYS.approval.approveCommand]),
    count: directCount !== null ? directCount : altCount,
    fileCount,
    enableChecksCount,
    refusedCount,
    hash: asText(obj[PROJECTS_KEYS.approval.hash]) || null,
    approvedHash: asText(obj[PROJECTS_KEYS.approval.approvedHash]) || null,
    error: asText(obj.error),
  };
}

export function mapProjectsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return { projects: [], count: 0 };
  }
  const rawList = Array.isArray(root[PROJECTS_KEYS.root.projects])
    ? root[PROJECTS_KEYS.root.projects]
    : [];

  const projects = rawList
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => {
      const projectKey = asText(row[PROJECTS_KEYS.project.projectKey]);
      const displayName = asText(row[PROJECTS_KEYS.project.displayName]) || projectKey;
      const enabledRaw = row[PROJECTS_KEYS.project.enabled];
      const latestRunId = asText(row[PROJECTS_KEYS.project.latestRunId]) || null;
      const latestRunStatus = asText(row[PROJECTS_KEYS.project.latestRunStatus]) || null;
      const latestStartedAt = row[PROJECTS_KEYS.project.latestStartedAt] || null;
      const latestFinishedAt = row[PROJECTS_KEYS.project.latestFinishedAt] || null;

      return {
        projectKey,
        displayName,
        repoPath: asText(row[PROJECTS_KEYS.project.repoPath]),
        enabled: enabledRaw !== 0 && enabledRaw !== false,
        healthStatus: asText(row[PROJECTS_KEYS.project.healthStatus]),
        scheduleCron: asText(row[PROJECTS_KEYS.project.scheduleCron]),
        engineJobId: asText(row[PROJECTS_KEYS.project.engineJobId]) || null,
        engineJobState: asText(row[PROJECTS_KEYS.project.engineJobState]) || null,
        engineJobReason: asText(row[PROJECTS_KEYS.project.engineJobReason]) || null,
        lostProcess: Boolean(row[PROJECTS_KEYS.project.lostProcess]),
        repoRubric: mapApproval(row[PROJECTS_KEYS.project.repoRubric]),
        repoSuppressions: mapApproval(row[PROJECTS_KEYS.project.repoSuppressions]),
        latestRun: latestRunId || latestRunStatus
          ? {
              id: latestRunId,
              status: latestRunStatus,
              startedAt: latestStartedAt,
              finishedAt: latestFinishedAt,
              timestamp: latestFinishedAt || latestStartedAt || null,
            }
          : null,
      };
    });

  const count = finiteNumber(root[PROJECTS_KEYS.root.count]);
  return {
    projects,
    count: count !== null ? count : projects.length,
  };
}

/**
 * Map the discovery document of `GET /ui/api/projects/discover` (ADR 0019 §2.6).
 *
 * An item is what the terminal prints — its Antigravity project id, its name, its folders and the configuration file
 * it was read from — plus `registered` and the `projectKey` that already covers it. Discovery decides nothing: an
 * unregistered item is what the owner may register, through the existing `project.register` family.
 */
export function mapDiscoveredProjectsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return { projects: [], count: 0 };
  }
  const rawList = Array.isArray(root[DISCOVERED_PROJECTS_KEYS.root.projects])
    ? root[DISCOVERED_PROJECTS_KEYS.root.projects]
    : [];
  const projects = rawList
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => ({
      projectId: asText(row[DISCOVERED_PROJECTS_KEYS.project.projectId]),
      name: asText(row[DISCOVERED_PROJECTS_KEYS.project.name]),
      folders: Array.isArray(row[DISCOVERED_PROJECTS_KEYS.project.folders])
        ? row[DISCOVERED_PROJECTS_KEYS.project.folders].map((folder) => String(folder))
        : [],
      configFile: asText(row[DISCOVERED_PROJECTS_KEYS.project.configFile]),
      registered: Boolean(row[DISCOVERED_PROJECTS_KEYS.project.registered]),
      projectKey: asText(row[DISCOVERED_PROJECTS_KEYS.project.projectKey]) || null,
    }));
  const count = finiteNumber(root[DISCOVERED_PROJECTS_KEYS.root.count]);
  return { projects, count: count !== null ? count : projects.length };
}

/**
 * A project key a discovered item suggests: the folder's own name, lower-cased, with everything a key may not carry
 * replaced by a dash. The owner edits it in the registration form; nothing is registered from here.
 */
export function suggestProjectKey(discovered) {
  const item = asObject(discovered);
  if (!item) {
    return "";
  }
  const folders = Array.isArray(item.folders) ? item.folders : [];
  const first = folders.length > 0 ? String(folders[0]) : "";
  const base = first.replace(/[\\/]+$/, "").split(/[\\/]/).pop() || asText(item.name);
  const cleaned = base
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return cleaned.slice(0, 48);
}

export function mapRunsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return { runs: [], count: 0 };
  }
  const rawRuns = Array.isArray(root[RUNS_KEYS.root.runs]) ? root[RUNS_KEYS.root.runs] : [];
  const runs = rawRuns
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => ({
      runId: asText(row[RUNS_KEYS.run.runId]),
      projectKey: asText(row[RUNS_KEYS.run.projectKey]),
      triggerSource: asText(row[RUNS_KEYS.run.triggerSource]),
      status: asText(row[RUNS_KEYS.run.status]),
      baseCommit: asText(row[RUNS_KEYS.run.baseCommit]),
      startedAt: row[RUNS_KEYS.run.startedAt] || null,
      finishedAt: row[RUNS_KEYS.run.finishedAt] || null,
      primaryModel: asText(row[RUNS_KEYS.run.primaryModel]),
      profile: asText(row[RUNS_KEYS.run.profile]),
      scope: asText(row[RUNS_KEYS.run.scope]),
      error: asText(row[RUNS_KEYS.run.error]),
      engineJobId: asText(row[RUNS_KEYS.run.engineJobId]) || null,
    }));

  const count = finiteNumber(root[RUNS_KEYS.root.count]);
  return { runs, count: count !== null ? count : runs.length };
}

export function mapContextDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return { imagesChecked: false, entry: null };
  }
  const list = Array.isArray(root[CONTEXT_KEYS.root.contexts])
    ? root[CONTEXT_KEYS.root.contexts]
    : [];
  const raw = asObject(list[0]);
  if (!raw) {
    return {
      imagesChecked: Boolean(root[CONTEXT_KEYS.root.imagesChecked]),
      entry: null,
    };
  }

  const rawSpec = asObject(raw[CONTEXT_KEYS.entry.spec]);
  let spec = null;
  if (rawSpec) {
    const rawReadiness = asObject(rawSpec[CONTEXT_KEYS.specCommon.readiness]);
    const rawCaps = asObject(rawSpec[CONTEXT_KEYS.specCommon.caps]);
    const rawCompose = asObject(rawSpec[CONTEXT_KEYS.specCompose.compose]);
    const rawEnv = asObject(rawSpec[CONTEXT_KEYS.specCommon.environment]) || {};
    const rawArgv = Array.isArray(rawSpec[CONTEXT_KEYS.specImage.argv])
      ? rawSpec[CONTEXT_KEYS.specImage.argv].map((v) => String(v))
      : [];

    spec = {
      mode: asText(rawSpec[CONTEXT_KEYS.specCommon.mode]),
      port: finiteNumber(rawSpec[CONTEXT_KEYS.specCommon.port]),
      environment: Object.entries(rawEnv).map(([k, v]) => ({ key: k, value: String(v) })),
      readiness: rawReadiness
        ? {
            path: asText(rawReadiness[CONTEXT_KEYS.readiness.path]),
            intervalSeconds: finiteNumber(rawReadiness[CONTEXT_KEYS.readiness.intervalSeconds]),
            timeoutSeconds: finiteNumber(rawReadiness[CONTEXT_KEYS.readiness.timeoutSeconds]),
            startTimeoutSeconds: finiteNumber(rawReadiness[CONTEXT_KEYS.readiness.startTimeoutSeconds]),
          }
        : null,
      caps: rawCaps
        ? {
            cpus: finiteNumber(rawCaps[CONTEXT_KEYS.caps.cpus]),
            memoryMb: finiteNumber(rawCaps[CONTEXT_KEYS.caps.memoryMb]),
          }
        : null,
      image: asText(rawSpec[CONTEXT_KEYS.specImage.image]),
      argv: rawArgv,
      compose: rawCompose
        ? {
            path: asText(rawCompose[CONTEXT_KEYS.compose.path]),
            service: asText(rawCompose[CONTEXT_KEYS.compose.service]),
            sha256: asText(rawCompose[CONTEXT_KEYS.compose.sha256]),
          }
        : null,
    };
  }

  const rawImageIds = asObject(raw[CONTEXT_KEYS.entry.imageIds]) || {};
  return {
    imagesChecked: Boolean(root[CONTEXT_KEYS.root.imagesChecked]),
    entry: {
      projectKey: asText(raw[CONTEXT_KEYS.entry.projectKey]),
      state: asText(raw[CONTEXT_KEYS.entry.state]) || "none",
      reasons: Array.isArray(raw[CONTEXT_KEYS.entry.reasons])
        ? raw[CONTEXT_KEYS.entry.reasons].map((r) => String(r))
        : [],
      mode: asText(raw[CONTEXT_KEYS.entry.mode]) || null,
      spec,
      composePath: asText(raw[CONTEXT_KEYS.entry.composePath]) || null,
      composeSha256: asText(raw[CONTEXT_KEYS.entry.composeSha256]) || null,
      imageIds: Object.entries(rawImageIds).map(([ref, id]) => ({ ref, id: String(id) })),
      approvedBy: asText(raw[CONTEXT_KEYS.entry.approvedBy]) || null,
      approvedAt: raw[CONTEXT_KEYS.entry.approvedAt] || null,
      updatedAt: raw[CONTEXT_KEYS.entry.updatedAt] || null,
    },
  };
}

/**
 * Map the runtime log sources of one project (ADR 0016 §3).
 *
 * The document is `agimaestro runtime list --json`'s shape (`{project_key, sources, count, runtime_exposure}`). The
 * HTTP API has no route for it yet, so the project page reads the same block from the context document when the
 * server carries it and falls back to the project settings' `runtime_exposure`; an absent block is an empty list.
 */
export function mapRuntimeSourcesDocument(doc, fallbackExposure = "none") {
  const root = asObject(doc);
  const fallback = asText(fallbackExposure).toLowerCase() || "none";
  if (!root) {
    return { projectKey: "", sources: [], count: 0, exposure: fallback, available: false };
  }
  const rawList = Array.isArray(root[RUNTIME_SOURCES_KEYS.root.sources])
    ? root[RUNTIME_SOURCES_KEYS.root.sources]
    : [];
  const sources = rawList
    .map((raw) => {
      const obj = asObject(raw);
      if (!obj) {
        return null;
      }
      const rawId = obj[RUNTIME_SOURCES_KEYS.source.sourceId];
      return {
        sourceId:
          typeof rawId === "number" && Number.isFinite(rawId) ? rawId : asText(rawId),
        projectKey: asText(obj[RUNTIME_SOURCES_KEYS.source.projectKey]),
        kind: asText(obj[RUNTIME_SOURCES_KEYS.source.kind]).toLowerCase(),
        spec: asObject(obj[RUNTIME_SOURCES_KEYS.source.spec]) || {},
        displaySpec: asText(obj[RUNTIME_SOURCES_KEYS.source.displaySpec]),
        createdAt: obj[RUNTIME_SOURCES_KEYS.source.createdAt] || null,
        lastPulledAt: obj[RUNTIME_SOURCES_KEYS.source.lastPulledAt] || null,
        lastError: asText(obj[RUNTIME_SOURCES_KEYS.source.lastError]) || null,
      };
    })
    .filter(Boolean);
  const exposure = asText(root[RUNTIME_SOURCES_KEYS.root.runtimeExposure]).toLowerCase();
  return {
    projectKey: asText(root[RUNTIME_SOURCES_KEYS.root.projectKey]),
    sources,
    count: finiteNumber(root[RUNTIME_SOURCES_KEYS.root.count]) ?? sources.length,
    exposure: exposure || fallback,
    available: Array.isArray(root[RUNTIME_SOURCES_KEYS.root.sources]),
  };
}

export function runtimeSourceKindLabelKey(kind) {
  const clean = asText(kind).toLowerCase();
  return RUNTIME_SOURCE_KIND_LABEL_KEYS[clean] || null;
}

/** The target of a source's `display_spec` (`docker:web` -> `web`), which is what the owner configured. */
export function runtimeSourceTarget(source) {
  if (!source || typeof source !== "object") {
    return "";
  }
  const display = asText(source.displaySpec);
  const prefix = `${asText(source.kind).toLowerCase()}:`;
  if (prefix !== ":" && display.toLowerCase().startsWith(prefix)) {
    return display.slice(prefix.length);
  }
  return display;
}

export function mapBenchmarksDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return null;
  }
  const projects = Array.isArray(root[BENCHMARKS_KEYS.root.projects])
    ? root[BENCHMARKS_KEYS.root.projects]
    : [];
  const raw = asObject(projects[0]);
  if (!raw) {
    return null;
  }

  const benchmarks = (Array.isArray(raw[BENCHMARKS_KEYS.project.benchmarks])
    ? raw[BENCHMARKS_KEYS.project.benchmarks]
    : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((b) => {
      const rawBudget = asObject(b[BENCHMARKS_KEYS.benchmark.budget]);
      return {
        name: asText(b[BENCHMARKS_KEYS.benchmark.name]),
        argv: Array.isArray(b[BENCHMARKS_KEYS.benchmark.argv])
          ? b[BENCHMARKS_KEYS.benchmark.argv].map((v) => String(v))
          : [],
        parser: asText(b[BENCHMARKS_KEYS.benchmark.parser]),
        metric: asText(b[BENCHMARKS_KEYS.benchmark.metric]),
        unit: asText(b[BENCHMARKS_KEYS.benchmark.unit]),
        direction: asText(b[BENCHMARKS_KEYS.benchmark.direction]),
        timeout: finiteNumber(b[BENCHMARKS_KEYS.benchmark.timeout]),
        needsApp: Boolean(b[BENCHMARKS_KEYS.benchmark.needsApp]),
        source: asText(b[BENCHMARKS_KEYS.benchmark.source]),
        budget: rawBudget
          ? {
              stat: asText(rawBudget[BENCHMARKS_KEYS.budget.stat]),
              value: finiteNumber(rawBudget[BENCHMARKS_KEYS.budget.value]),
              unit: asText(rawBudget[BENCHMARKS_KEYS.budget.unit]),
            }
          : null,
      };
    });

  const uiFlows = (Array.isArray(raw[BENCHMARKS_KEYS.project.uiFlows])
    ? raw[BENCHMARKS_KEYS.project.uiFlows]
    : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((f) => ({
      name: asText(f[BENCHMARKS_KEYS.uiFlow.name]),
      start: asText(f[BENCHMARKS_KEYS.uiFlow.start]),
      stepCount: Array.isArray(f[BENCHMARKS_KEYS.uiFlow.steps])
        ? f[BENCHMARKS_KEYS.uiFlow.steps].length
        : 0,
      timeout: finiteNumber(f[BENCHMARKS_KEYS.uiFlow.timeout]),
      source: asText(f[BENCHMARKS_KEYS.uiFlow.source]),
    }));

  const refused = (Array.isArray(raw[BENCHMARKS_KEYS.project.refused])
    ? raw[BENCHMARKS_KEYS.project.refused]
    : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((r) => ({
      source: asText(r[BENCHMARKS_KEYS.refused.source]),
      kind: asText(r[BENCHMARKS_KEYS.refused.kind]),
      index: finiteNumber(r[BENCHMARKS_KEYS.refused.index]),
      name: asText(r[BENCHMARKS_KEYS.refused.name]),
      reason: asText(r[BENCHMARKS_KEYS.refused.reason]),
    }));

  const measurements = (Array.isArray(raw[BENCHMARKS_KEYS.project.measurements])
    ? raw[BENCHMARKS_KEYS.project.measurements]
    : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((m) => ({
      measurementId: asText(m[BENCHMARKS_KEYS.measurement.measurementId]),
      runId: asText(m[BENCHMARKS_KEYS.measurement.runId]) || null,
      findingId: asText(m[BENCHMARKS_KEYS.measurement.findingId]) || null,
      name: asText(m[BENCHMARKS_KEYS.measurement.name]),
      metric: asText(m[BENCHMARKS_KEYS.measurement.metric]),
      unit: asText(m[BENCHMARKS_KEYS.measurement.unit]),
      direction: asText(m[BENCHMARKS_KEYS.measurement.direction]),
      baseCommit: asText(m[BENCHMARKS_KEYS.measurement.baseCommit]),
      headCommit: asText(m[BENCHMARKS_KEYS.measurement.headCommit]),
      baseMedian: finiteNumber(m[BENCHMARKS_KEYS.measurement.baseMedian]),
      headMedian: finiteNumber(m[BENCHMARKS_KEYS.measurement.headMedian]),
      ratioMedian: finiteNumber(m[BENCHMARKS_KEYS.measurement.ratioMedian]),
      ratioMad: finiteNumber(m[BENCHMARKS_KEYS.measurement.ratioMad]),
      status: asText(m[BENCHMARKS_KEYS.measurement.status]),
      reason: asText(m[BENCHMARKS_KEYS.measurement.reason]),
      exclusive: Boolean(m[BENCHMARKS_KEYS.measurement.exclusive]),
      createdAt: m[BENCHMARKS_KEYS.measurement.createdAt] || null,
    }));

  return {
    projectKey: asText(raw[BENCHMARKS_KEYS.project.projectKey]),
    repositoryState: asText(raw[BENCHMARKS_KEYS.project.repositoryState]) || "absent",
    benchmarks,
    uiFlows,
    refused,
    measurements,
  };
}

export function mapLearningDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      autoSuppress: { enabled: false, projectKey: null, notice: "", disableCommand: "" },
      count: 0,
      activeCount: 0,
      rules: [],
      tombstones: [],
      routing: { minSamples: 5, count: 0, measuredCount: 0, pairs: [] },
    };
  }

  const rawAuto = asObject(root[LEARNING_KEYS.root.autoSuppress]) || {};
  const rules = (Array.isArray(root[LEARNING_KEYS.root.rules]) ? root[LEARNING_KEYS.root.rules] : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((r) => ({
      ruleId: asText(r[LEARNING_KEYS.rule.ruleId]),
      projectKey: asText(r[LEARNING_KEYS.rule.projectKey]),
      checkId: asText(r[LEARNING_KEYS.rule.checkId]),
      filePath: asText(r[LEARNING_KEYS.rule.filePath]),
      dismissals: finiteNumber(r[LEARNING_KEYS.rule.dismissals]) || 0,
      runs: finiteNumber(r[LEARNING_KEYS.rule.runs]) || 0,
      applies: finiteNumber(r[LEARNING_KEYS.rule.applies]) || 0,
      firstDismissedAt: r[LEARNING_KEYS.rule.firstDismissedAt] || null,
      lastDismissedAt: r[LEARNING_KEYS.rule.lastDismissedAt] || null,
      expiresAt: r[LEARNING_KEYS.rule.expiresAt] || null,
      expired: Boolean(r[LEARNING_KEYS.rule.expired]),
      state: asText(r[LEARNING_KEYS.rule.state]),
      active: Boolean(r[LEARNING_KEYS.rule.active]),
      suppressedFindings: finiteNumber(r[LEARNING_KEYS.rule.suppressedFindings]) || 0,
    }));

  const tombstones = (Array.isArray(root[LEARNING_KEYS.root.tombstones])
    ? root[LEARNING_KEYS.root.tombstones]
    : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((tb) => ({
      tombstoneId: asText(tb[LEARNING_KEYS.tombstone.tombstoneId]),
      checkId: asText(tb[LEARNING_KEYS.tombstone.checkId]),
      filePath: asText(tb[LEARNING_KEYS.tombstone.filePath]),
      ruleId: asText(tb[LEARNING_KEYS.tombstone.ruleId]),
      reason: asText(tb[LEARNING_KEYS.tombstone.reason]),
      createdAt: tb[LEARNING_KEYS.tombstone.createdAt] || null,
    }));

  const rawRouting = asObject(root[LEARNING_KEYS.root.routing]) || {};
  const pairs = (Array.isArray(rawRouting[LEARNING_KEYS.routing.pairs])
    ? rawRouting[LEARNING_KEYS.routing.pairs]
    : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((p) => ({
      checkFamily: asText(p[LEARNING_KEYS.routingPair.checkFamily]),
      writer: asText(p[LEARNING_KEYS.routingPair.writer]),
      samples: finiteNumber(p[LEARNING_KEYS.routingPair.samples]) || 0,
      verified: finiteNumber(p[LEARNING_KEYS.routingPair.verified]) || 0,
      successRate: finiteNumber(p[LEARNING_KEYS.routingPair.successRate]) || 0,
      measured: Boolean(p[LEARNING_KEYS.routingPair.measured]),
    }));

  return {
    autoSuppress: {
      enabled: Boolean(rawAuto[LEARNING_KEYS.autoSuppress.enabled]),
      projectKey: asText(rawAuto[LEARNING_KEYS.autoSuppress.projectKey]) || null,
      notice: asText(rawAuto[LEARNING_KEYS.autoSuppress.notice]),
      disableCommand: asText(rawAuto[LEARNING_KEYS.autoSuppress.disableCommand]),
    },
    count: finiteNumber(root[LEARNING_KEYS.root.count]) ?? rules.length,
    activeCount: finiteNumber(root[LEARNING_KEYS.root.activeCount]) ?? 0,
    rules,
    tombstones,
    routing: {
      minSamples: finiteNumber(rawRouting[LEARNING_KEYS.routing.minSamples]) ?? 5,
      count: finiteNumber(rawRouting[LEARNING_KEYS.routing.count]) ?? pairs.length,
      measuredCount: finiteNumber(rawRouting[LEARNING_KEYS.routing.measuredCount]) ?? 0,
      pairs,
    },
  };
}

export function mapProjectSettingsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return null;
  }
  const rawCmd = root[PROJECT_SETTINGS_KEYS.root.testCommand];
  const testCommand = Array.isArray(rawCmd) ? rawCmd.map((part) => String(part)) : null;

  return {
    projectKey: asText(root[PROJECT_SETTINGS_KEYS.root.projectKey]),
    displayName: asText(root[PROJECT_SETTINGS_KEYS.root.displayName]),
    approvalMode: asText(root[PROJECT_SETTINGS_KEYS.root.approvalMode]) || "simple",
    deliveryMode: asText(root[PROJECT_SETTINGS_KEYS.root.deliveryMode]) || "local",
    testCommand,
    testTimeoutSeconds: finiteNumber(root[PROJECT_SETTINGS_KEYS.root.testTimeoutSeconds]),
    testIsolation: asText(root[PROJECT_SETTINGS_KEYS.root.testIsolation]) || "auto",
    testImage: asText(root[PROJECT_SETTINGS_KEYS.root.testImage]) || null,
    allowReserveModels: Boolean(root[PROJECT_SETTINGS_KEYS.root.allowReserveModels]),
    fixMode: asText(root[PROJECT_SETTINGS_KEYS.root.fixMode]) || "headless",
    auditProfile: asText(root[PROJECT_SETTINGS_KEYS.root.auditProfile]) || null,
    runtimeExposure: asText(root[PROJECT_SETTINGS_KEYS.root.runtimeExposure]) || "none",
    reportPublish: asText(root[PROJECT_SETTINGS_KEYS.root.reportPublish]) || "off",
    reportPublishPath:
      asText(root[PROJECT_SETTINGS_KEYS.root.reportPublishPath]) || PROJECT_REPORT_PUBLISH_DEFAULT_PATH,
    reportPublishBranch:
      asText(root[PROJECT_SETTINGS_KEYS.root.reportPublishBranch]) || PROJECT_REPORT_PUBLISH_DEFAULT_BRANCH,
    embeddingsRemote:
      asText(root[PROJECT_SETTINGS_KEYS.root.embeddingsRemote]) || PROJECT_EMBEDDINGS_REMOTE_DEFAULT,
  };
}

export function formatCommandArgs(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    return "";
  }
  return argv
    .map((part) => {
      const str = String(part);
      if (/[\s"']/.test(str)) {
        return `"${str.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
      }
      return str;
    })
    .join(" ");
}

export function parseCommandArgs(text) {
  const raw = typeof text === "string" ? text.trim() : "";
  if (!raw) {
    return null;
  }
  const args = [];
  let current = "";
  let quote = null;
  let inToken = false;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (quote) {
      if (ch === "\\" && quote === '"' && i + 1 < raw.length && (raw[i + 1] === '"' || raw[i + 1] === "\\")) {
        current += raw[i + 1];
        i += 1;
      } else if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      inToken = true;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      inToken = true;
    } else if (/\s/.test(ch)) {
      if (inToken) {
        args.push(current);
        current = "";
        inToken = false;
      }
    } else {
      current += ch;
      inToken = true;
    }
  }
  if (inToken) {
    args.push(current);
  }
  const cleaned = args.filter((item) => item.length > 0);
  return cleaned.length > 0 ? cleaned : null;
}

function stringArraysEqual(left, right) {
  if (!Array.isArray(left) && !Array.isArray(right)) {
    return true;
  }
  if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] !== right[i]) {
      return false;
    }
  }
  return true;
}

export function createProjectSettingsDraft(settingsModel) {
  if (!settingsModel) {
    return null;
  }
  return {
    displayName: settingsModel.displayName || "",
    approvalMode: settingsModel.approvalMode || "simple",
    deliveryMode: settingsModel.deliveryMode || "local",
    fixMode: settingsModel.fixMode || "headless",
    testCommandText: formatCommandArgs(settingsModel.testCommand),
    testTimeoutText:
      settingsModel.testTimeoutSeconds !== null && settingsModel.testTimeoutSeconds !== undefined
        ? String(settingsModel.testTimeoutSeconds)
        : "",
    testIsolation: settingsModel.testIsolation || "auto",
    testImage: settingsModel.testImage || "",
    auditProfile: settingsModel.auditProfile || "",
    allowReserveModels: Boolean(settingsModel.allowReserveModels),
    reportPublish: settingsModel.reportPublish || "off",
    reportPublishPath: settingsModel.reportPublishPath || PROJECT_REPORT_PUBLISH_DEFAULT_PATH,
    reportPublishBranch: settingsModel.reportPublishBranch || PROJECT_REPORT_PUBLISH_DEFAULT_BRANCH,
    embeddingsRemote: settingsModel.embeddingsRemote || PROJECT_EMBEDDINGS_REMOTE_DEFAULT,
  };
}

export function computeProjectSettingsDiff(settingsModel, draft) {
  const changes = {};
  const errors = {};
  if (!settingsModel || !draft) {
    return { changes, changeCount: 0, hasDirtyInput: false, errors };
  }

  // The name the project is shown by, kept apart from the schedule that registering it again would rewrite.
  const origName = asText(settingsModel.displayName);
  const nextName = asText(draft.displayName);
  if (!nextName) {
    errors.display_name = "required";
  } else if (nextName.length > PROJECT_DISPLAY_NAME_MAX) {
    errors.display_name = "too_long";
  } else if (nextName !== origName) {
    changes.display_name = nextName;
  }

  if (draft.approvalMode !== settingsModel.approvalMode) {
    changes.approval_mode = draft.approvalMode;
  }
  if (draft.deliveryMode !== settingsModel.deliveryMode) {
    changes.delivery_mode = draft.deliveryMode;
  }
  if (draft.fixMode !== settingsModel.fixMode) {
    changes.fix_mode = draft.fixMode;
  }

  const origCmd =
    Array.isArray(settingsModel.testCommand) && settingsModel.testCommand.length > 0
      ? settingsModel.testCommand
      : null;
  const nextCmd = parseCommandArgs(draft.testCommandText);
  if (origCmd !== null && nextCmd === null) {
    changes.clear_test_command = true;
  } else if (nextCmd !== null && !stringArraysEqual(origCmd, nextCmd)) {
    changes.test_command = nextCmd;
  }

  const origTimeout = settingsModel.testTimeoutSeconds;
  const trimmedTimeout = asText(draft.testTimeoutText);
  if (trimmedTimeout === "") {
    if (origTimeout !== null && origTimeout !== undefined) {
      errors.test_timeout_seconds = "range";
    }
  } else {
    const parsedTimeout = Number(trimmedTimeout);
    if (
      !Number.isFinite(parsedTimeout) ||
      !Number.isInteger(parsedTimeout) ||
      parsedTimeout < PROJECT_TIMEOUT_MIN ||
      parsedTimeout > PROJECT_TIMEOUT_MAX
    ) {
      errors.test_timeout_seconds = "range";
    } else if (parsedTimeout !== origTimeout) {
      changes.test_timeout_seconds = parsedTimeout;
    }
  }

  if (draft.testIsolation !== settingsModel.testIsolation) {
    changes.test_isolation = draft.testIsolation;
  }

  const origImage = settingsModel.testImage || "";
  const nextImage = asText(draft.testImage);
  if (nextImage !== origImage) {
    changes.test_image = nextImage;
  }

  if (Boolean(draft.allowReserveModels) !== Boolean(settingsModel.allowReserveModels)) {
    changes.allow_reserve_models = Boolean(draft.allowReserveModels);
  }

  const origProfile = settingsModel.auditProfile || "";
  const nextProfile = asText(draft.auditProfile);
  if (nextProfile !== origProfile) {
    changes.audit_profile = nextProfile;
  }

  // Publishing a run's report into the audited repository (ADR 0020 §6): the switch, the folder and the branch.
  const origPublish = settingsModel.reportPublish || "off";
  const nextPublish = draft.reportPublish || "off";
  if (nextPublish !== origPublish) {
    changes.report_publish = nextPublish;
  }
  const origPublishPath = settingsModel.reportPublishPath || PROJECT_REPORT_PUBLISH_DEFAULT_PATH;
  const nextPublishPath = asText(draft.reportPublishPath);
  if (nextPublishPath !== origPublishPath) {
    changes.report_publish_path = nextPublishPath;
  }
  const origPublishBranch = settingsModel.reportPublishBranch || PROJECT_REPORT_PUBLISH_DEFAULT_BRANCH;
  const nextPublishBranch = asText(draft.reportPublishBranch);
  if (nextPublishBranch !== origPublishBranch) {
    changes.report_publish_branch = nextPublishBranch;
  }

  // Whether a finding's redacted text may leave the machine for the remote embedding provider (ADR 0021 §3).
  const origRemote = settingsModel.embeddingsRemote || PROJECT_EMBEDDINGS_REMOTE_DEFAULT;
  const nextRemote = draft.embeddingsRemote || PROJECT_EMBEDDINGS_REMOTE_DEFAULT;
  if (nextRemote !== origRemote) {
    changes.embeddings_remote = nextRemote;
  }

  const changeCount = Object.keys(changes).length;
  const hasErrors = Object.keys(errors).length > 0;
  return {
    changes,
    changeCount,
    hasDirtyInput: changeCount > 0 || hasErrors,
    errors,
  };
}
