/**
 * View-model mappings for GUI decisions and advisor proposal cards (ADR 0018 §3-4).
 *
 * Wire field names match the GUI decisions contract:
 * - POST /ui/api/decisions/preview
 * - POST /ui/api/decisions/commit
 * - GET /ui/api/advisor/proposals?conversation=<id>
 * - POST /ui/api/advisor/proposals/<id>/dismiss
 */

import { webhookOrigin } from "./integrations.js";

export const DECISION_PREVIEW_KEYS = Object.freeze({
  root: Object.freeze({
    family: "family",
    operationClass: "class",
    critical: "critical",
    title: "title",
    items: "items",
    warnings: "warnings",
    previewToken: "preview_token",
    expiresAt: "expires_at",
  }),
  item: Object.freeze({
    kind: "kind",
    id: "id",
    label: "label",
    detail: "detail",
    before: "before",
    after: "after",
  }),
});

export const OPERATION_CLASSES = Object.freeze({
  ROUTINE: "routine",
  CRITICAL: "critical",
  OFFMACHINE: "offmachine",
});

export const OPERATION_CLASS_LABEL_KEYS = Object.freeze({
  routine: "decisions.class.routine",
  critical: "decisions.class.critical",
  offmachine: "decisions.class.offmachine",
});

export const ADVISOR_PROPOSALS_KEYS = Object.freeze({
  root: Object.freeze({
    proposals: "proposals",
  }),
  proposal: Object.freeze({
    proposalId: "proposal_id",
    createdAt: "created_at",
    expiresAt: "expires_at",
    family: "family",
    payload: "payload",
    rationale: "rationale",
    status: "status",
    stale: "stale",
    preview: "preview",
  }),
});

export const DECISION_FAMILIES = Object.freeze({
  FINDINGS_DECIDE: "findings.decide",
  FINDINGS_UNMERGE: "findings.unmerge",
  LEARNING_UNDO: "learning.undo",
  LEARNING_DISABLE: "learning.disable",
  LEARNING_ENABLE: "learning.enable",
  EXECUTION_AUTHORIZE: "execution.authorize",
  EXECUTION_RESUME: "execution.resume",
  DELIVERY_START: "delivery.start",
  PROJECT_SETTINGS: "project.settings",
  PROJECT_REGISTER: "project.register",
  PROJECT_REMOVE: "project.remove",
  CONFIG_SET: "config.set",
  CONFIG_RESET: "config.reset",
  CONFIG_SET_TABLE: "config.set_table",
  SCHEDULE_SET: "schedule.set",
  SCHEDULE_ENABLE: "schedule.enable",
  SCHEDULE_DISABLE: "schedule.disable",
  APPLY_POLICY_SET: "apply_policy.set",
  APPLY_POLICY_REMOVE: "apply_policy.remove",
  ADVISOR_SET: "advisor.set",
  ROUTING_PROPOSAL_APPROVE: "routing.proposal.approve",
  ROUTING_PROPOSAL_REJECT: "routing.proposal.reject",
  ROUTING_RESTORE: "routing.restore",
  ROUTING_DEACTIVATE: "routing.deactivate",
  ROUTING_AUTO_APPROVE: "routing.auto_approve",
  ROUTING_PINS_SET: "routing.pins.set",
  ROUTING_TABLE_APPLY: "routing.table.apply",
  RUBRICS_APPROVE: "rubrics.approve",
  RUBRICS_REVOKE: "rubrics.revoke",
  SUPPRESSIONS_APPROVE: "suppressions.approve",
  SUPPRESSIONS_REVOKE: "suppressions.revoke",
  AUDIT_START: "audit.start",
  SCHEDULE_RUN_NOW: "schedule.run_now",
  JOBS_CANCEL: "jobs.cancel",
  JOBS_RESUME: "jobs.resume",
  VERIFICATION_RECOVER: "verification.recover",
  MAINTENANCE_BACKUP: "maintenance.backup",
  MAINTENANCE_INTEGRITY_CHECK: "maintenance.integrity_check",
  MAINTENANCE_PRUNE: "maintenance.prune",
  NOTIFY_TEST: "notify.test",
  GUI_LOGOUT_ALL: "gui.logout_all",
  MODELS_SYNC: "models.sync",
  MODELS_MEASURE: "models.measure",
  MODELS_PROBE: "models.probe",
  MODELS_RESEARCH: "models.research",
  MODELS_EVIDENCE: "models.evidence",
  MODELS_SETUP: "models.setup",
  MODELS_PROPOSE: "models.propose",
  MODELS_REVIEW: "models.review",
  MODELS_DISPATCH: "models.dispatch",
  REMEDIATIONS_REPLAN: "remediations.replan",
  EXECUTION_START: "execution.start",
  ENGINE_RESTART: "engine.restart",
  ENGINE_STOP: "engine.stop",
  TOOLS_PULL: "tools.pull",
  EMBEDDINGS_SET: "embeddings.set",
  EMBEDDINGS_PROVIDER_SET: "embeddings.provider_set",
  EMBEDDINGS_PROVIDER_REMOVE: "embeddings.provider_remove",
  ENGINE_INSTALL: "engine.install",
  ENGINE_UNINSTALL: "engine.uninstall",
  MCP_REGISTER: "mcp.register",
  MCP_REVOKE: "mcp.revoke",
  CONTEXT_SET: "context.set",
  CONTEXT_REMOVE: "context.remove",
  CONTEXT_CHECK: "context.check",
  RUNTIME_ADD: "runtime.add",
  RUNTIME_REMOVE: "runtime.remove",
  RUNTIME_EXPOSURE: "runtime.exposure",
  RUNTIME_PULL: "runtime.pull",
  BENCH_RUN: "bench.run",
  SCHEDULE_RUN_ALL: "schedule.run_all",
  MAINTENANCE_RECOVER: "maintenance.recover",
  MAINTENANCE_VERIFY_BACKUP: "maintenance.verify_backup",
  REPORT_UPLOAD: "report.upload",
  ADVISORIES_EXPORT: "advisories.export",
  NOTIFY_WEBHOOK_SET: "notify.webhook_set",
  NOTIFY_WEBHOOK_REMOVE: "notify.webhook_remove",
  ENGINE_ROTATE_TOKEN: "engine.rotate_token",
  UPKEEP_UNDO: "upkeep.undo",
  UPKEEP_RUN: "upkeep.run",
  UPDATE_CHECK: "update.check",
  UPDATE_INSTALL: "update.install",
});

export const FINDING_DECISIONS = Object.freeze(["APPLY", "DEFER", "DISMISS", "SKIP"]);
export const FINDINGS_DECIDE_MAX_ITEMS = 200;
export const DISMISS_NOTE_MIN_LENGTH = 3;
export const DISMISS_NOTE_MAX_LENGTH = 500;
export const REJECT_NOTE_MAX_LENGTH = 500;
export const PROPOSAL_PREVIEW_LIMIT = 5;
export const PROPOSAL_POLL_MS = 10000;

/** The runtime context modes `context set` accepts (ADR 0017 §1). */
export const CONTEXT_MODES = Object.freeze(["image", "compose"]);

/** The runtime log source kinds `runtime add` accepts (ADR 0016 §3). */
export const RUNTIME_SOURCE_KINDS = Object.freeze(["docker", "file", "command"]);

/** The model exposure values `runtime exposure` accepts. */
export const RUNTIME_EXPOSURES = Object.freeze(["none", "local", "all"]);

export const RUNTIME_EXPOSURE_LABEL_KEYS = Object.freeze({
  none: "projectDetail.settingExposureNone",
  local: "projectDetail.settingExposureLocal",
  all: "projectDetail.settingExposureAll",
});

/** An environment variable name: the only part of an env entry the GUI ever shows. */
export const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export const REPO_TEXT_DECISION_FAMILIES = Object.freeze([
  DECISION_FAMILIES.RUBRICS_APPROVE,
  DECISION_FAMILIES.RUBRICS_REVOKE,
  DECISION_FAMILIES.SUPPRESSIONS_APPROVE,
  DECISION_FAMILIES.SUPPRESSIONS_REVOKE,
]);

const REPO_TEXT_ITEM_KINDS = new Set([
  "rubric",
  "suppression",
  "enable_check",
  "benchmark",
  "ui_flow",
  "entry",
  "repo_text",
  "file",
]);

export const DECISION_FAMILY_TITLE_KEYS = Object.freeze({
  "findings.decide": "decisions.family.findingsDecide",
  "findings.unmerge": "decisions.family.findingsUnmerge",
  "learning.undo": "decisions.family.learningUndo",
  "learning.disable": "decisions.family.learningDisable",
  "learning.enable": "decisions.family.learningEnable",
  "execution.authorize": "decisions.family.executionAuthorize",
  "execution.resume": "decisions.family.executionResume",
  "delivery.start": "decisions.family.deliveryStart",
  "project.settings": "decisions.family.projectSettings",
  "project.register": "decisions.family.projectRegister",
  "project.remove": "decisions.family.projectRemove",
  "config.set": "decisions.family.configSet",
  "config.reset": "decisions.family.configReset",
  "config.set_table": "decisions.family.configSetTable",
  "schedule.set": "decisions.family.scheduleSet",
  "schedule.enable": "decisions.family.scheduleEnable",
  "schedule.disable": "decisions.family.scheduleDisable",
  "apply_policy.set": "decisions.family.applyPolicySet",
  "apply_policy.remove": "decisions.family.applyPolicyRemove",
  "advisor.set": "decisions.family.advisorSet",
  "routing.proposal.approve": "decisions.family.routingProposalApprove",
  "routing.proposal.reject": "decisions.family.routingProposalReject",
  "routing.restore": "decisions.family.routingRestore",
  "routing.deactivate": "decisions.family.routingDeactivate",
  "routing.auto_approve": "decisions.family.routingAutoApprove",
  "routing.pins.set": "decisions.family.routingPinsSet",
  "routing.table.apply": "decisions.family.routingTableApply",
  "rubrics.approve": "decisions.family.rubricsApprove",
  "rubrics.revoke": "decisions.family.rubricsRevoke",
  "suppressions.approve": "decisions.family.suppressionsApprove",
  "suppressions.revoke": "decisions.family.suppressionsRevoke",
  "audit.start": "decisions.family.auditStart",
  "schedule.run_now": "decisions.family.scheduleRunNow",
  "jobs.cancel": "decisions.family.jobsCancel",
  "jobs.resume": "decisions.family.jobsResume",
  "verification.recover": "decisions.family.verificationRecover",
  "maintenance.backup": "decisions.family.maintenanceBackup",
  "maintenance.integrity_check": "decisions.family.maintenanceIntegrityCheck",
  "maintenance.prune": "decisions.family.maintenancePrune",
  "notify.test": "decisions.family.notifyTest",
  "gui.logout_all": "decisions.family.guiLogoutAll",
  "models.sync": "decisions.family.modelsSync",
  "models.measure": "decisions.family.modelsMeasure",
  "models.probe": "decisions.family.modelsProbe",
  "models.research": "decisions.family.modelsResearch",
  "models.evidence": "decisions.family.modelsEvidence",
  "models.setup": "decisions.family.modelsSetup",
  "models.propose": "decisions.family.modelsPropose",
  "models.review": "decisions.family.modelsReview",
  "models.dispatch": "decisions.family.modelsDispatch",
  "remediations.replan": "decisions.family.remediationsReplan",
  "execution.start": "decisions.family.executionStart",
  "engine.restart": "decisions.family.engineRestart",
  "engine.stop": "decisions.family.engineStop",
  "tools.pull": "decisions.family.toolsPull",
  "embeddings.set": "decisions.family.embeddingsSet",
  "embeddings.provider_set": "decisions.family.embeddingsProviderSet",
  "embeddings.provider_remove": "decisions.family.embeddingsProviderRemove",
  "engine.install": "decisions.family.engineInstall",
  "engine.uninstall": "decisions.family.engineUninstall",
  "mcp.register": "decisions.family.mcpRegister",
  "mcp.revoke": "decisions.family.mcpRevoke",
  "context.set": "decisions.family.contextSet",
  "context.remove": "decisions.family.contextRemove",
  "context.check": "decisions.family.contextCheck",
  "runtime.add": "decisions.family.runtimeAdd",
  "runtime.remove": "decisions.family.runtimeRemove",
  "runtime.exposure": "decisions.family.runtimeExposure",
  "runtime.pull": "decisions.family.runtimePull",
  "bench.run": "decisions.family.benchRun",
  "schedule.run_all": "decisions.family.scheduleRunAll",
  "maintenance.recover": "decisions.family.maintenanceRecover",
  "maintenance.verify_backup": "decisions.family.maintenanceVerifyBackup",
  "report.upload": "decisions.family.reportUpload",
  "advisories.export": "decisions.family.advisoriesExport",
  "notify.webhook_set": "decisions.family.notifyWebhookSet",
  "notify.webhook_remove": "decisions.family.notifyWebhookRemove",
  "engine.rotate_token": "decisions.family.engineRotateToken",
  "upkeep.undo": "decisions.family.upkeepUndo",
  "upkeep.run": "decisions.family.upkeepRun",
  "update.check": "decisions.family.updateCheck",
  "update.install": "decisions.family.updateInstall",
});

export const QUOTA_SPENDING_FAMILIES = Object.freeze([
  DECISION_FAMILIES.MODELS_MEASURE,
  DECISION_FAMILIES.MODELS_PROBE,
  DECISION_FAMILIES.MODELS_RESEARCH,
  DECISION_FAMILIES.MODELS_SETUP,
  DECISION_FAMILIES.MODELS_DISPATCH,
  DECISION_FAMILIES.REMEDIATIONS_REPLAN,
]);

/**
 * The task types `agimaestro model-dispatch --task` routes (`model_policy.TaskType`), in the order the program
 * declares them, and the severities and execution intents its `--severity` and `--intent` take.
 */
export const DISPATCH_TASK_TYPES = Object.freeze([
  "PRIMARY_AUDIT",
  "REPOSITORY_EXPLORATION",
  "FINDING_CLASSIFICATION",
  "ROUTINE_VERIFICATION",
  "CRITICAL_VERIFICATION",
  "ROUTINE_RED_TEAM",
  "CRITICAL_RED_TEAM",
  "REPAIR_PLANNING",
  "REPAIR_WORKER",
  "REPAIR",
  "DIFF_REVIEW",
  "TEST_SCENARIO_GENERATION",
  "TEST_FAILURE_ANALYSIS",
  "REPORT_GENERATION",
]);

export const DISPATCH_SEVERITIES = Object.freeze(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
export const DISPATCH_SEVERITY_DEFAULT = "MEDIUM";

export const DISPATCH_INTENTS = Object.freeze([
  "PRELIMINARY_ANALYSIS",
  "ROUTINE_VERIFICATION",
  "REQUIRED_CRITICAL_VERIFICATION",
]);
export const DISPATCH_INTENT_DEFAULT = "ROUTINE_VERIFICATION";

/** The prompt's bound and the timeout's bounds, exactly the server's (`gui_decisions`). */
export const DISPATCH_PROMPT_MAX_LENGTH = 20000;
export const DISPATCH_TIMEOUT_MIN = 10;
export const DISPATCH_TIMEOUT_MAX = 1800;
export const DISPATCH_TIMEOUT_DEFAULT = 120;

/**
 * The families whose confirmation names what leaves the machine and to whom (ADR 0019 §2.1, §2.4):
 * `report upload`, `advisories export`, the webhook (set, remove) and the API token's rotation.
 *
 * Their previews carry structured items instead of downloads, so the dialog renders the send box
 * (`components/decision-dialog.js`) rather than the download list.
 */
export const SEND_PREVIEW_FAMILIES = Object.freeze([
  DECISION_FAMILIES.REPORT_UPLOAD,
  DECISION_FAMILIES.ADVISORIES_EXPORT,
  DECISION_FAMILIES.NOTIFY_WEBHOOK_SET,
  DECISION_FAMILIES.NOTIFY_WEBHOOK_REMOVE,
  DECISION_FAMILIES.ENGINE_ROTATE_TOKEN,
]);

/** The item kinds the send box renders as a fact row: label and detail, nothing else. */
const SEND_FACT_ITEM_KINDS = new Set([
  "repository",
  "ref",
  "commit",
  "visibility",
  "credential",
  "destination",
  "session",
  "setting",
]);

const QUOTA_MODEL_ITEM_KINDS = new Set(["model", "line", "model_line", "candidate", "finding"]);
const QUOTA_POOL_ITEM_KINDS = new Set(["pool", "quota", "quota_pool", "budget", "budget_scope"]);
const QUOTA_CALL_ITEM_KINDS = new Set(["call", "calls", "step", "fixture", "fixtures"]);

function asObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : null;
}

function asText(value) {
  if (value === null || value === undefined) {
    return "";
  }
  return String(value).trim();
}

function asRawString(value) {
  if (value === null || value === undefined) {
    return "";
  }
  return String(value);
}

function asTextList(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map((item) => asText(item)).filter(Boolean);
}

function finiteNumber(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function decisionFamilyTitleKey(family) {
  const cleaned = asText(family);
  if (!cleaned) {
    return null;
  }
  if (Object.prototype.hasOwnProperty.call(DECISION_FAMILY_TITLE_KEYS, cleaned)) {
    return DECISION_FAMILY_TITLE_KEYS[cleaned];
  }
  return null;
}

export function mapDecisionPreviewItem(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const beforeRaw = obj[DECISION_PREVIEW_KEYS.item.before];
  const afterRaw = obj[DECISION_PREVIEW_KEYS.item.after];
  const approxMbRaw =
    typeof obj.approx_size_mb === "number" && Number.isFinite(obj.approx_size_mb)
      ? obj.approx_size_mb
      : typeof obj.size_mb === "number" && Number.isFinite(obj.size_mb)
        ? obj.size_mb
        : typeof obj.size_bytes === "number" && Number.isFinite(obj.size_bytes)
          ? obj.size_bytes / (1024 * 1024)
          : null;
  return {
    kind: asText(obj[DECISION_PREVIEW_KEYS.item.kind]),
    id: asText(obj[DECISION_PREVIEW_KEYS.item.id]),
    label: asText(obj[DECISION_PREVIEW_KEYS.item.label]),
    detail: asText(obj[DECISION_PREVIEW_KEYS.item.detail]),
    before: beforeRaw !== null && beforeRaw !== undefined && String(beforeRaw).trim() !== ""
      ? String(beforeRaw).trim()
      : null,
    after: afterRaw !== null && afterRaw !== undefined && String(afterRaw).trim() !== ""
      ? String(afterRaw).trim()
      : null,
    source: asText(obj.source) || asText(obj.registry) || asText(obj.url) || "",
    sizeMb: approxMbRaw,
    sizeText: asText(obj.size) || "",
    digest: asText(obj.digest) || asText(obj.sha256) || "",
    skipped: Boolean(obj.skipped),
    runsOnHost: Boolean(obj.runs_on_host),
    origin: asText(obj.origin) || "",
    labels: asTextList(obj.labels),
    paths: asTextList(obj.paths),
    events: asTextList(obj.events),
    payloadFields: asTextList(obj.payload_fields),
    clients: asTextList(obj.clients),
    exported: Boolean(obj.exported),
    results: finiteNumber(obj.results),
    rules: finiteNumber(obj.rules),
    files: finiteNumber(obj.files),
    path: asText(obj.path) || "",
  };
}

/**
 * True when a preview item is a command the program runs on this computer (a `command:` runtime source,
 * `context check`, `bench run`): the dialog marks it with its own warning style (ADR 0019 §2.1).
 */
export function isHostCommandPreviewItem(item) {
  if (!item || typeof item !== "object") {
    return false;
  }
  if (item.runsOnHost === true) {
    return true;
  }
  const kind = asText(item.kind).toLowerCase();
  return kind === "host_command" || kind === "host";
}

export function isRepoTextDecisionFamily(family) {
  const cleaned = asText(family);
  return REPO_TEXT_DECISION_FAMILIES.includes(cleaned);
}

export function isHashPreviewItem(item) {
  if (!item || typeof item !== "object") {
    return false;
  }
  const kind = asText(item.kind).toLowerCase();
  const id = asText(item.id).toLowerCase();
  return kind === "hash" || kind === "sha256" || id === "hash" || id === "sha256";
}

export function isRefusedPreviewItem(item) {
  if (!item || typeof item !== "object") {
    return false;
  }
  const kind = asText(item.kind).toLowerCase();
  return kind === "refused" || kind === "refused_entry";
}

/**
 * A preview item that asks for a second, explicit confirmation (ADR 0020 §6).
 *
 * The server names the field the commit requires in `id` (`confirm_public`), so the dialog renders one checkbox per
 * such item and sends `{<id>: true}` in the payload — the preview token covers the answer, so ticking it re-runs the
 * preview and the commit sends what the owner confirmed.
 */
export function isConfirmationPreviewItem(item) {
  if (!item || typeof item !== "object") {
    return false;
  }
  return asText(item.kind).toLowerCase() === "confirmation" && Boolean(asText(item.id));
}

export function isRepoTextPreviewItem(family, item) {
  if (!item || typeof item !== "object") {
    return false;
  }
  if (isHashPreviewItem(item) || isRefusedPreviewItem(item)) {
    return false;
  }
  const kind = asText(item.kind).toLowerCase();
  return isRepoTextDecisionFamily(family) || REPO_TEXT_ITEM_KINDS.has(kind);
}

export function isQuotaSpendingOperation(family, payload = null, preview = null) {
  const cleaned = asText(family);
  if (QUOTA_SPENDING_FAMILIES.includes(cleaned)) {
    return true;
  }
  if (cleaned === DECISION_FAMILIES.MODELS_SYNC) {
    if (payload && (payload.probe === true || payload.measure === true)) {
      return true;
    }
    const items = preview && Array.isArray(preview.items) ? preview.items : [];
    return items.some((item) => {
      const kind = asText(item && item.kind).toLowerCase();
      return (
        QUOTA_MODEL_ITEM_KINDS.has(kind) ||
        QUOTA_POOL_ITEM_KINDS.has(kind) ||
        QUOTA_CALL_ITEM_KINDS.has(kind)
      );
    });
  }
  return false;
}

export function extractQuotaPreviewSummary(preview, regularItems = null) {
  const items = Array.isArray(regularItems)
    ? regularItems
    : preview && Array.isArray(preview.items)
      ? preview.items
      : [];
  const models = [];
  const calls = [];
  const pools = [];
  const other = [];

  for (const item of items) {
    if (!item || typeof item !== "object") {
      continue;
    }
    const kind = asText(item.kind).toLowerCase();
    if (QUOTA_POOL_ITEM_KINDS.has(kind)) {
      pools.push(item);
    } else if (QUOTA_CALL_ITEM_KINDS.has(kind)) {
      calls.push(item);
    } else if (QUOTA_MODEL_ITEM_KINDS.has(kind)) {
      models.push(item);
    } else {
      other.push(item);
    }
  }

  return {
    models,
    calls,
    pools,
    other,
    hasStructured: models.length > 0 || calls.length > 0 || pools.length > 0,
  };
}

const DOWNLOAD_ITEM_KINDS = new Set(["image", "tool", "asset", "download", "model", "tool_image", "tool_asset"]);
const SKIPPED_ITEM_KINDS = new Set(["skipped", "present", "already_present"]);
const SIZE_MB_RE = /~?\s*(\d+(?:\.\d+)?)\s*(GB|MB|KB)\b/i;
const DIGEST_RE = /\b(sha256:[a-f0-9]{8,64}|[a-f0-9]{64})\b/i;

function parseSizeMbFromText(text) {
  const raw = asText(text);
  if (!raw) {
    return null;
  }
  const match = SIZE_MB_RE.exec(raw);
  if (!match) {
    return null;
  }
  const num = Number(match[1]);
  if (!Number.isFinite(num)) {
    return null;
  }
  const unit = match[2].toUpperCase();
  if (unit === "GB") {
    return num * 1024;
  }
  if (unit === "KB") {
    return num / 1024;
  }
  return num;
}

function parseSourceFromDetail(detail) {
  const raw = asText(detail);
  if (!raw) {
    return "";
  }
  const parts = raw.split(/\s*[·|]\s*/);
  for (const part of parts) {
    const trimmed = part.trim();
    if (/^(?:source|registry|url|from)\s*:/i.test(trimmed)) {
      return trimmed.replace(/^(?:source|registry|url|from)\s*:\s*/i, "").trim();
    }
    if (/^(?:ghcr\.io|mcr\.microsoft\.com|docker\.io|quay\.io|registry\.|files\.pythonhosted\.org|ollama)/i.test(trimmed)) {
      return trimmed;
    }
  }
  return "";
}

function parseDigestFromText(text) {
  const raw = asText(text);
  if (!raw) {
    return "";
  }
  const match = DIGEST_RE.exec(raw);
  return match ? match[1] : "";
}

export function extractOffmachineDownloadsSummary(preview, regularItems = null) {
  const items = Array.isArray(regularItems)
    ? regularItems
    : preview && Array.isArray(preview.items)
      ? preview.items
      : [];
  const downloads = [];
  const skipped = [];
  const other = [];
  let sumMb = 0;
  let hasAnySize = false;
  // The server marks each off-machine item: `download` (fetched or not), `source`, `size_bytes`, `digest`.
  // When it does, those fields decide; the text heuristics below are only for a preview that carries none.
  const structured = items.some((entry) => entry && typeof entry === "object" && typeof entry.download === "boolean");

  for (const item of items) {
    if (!item || typeof item !== "object") {
      continue;
    }
    const kind = asText(item.kind).toLowerCase();
    const afterNorm = asText(item.after).toLowerCase();
    if (structured) {
      if (item.download === true) {
        const bytes =
          typeof item.size_bytes === "number" && Number.isFinite(item.size_bytes) ? item.size_bytes : null;
        const sizeMbStructured = bytes !== null ? Math.round((bytes / 1048576) * 10) / 10 : null;
        if (sizeMbStructured !== null) {
          sumMb += sizeMbStructured;
          hasAnySize = true;
        }
        downloads.push({
          kind,
          id: item.id || "",
          label: item.label || item.id || "",
          source: asText(item.source),
          sizeMb: sizeMbStructured,
          sizeText: "",
          digest: asText(item.digest),
          detail: item.detail || "",
        });
      } else if (item.download === false) {
        skipped.push({ id: item.id || "", label: item.label || item.id || "", detail: item.detail || "" });
      } else {
        other.push(item);
      }
      continue;
    }
    const isSkipped =
      Boolean(item.skipped) ||
      SKIPPED_ITEM_KINDS.has(kind) ||
      afterNorm === "skipped" ||
      afterNorm === "present" ||
      afterNorm === "already present";
    if (isSkipped) {
      skipped.push({
        id: item.id || "",
        label: item.label || item.id || "",
        detail: item.detail || "",
      });
      continue;
    }

    const sizeMb =
      typeof item.sizeMb === "number" && Number.isFinite(item.sizeMb)
        ? item.sizeMb
        : parseSizeMbFromText(item.sizeText) ?? parseSizeMbFromText(item.detail);
    const source = item.source || parseSourceFromDetail(item.detail);
    const digest = item.digest || parseDigestFromText(item.detail) || parseDigestFromText(item.label);
    const isDownload =
      DOWNLOAD_ITEM_KINDS.has(kind) ||
      Boolean(source && (sizeMb !== null || digest)) ||
      afterNorm === "pull" ||
      afterNorm === "download";

    if (isDownload) {
      if (sizeMb !== null && Number.isFinite(sizeMb)) {
        sumMb += sizeMb;
        hasAnySize = true;
      }
      downloads.push({
        kind,
        id: item.id || "",
        label: item.label || item.id || "",
        source,
        sizeMb,
        sizeText: item.sizeText || "",
        digest,
        detail: item.detail || "",
      });
    } else {
      other.push(item);
    }
  }

  const explicitTotal =
    preview && typeof preview.totalSizeMb === "number" && Number.isFinite(preview.totalSizeMb)
      ? preview.totalSizeMb
      : null;

  return {
    downloads,
    skipped,
    other,
    totalSizeMb: explicitTotal !== null ? explicitTotal : hasAnySize ? Math.round(sumMb * 10) / 10 : null,
    hasDownloads: downloads.length > 0,
  };
}

/**
 * True when a family's confirmation names what leaves the machine and to whom (ADR 0019 §2.1, §2.4).
 */
export function isSendPreviewFamily(family) {
  return SEND_PREVIEW_FAMILIES.includes(asText(family));
}

/**
 * Split a send preview's items into the parts the send box renders.
 *
 * `facts` are the plain rows (repository, ref, commit, visibility, credential, destination, session);
 * `sarif` is the document's own counts and the first paths it names; `issues` are the advisories the export opens
 * (an already exported one carries `exported: true`); `webhook` is the host that receives the events and the payload
 * fields, never the address; `token` is where the new token is written and what stops working with the old one.
 * Anything else is kept in `other` and rendered as a plain line, so a preview the GUI does not know still shows.
 */
export function extractSendPreviewSummary(preview, regularItems = null) {
  const items = Array.isArray(regularItems)
    ? regularItems
    : preview && Array.isArray(preview.items)
      ? preview.items
      : [];
  const facts = [];
  const issues = [];
  const other = [];
  let sarif = null;
  let webhook = null;
  let token = null;

  for (const item of items) {
    if (!item || typeof item !== "object") {
      continue;
    }
    const kind = asText(item.kind).toLowerCase();
    if (kind === "sarif") {
      sarif = {
        label: asText(item.label) || "",
        detail: asText(item.detail) || "",
        results: finiteNumber(item.results),
        rules: finiteNumber(item.rules),
        files: finiteNumber(item.files),
        paths: Array.isArray(item.paths) ? item.paths : [],
      };
      continue;
    }
    if (kind === "issue" || kind === "skipped") {
      issues.push({
        id: asText(item.id),
        title: asText(item.label) || asText(item.id),
        detail: asText(item.detail),
        labels: Array.isArray(item.labels) ? item.labels : [],
        exported: kind === "skipped" || item.exported === true,
      });
      continue;
    }
    if (kind === "webhook") {
      webhook = {
        origin: asText(item.origin),
        format: asText(item.format),
        events: Array.isArray(item.events) ? item.events : [],
        payloadFields: Array.isArray(item.payload_fields) ? item.payload_fields : [],
      };
      continue;
    }
    if (kind === "token") {
      token = {
        label: asText(item.label) || "",
        detail: asText(item.detail) || "",
        path: asText(item.path),
        clients: Array.isArray(item.clients) ? item.clients : [],
      };
      continue;
    }
    if (SEND_FACT_ITEM_KINDS.has(kind)) {
      facts.push({
        kind,
        label: asText(item.label) || asText(item.id),
        detail: asText(item.detail) || asText(item.after) || "",
      });
      continue;
    }
    other.push(item);
  }

  return {
    facts,
    issues,
    other,
    sarif,
    webhook,
    token,
    hasStructured:
      facts.length > 0 ||
      issues.length > 0 ||
      Boolean(sarif) ||
      Boolean(webhook) ||
      Boolean(token),
  };
}

export function normalizeOperationClass(rawClass, criticalFallback = false) {
  const lowered = asText(rawClass).toLowerCase();
  if (
    lowered === OPERATION_CLASSES.ROUTINE ||
    lowered === OPERATION_CLASSES.CRITICAL ||
    lowered === OPERATION_CLASSES.OFFMACHINE
  ) {
    return lowered;
  }
  return criticalFallback ? OPERATION_CLASSES.CRITICAL : OPERATION_CLASSES.ROUTINE;
}

export function operationClassLabelKey(operationClass) {
  const norm = normalizeOperationClass(operationClass, false);
  return OPERATION_CLASS_LABEL_KEYS[norm] || OPERATION_CLASS_LABEL_KEYS.routine;
}

export function mapDecisionPreview(doc) {
  const root = asObject(doc);
  if (!root) {
    return null;
  }
  const rawItems = Array.isArray(root[DECISION_PREVIEW_KEYS.root.items])
    ? root[DECISION_PREVIEW_KEYS.root.items]
    : [];
  const rawWarnings = Array.isArray(root[DECISION_PREVIEW_KEYS.root.warnings])
    ? root[DECISION_PREVIEW_KEYS.root.warnings]
    : [];
  const rawCritical = Boolean(root[DECISION_PREVIEW_KEYS.root.critical]);
  const operationClass = normalizeOperationClass(
    root[DECISION_PREVIEW_KEYS.root.operationClass],
    rawCritical
  );
  return {
    family: asText(root[DECISION_PREVIEW_KEYS.root.family]),
    operationClass,
    critical: operationClass !== OPERATION_CLASSES.ROUTINE,
    title: asText(root[DECISION_PREVIEW_KEYS.root.title]),
    items: rawItems.map(mapDecisionPreviewItem).filter(Boolean),
    warnings: rawWarnings.map((w) => asText(w)).filter(Boolean),
    hash: asText(root.hash) || asText(root.sha256) || "",
    totalSizeMb:
      typeof root.total_size_mb === "number" && Number.isFinite(root.total_size_mb)
        ? root.total_size_mb
        : null,
    previewToken: asText(root[DECISION_PREVIEW_KEYS.root.previewToken]),
    expiresAt: root[DECISION_PREVIEW_KEYS.root.expiresAt] || null,
  };
}

export function mapDecisionInvalidItems(data) {
  const root = asObject(data);
  if (!root || !Array.isArray(root.items)) {
    return [];
  }
  return root.items
    .map((raw) => {
      const obj = asObject(raw);
      if (!obj) {
        return null;
      }
      const findingId = asText(obj.finding_id) || asText(obj.id);
      const reason = asText(obj.reason);
      if (!findingId && !reason) {
        return null;
      }
      return { findingId, reason };
    })
    .filter(Boolean);
}

export function mapAdvisorProposal(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const proposalId = asText(obj[ADVISOR_PROPOSALS_KEYS.proposal.proposalId]);
  if (!proposalId) {
    return null;
  }
  const rawPreview = asObject(obj[ADVISOR_PROPOSALS_KEYS.proposal.preview]);
  const preview = rawPreview ? mapDecisionPreview(rawPreview) : null;
  const rawPayload = asObject(obj[ADVISOR_PROPOSALS_KEYS.proposal.payload]);
  const fallbackPayload = rawPreview ? asObject(rawPreview.payload) : null;
  const status = asText(obj[ADVISOR_PROPOSALS_KEYS.proposal.status]).toLowerCase() || "pending";
  return {
    proposalId,
    createdAt: obj[ADVISOR_PROPOSALS_KEYS.proposal.createdAt] || null,
    expiresAt: obj[ADVISOR_PROPOSALS_KEYS.proposal.expiresAt] || null,
    family: asText(obj[ADVISOR_PROPOSALS_KEYS.proposal.family]) || (preview ? preview.family : ""),
    payload: rawPayload || fallbackPayload || null,
    rationale: asRawString(obj[ADVISOR_PROPOSALS_KEYS.proposal.rationale]),
    status,
    stale: Boolean(obj[ADVISOR_PROPOSALS_KEYS.proposal.stale]),
    preview,
  };
}

export function mapAdvisorProposalsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return { proposals: [] };
  }
  const rawList = Array.isArray(root[ADVISOR_PROPOSALS_KEYS.root.proposals])
    ? root[ADVISOR_PROPOSALS_KEYS.root.proposals]
    : [];
  return {
    proposals: rawList.map(mapAdvisorProposal).filter(Boolean),
  };
}

export function isProposalActionable(proposal) {
  if (!proposal) {
    return false;
  }
  return proposal.status === "pending" && !proposal.stale;
}

export function buildFindingsDecidePayload(runId, findingIds, decision, note = null) {
  const cleanRunId = asText(runId);
  const cleanDecision = asText(decision).toUpperCase();
  const cleanNote = typeof note === "string" && note.trim() ? note.trim() : null;
  const decisions = [];
  for (const id of findingIds || []) {
    const cleanId = asText(id);
    if (!cleanId) {
      continue;
    }
    const item = {
      finding_id: cleanId,
      decision: cleanDecision,
    };
    if (cleanNote !== null) {
      item.note = cleanNote;
    }
    decisions.push(item);
  }
  return {
    run_id: cleanRunId,
    decisions,
  };
}

export function buildFindingsUnmergePayload(findingId) {
  return {
    finding_id: asText(findingId),
  };
}

export function buildLearningUndoPayload(ruleId) {
  return {
    rule_id: asText(ruleId),
  };
}

export function buildExecutionAuthorizePayload(projectKey, runId) {
  return {
    project_key: asText(projectKey),
    run_id: asText(runId),
  };
}

export function buildExecutionResumePayload(execId) {
  return {
    exec_id: asText(execId),
  };
}

export function buildDeliveryStartPayload(projectKey, execId) {
  return {
    project_key: asText(projectKey),
    exec_id: asText(execId),
  };
}

export function buildProjectSettingsPayload(projectKey, changes) {
  const cleanChanges = asObject(changes) ? { ...changes } : {};
  return {
    project_key: asText(projectKey),
    changes: cleanChanges,
  };
}

export function buildConfigSetPayload(key, value) {
  return {
    key: asText(key),
    value,
  };
}

export function buildConfigResetPayload(key) {
  return {
    key: asText(key),
  };
}

export function buildConfigSetTablePayload(table, value) {
  return {
    table: asText(table),
    value,
  };
}

/** `enable`: a frequency chosen for a schedule that is off switches it on in the same decision. */
export function buildScheduleSetPayload(scheduleId, cron, { enable = false } = {}) {
  const payload = {
    schedule_id: asText(scheduleId),
    cron: asText(cron),
  };
  if (enable) {
    payload.enable = true;
  }
  return payload;
}

export function buildScheduleEnablePayload(scheduleId) {
  return {
    schedule_id: asText(scheduleId),
  };
}

export function buildScheduleDisablePayload(scheduleId) {
  return {
    schedule_id: asText(scheduleId),
  };
}

export function buildProjectRegisterPayload({
  key = null,
  path,
  name = null,
  cron = null,
  scheduleEnabled = null,
} = {}) {
  const payload = {
    path: asText(path),
  };
  const cleanKey = asText(key);
  if (cleanKey) {
    payload.key = cleanKey;
  }
  const cleanName = asText(name);
  if (cleanName) {
    payload.name = cleanName;
  }
  const cleanCron = asText(cron);
  if (cleanCron) {
    payload.cron = cleanCron;
  }
  if (typeof scheduleEnabled === "boolean") {
    payload.schedule_enabled = scheduleEnabled;
  }
  return payload;
}

export function buildProjectRemovePayload(projectKey) {
  return {
    project_key: asText(projectKey),
  };
}

export function buildApplyPolicySetPayload(projectKey, policyFields = {}) {
  const payload = {};
  const cleanKey = asText(projectKey);
  if (cleanKey && cleanKey !== "*") {
    payload.project_key = cleanKey;
  }
  const fields = asObject(policyFields) || {};
  for (const [k, v] of Object.entries(fields)) {
    if (v !== undefined) {
      payload[k] = v;
    }
  }
  return payload;
}

export function buildApplyPolicyRemovePayload(projectKey = null) {
  const cleanKey = asText(projectKey);
  return cleanKey && cleanKey !== "*" ? { project_key: cleanKey } : {};
}

export function buildAdvisorSetPayload({ backend, model = null, weeklyReport = undefined } = {}) {
  const payload = {
    backend: asText(backend),
  };
  const cleanModel = asText(model);
  if (cleanModel) {
    payload.model = cleanModel;
  }
  if (typeof weeklyReport === "boolean") {
    payload.weekly_report = weeklyReport;
  }
  return payload;
}

export function buildRoutingProposalApprovePayload(versionId) {
  return {
    version_id: asText(versionId),
  };
}

export function buildRoutingProposalRejectPayload(versionId, note = null) {
  const payload = {
    version_id: asText(versionId),
  };
  const cleanNote = typeof note === "string" && note.trim() ? note.trim() : null;
  if (cleanNote !== null) {
    payload.note = cleanNote;
  }
  return payload;
}

export function buildRoutingRestorePayload(versionId) {
  return {
    version_id: asText(versionId),
  };
}

export function buildRoutingDeactivatePayload() {
  return {};
}

export function buildRoutingAutoApprovePayload(state) {
  const normalized =
    state === true || asText(state).toLowerCase() === "on" ? "on" : "off";
  return {
    state: normalized,
  };
}

/**
 * `routing.pins.set` payload: the whole `[routing.pins]` table, one ordered list of refs per tier.
 *
 * `pins` is `{TIER: [refs]}`; a tier that is absent is sent as an empty list, so the commit writes the table the
 * owner saw and never keeps a pin the screen did not show.
 */
export function buildRoutingPinsSetPayload(pins) {
  const source = asObject(pins) || {};
  const table = {};
  for (const tier of ROUTING_TIERS) {
    const raw = Array.isArray(source[tier]) ? source[tier] : [];
    table[tier] = raw.map((ref) => asText(ref)).filter(Boolean);
  }
  return { pins: table };
}

/**
 * `routing.table.apply` payload: the tiers whose ordered candidates changed, and the note the proposal records.
 *
 * Only a tier whose list differs from the active table is sent, so a table that was not edited is refused before the
 * password is asked (`create_manual_proposal` refuses a table that equals the active one).
 */
export function buildRoutingTableApplyPayload(tiers, note) {
  const source = asObject(tiers) || {};
  const out = {};
  for (const [tier, refs] of Object.entries(source)) {
    const list = Array.isArray(refs) ? refs.map((ref) => asText(ref)).filter(Boolean) : [];
    if (list.length > 0) {
      out[tier] = list;
    }
  }
  const payload = { tiers: out };
  const text = asText(note);
  if (text) {
    payload.note = text;
  }
  return payload;
}

/** The four routing tiers, in the order the table ranks them. */
export const ROUTING_TIERS = Object.freeze(["ENTRY", "STANDARD", "CRITICAL", "CATASTROPHIC"]);

export function buildRubricsApprovePayload(projectKey) {
  return {
    project_key: asText(projectKey),
  };
}

export function buildRubricsRevokePayload(projectKey) {
  return {
    project_key: asText(projectKey),
  };
}

export function buildSuppressionsApprovePayload(projectKey) {
  return {
    project_key: asText(projectKey),
  };
}

export function buildSuppressionsRevokePayload(projectKey) {
  return {
    project_key: asText(projectKey),
  };
}

export function buildLearningDisablePayload(projectKey = null) {
  const cleanKey = asText(projectKey);
  return cleanKey ? { project_key: cleanKey } : {};
}

export function buildLearningEnablePayload(projectKey = null) {
  const cleanKey = asText(projectKey);
  return cleanKey ? { project_key: cleanKey } : {};
}

export function buildAuditStartPayload(
  projectKey,
  { profile = null, force = false, replacePendingReport = false } = {}
) {
  const payload = {
    project_key: asText(projectKey),
  };
  const cleanProfile = asText(profile);
  if (cleanProfile) {
    payload.profile = cleanProfile;
  }
  if (force) {
    payload.force = true;
  }
  if (replacePendingReport) {
    payload.replace_pending_report = true;
  }
  return payload;
}

export function buildScheduleRunNowPayload(scheduleId) {
  return {
    schedule_id: asText(scheduleId),
  };
}

export function buildJobsCancelPayload(jobId) {
  return {
    job_id: asText(jobId),
  };
}

export function buildJobsResumePayload(jobId) {
  return {
    job_id: asText(jobId),
  };
}

export function buildVerificationRecoverPayload(projectKey, runId, action = "requeue") {
  return {
    project_key: asText(projectKey),
    run_id: asText(runId),
    action: asText(action) || "requeue",
  };
}

export function buildMaintenanceBackupPayload() {
  return {};
}

export function buildMaintenanceIntegrityCheckPayload() {
  return {};
}

export function buildMaintenancePrunePayload(dryRun = true) {
  return {
    dry_run: Boolean(dryRun),
  };
}

export function buildNotifyTestPayload() {
  return {};
}

export function buildGuiLogoutAllPayload() {
  return {};
}

export function buildModelsSyncPayload({ probe = false, measure = false } = {}) {
  const payload = {};
  if (probe === true) {
    payload.probe = true;
  }
  if (measure === true) {
    payload.measure = true;
  }
  return payload;
}

export function buildModelsMeasurePayload(models = null) {
  if (Array.isArray(models)) {
    const cleaned = Array.from(new Set(models.map((m) => asText(m)).filter(Boolean)));
    if (cleaned.length > 0) {
      return { models: cleaned };
    }
  }
  return {};
}

export function buildModelsProbePayload(models = null) {
  if (Array.isArray(models)) {
    const cleaned = Array.from(new Set(models.map((m) => asText(m)).filter(Boolean)));
    if (cleaned.length > 0) {
      return { models: cleaned };
    }
  }
  return {};
}

export function buildModelsResearchPayload(lines = null) {
  if (Array.isArray(lines)) {
    const cleaned = Array.from(new Set(lines.map((line) => asText(line)).filter(Boolean)));
    if (cleaned.length > 0) {
      return { lines: cleaned };
    }
  }
  return {};
}

export function buildModelsEvidencePayload() {
  return {};
}

export function buildModelsSetupPayload() {
  return {};
}

export function buildModelsProposePayload() {
  return {};
}

export function buildModelsReviewPayload() {
  return {};
}

/**
 * The `models.dispatch` payload: exactly the arguments `agimaestro model-dispatch` takes (ADR 0019 §2.6).
 *
 * The GUI names no working directory: a `project_key` makes the dispatch run in that project's registered path, and
 * no project makes it run in no repository, which is the dispatcher's own default. An empty escalation reason is
 * never sent, because the server refuses a reason without `escalate`.
 */
export function buildModelsDispatchPayload({
  taskType,
  prompt,
  severity = DISPATCH_SEVERITY_DEFAULT,
  intent = DISPATCH_INTENT_DEFAULT,
  escalate = false,
  escalateReason = "",
  timeoutSeconds = DISPATCH_TIMEOUT_DEFAULT,
  projectKey = null,
} = {}) {
  const payload = {
    task_type: asText(taskType),
    prompt: asRawString(prompt),
    severity: asText(severity).toUpperCase() || DISPATCH_SEVERITY_DEFAULT,
    intent: asText(intent).toUpperCase() || DISPATCH_INTENT_DEFAULT,
    escalate: Boolean(escalate),
    timeout_seconds: Number.isInteger(timeoutSeconds) ? timeoutSeconds : DISPATCH_TIMEOUT_DEFAULT,
  };
  const reason = asText(escalateReason);
  if (payload.escalate && reason) {
    payload.escalate_reason = reason;
  }
  const cleanProject = asText(projectKey);
  if (cleanProject) {
    payload.project_key = cleanProject;
  }
  return payload;
}

export function buildRemediationsReplanPayload(projectKey, runId) {
  return {
    project_key: asText(projectKey),
    run_id: asText(runId),
  };
}

export function buildExecutionStartPayload(projectKey, runId = null) {
  const payload = {
    project_key: asText(projectKey),
  };
  const cleanRunId = asText(runId);
  if (cleanRunId) {
    payload.run_id = cleanRunId;
  }
  return payload;
}

export function buildEngineRestartPayload() {
  return {};
}

export function buildEngineStopPayload() {
  return {};
}

export function buildToolsPullPayload({ tools = null, assets = undefined } = {}) {
  const payload = {};
  if (Array.isArray(tools)) {
    const cleaned = Array.from(new Set(tools.map((name) => asText(name)).filter(Boolean)));
    if (cleaned.length > 0) {
      payload.tools = cleaned;
    }
  }
  if (typeof assets === "boolean") {
    payload.assets = assets;
  }
  return payload;
}

export function buildEmbeddingsSetPayload(provider, model = null) {
  const payload = {
    provider: asText(provider).toLowerCase(),
  };
  const cleanModel = asText(model);
  if (cleanModel) {
    payload.model = cleanModel;
  }
  return payload;
}

/**
 * `embeddings.provider_set` payload: the provider's record and its key (ADR 0021 §2).
 *
 * The key is part of the payload because the owner types it in the form, which is why the family is a secret one and
 * is never proposed as a card. Only the fields the owner filled in are sent: a preset fills the address and the model,
 * and `custom` needs both. The key is never stored anywhere in the page.
 *
 * A daily limit the owner typed is sent as it is or refused: a zero, a negative number or a fraction is a mistake in
 * the form, and dropping it would silently fall back to the preset's own limit instead of saying so.
 */
export function buildEmbeddingsProviderSetPayload({
  name,
  preset,
  model = null,
  baseUrl = null,
  account = null,
  dailyLimit = null,
  key,
} = {}) {
  const payload = {
    name: asText(name).toLowerCase(),
    preset: asText(preset).toLowerCase(),
    key: asRawString(key),
  };
  const cleanModel = asText(model);
  if (cleanModel) {
    payload.model = cleanModel;
  }
  const cleanAddress = asText(baseUrl);
  if (cleanAddress) {
    payload.base_url = cleanAddress;
  }
  const cleanAccount = asText(account);
  if (cleanAccount) {
    payload.account = cleanAccount;
  }
  if (dailyLimit !== null && dailyLimit !== undefined) {
    if (!Number.isInteger(dailyLimit) || dailyLimit < 1) {
      throw new Error("dailyLimit must be a whole number of requests, at least 1.");
    }
    payload.daily_limit = dailyLimit;
  }
  return payload;
}

export function buildEmbeddingsProviderRemovePayload() {
  return {};
}

export function buildEngineInstallPayload({ shortcut = undefined } = {}) {
  const payload = {};
  if (typeof shortcut === "boolean") {
    payload.shortcut = shortcut;
  }
  return payload;
}

export function buildEngineUninstallPayload() {
  return {};
}

export function buildMcpRegisterPayload(client, name = null) {
  const payload = {
    client: asText(client),
  };
  const cleanName = asText(name);
  if (cleanName) {
    payload.name = cleanName;
  }
  return payload;
}

export function buildMcpRevokePayload(name) {
  return {
    name: asText(name),
  };
}

/**
 * `context.set` payload: `{"project", "context": {...the fields `context set` takes}}` (ADR 0019 §2.1).
 *
 * The context carries only the fields the owner filled in: an absent key keeps the stored value, so editing the
 * start command never rewrites the environment the GUI cannot show. `environment` is included only when the owner
 * typed new `KEY=VALUE` entries; an env value never comes back from the API.
 */
export function buildContextSetPayload(projectKey, context = {}) {
  const fields = asObject(context) || {};
  const clean = {};
  const mode = asText(fields.mode).toLowerCase();
  if (CONTEXT_MODES.includes(mode)) {
    clean.mode = mode;
  }
  const image = asText(fields.image);
  if (image) {
    clean.image = image;
  }
  if (Array.isArray(fields.argv)) {
    const argv = fields.argv.map((part) => asRawString(part)).filter((part) => part !== "");
    if (argv.length > 0) {
      clean.argv = argv;
    }
  }
  const compose = asText(fields.compose);
  if (compose) {
    clean.compose = compose;
  }
  const service = asText(fields.service);
  if (service) {
    clean.service = service;
  }
  if (typeof fields.port === "number" && Number.isFinite(fields.port)) {
    clean.port = fields.port;
  }
  const readyPath = asText(fields.readyPath);
  if (readyPath) {
    clean.ready_path = readyPath;
  }
  if (typeof fields.startTimeout === "number" && Number.isFinite(fields.startTimeout)) {
    clean.start_timeout = fields.startTimeout;
  }
  const environment = asObject(fields.environment);
  if (environment && Object.keys(environment).length > 0) {
    clean.environment = { ...environment };
  }
  return {
    project: asText(projectKey),
    context: clean,
  };
}

/**
 * Parse the `KEY=VALUE` lines of the context form's environment editor.
 *
 * Returns `{environment, invalid}`: `environment` is null when no line was typed (the stored environment is kept),
 * and `invalid` names the lines whose variable name is not a valid environment name. A value is never echoed back.
 */
export function parseContextEnvLines(text) {
  const raw = typeof text === "string" ? text : "";
  const environment = {};
  const invalid = [];
  let count = 0;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const eq = trimmed.indexOf("=");
    const name = eq === -1 ? trimmed : trimmed.slice(0, eq);
    if (!ENV_NAME_RE.test(name)) {
      invalid.push(name);
      continue;
    }
    environment[name] = eq === -1 ? "" : trimmed.slice(eq + 1);
    count += 1;
  }
  return {
    environment: count > 0 ? environment : null,
    invalid,
  };
}

export function buildContextRemovePayload(projectKey) {
  return {
    project: asText(projectKey),
  };
}

export function buildContextCheckPayload(projectKey) {
  return {
    project: asText(projectKey),
  };
}

/**
 * `runtime.add` payload: `{"project", "source": "docker:<name>"|"file:<path>"|"command:<argv>"}`.
 */
export function buildRuntimeAddPayload(projectKey, source) {
  const payload = {
    project: asText(projectKey),
  };
  const clean = asText(source);
  if (clean) {
    payload.source = clean;
  }
  return payload;
}

/**
 * Build the `runtime add --source` spec for a kind and its target.
 *
 * `command:` carries the argv the program runs on this computer at every pull, so an argument that contains a space
 * is quoted with double quotes, exactly as the terminal's own `runtime add` prints it.
 */
export function buildRuntimeSourceSpec(kind, target) {
  const cleanKind = asText(kind).toLowerCase();
  if (!RUNTIME_SOURCE_KINDS.includes(cleanKind)) {
    return "";
  }
  if (cleanKind === "command") {
    const argv = Array.isArray(target)
      ? target.map((part) => asRawString(part)).filter((part) => part !== "")
      : [];
    if (argv.length === 0) {
      return "";
    }
    const quoted = argv.map((part) => (/\s/.test(part) ? `"${part}"` : part));
    return `command:${quoted.join(" ")}`;
  }
  const cleanTarget = asText(target);
  if (!cleanTarget) {
    return "";
  }
  return `${cleanKind}:${cleanTarget}`;
}

export function buildRuntimeRemovePayload(projectKey, sourceId) {
  const payload = {
    project: asText(projectKey),
  };
  if (typeof sourceId === "number" && Number.isFinite(sourceId)) {
    payload.id = sourceId;
  } else {
    const cleanId = asText(sourceId);
    if (cleanId) {
      payload.id = cleanId;
    }
  }
  return payload;
}

export function buildRuntimeExposurePayload(projectKey, exposure) {
  const clean = asText(exposure).toLowerCase();
  return {
    project: asText(projectKey),
    exposure: RUNTIME_EXPOSURES.includes(clean) ? clean : "none",
  };
}

export function buildRuntimePullPayload(projectKey) {
  return {
    project: asText(projectKey),
  };
}

export function buildBenchRunPayload(projectKey, benchmarks = null) {
  const payload = {
    project: asText(projectKey),
  };
  if (Array.isArray(benchmarks)) {
    const cleaned = Array.from(new Set(benchmarks.map((name) => asText(name)).filter(Boolean)));
    if (cleaned.length > 0) {
      payload.benchmarks = cleaned;
    }
  }
  return payload;
}

export function buildScheduleRunAllPayload() {
  return {};
}

export function buildMaintenanceRecoverPayload() {
  return {};
}

export function buildMaintenanceVerifyBackupPayload(backup = null) {
  const clean = asText(backup);
  return clean ? { backup: clean } : {};
}

export function extractDecisionJobId(response) {
  const root = asObject(response);
  if (!root) {
    return "";
  }
  const result = asObject(root.result);
  if (result) {
    const directJobId = asText(result.job_id);
    if (directJobId) {
      return directJobId;
    }
    const jobObj = asObject(result.job);
    if (jobObj) {
      const nestedJobId = asText(jobObj.job_id);
      if (nestedJobId) {
        return nestedJobId;
      }
    }
  }
  return asText(root.job_id);
}

export function extractDecisionNextStep(response) {
  const root = asObject(response);
  if (!root) {
    return "";
  }
  const result = asObject(root.result);
  if (result && typeof result.next_step === "string" && result.next_step.trim()) {
    return result.next_step.trim();
  }
  if (typeof root.next_step === "string" && root.next_step.trim()) {
    return root.next_step.trim();
  }
  return "";
}

export function extractDecisionDeliveryJobId(response) {
  const root = asObject(response);
  if (!root) {
    return "";
  }
  const result = asObject(root.result);
  if (result) {
    const directDeliveryJobId = asText(result.delivery_job_id);
    if (directDeliveryJobId) {
      return directDeliveryJobId;
    }
    const directJobId = asText(result.job_id);
    if (directJobId) {
      return directJobId;
    }
    const jobObj = asObject(result.job);
    if (jobObj) {
      const nestedJobId = asText(jobObj.job_id);
      if (nestedJobId) {
        return nestedJobId;
      }
    }
    const deliveryObj = asObject(result.delivery);
    if (deliveryObj) {
      const deliveryJobId = asText(deliveryObj.job_id);
      if (deliveryJobId) {
        return deliveryJobId;
      }
    }
    const reviewObj = asObject(result.review);
    const reviewDelivery = reviewObj ? asObject(reviewObj.delivery) : null;
    if (reviewDelivery) {
      const reviewDeliveryJobId = asText(reviewDelivery.job_id);
      if (reviewDeliveryJobId) {
        return reviewDeliveryJobId;
      }
    }
  }
  return asText(root.delivery_job_id) || asText(root.job_id);
}

/**
 * `report.upload` payload: `{"run_id"}` — the terminal's `agimaestro report upload --run <id>`.
 */
export function buildReportUploadPayload(runId) {
  return {
    run_id: asText(runId),
  };
}

/**
 * `advisories.export` payload: `{"run_id", "advisories": [ids]}`.
 *
 * The ids are the advisories the owner ticked in the run page's checklist, and the list is always part of the payload
 * — an empty selection is never sent, because the dialog disables Continue while nothing is ticked. The server reads
 * an absent or empty list as every open advisory of the run, which is the read the checklist itself makes; a commit
 * that omitted the list would therefore export the advisories the owner unchecked (ADR 0019 §2.1).
 */
/**
 * The read of every open advisory of a run: `advisories.export` with no list, previewed only, never committed.
 *
 * The server answers what it would open and what it would skip; an empty list would be refused, so the read leaves it
 * out (ADR 0019 §2.1).
 */
export function buildAdvisoriesExportAllPayload(runId) {
  return { run_id: asText(runId) };
}

export function buildAdvisoriesExportPayload(runId, advisoryIds = null) {
  const payload = {
    run_id: asText(runId),
  };
  const ids = [];
  if (Array.isArray(advisoryIds)) {
    for (const raw of advisoryIds) {
      const id = asText(raw);
      if (id && ids.indexOf(id) === -1) {
        ids.push(id);
      }
    }
  }
  payload.advisories = ids;
  return payload;
}

/**
 * `notify.webhook_set` payload: `{"url", "format"}`.
 *
 * The address is the owner's own input and lives only in this request: it is never stored in the screen's state,
 * never logged, and never echoed back into the page (ADR 0019 §2.4). The format is the one the form's selector names
 * (`generic`, `ntfy` or `discord`), so updating an `ntfy` or `discord` webhook keeps its format instead of resetting
 * it to `generic`.
 */
export function buildNotifyWebhookSetPayload(url, format = null) {
  const payload = {
    url: asRawString(url).trim(),
  };
  const chosen = asText(format).toLowerCase();
  if (chosen) {
    payload.format = chosen;
  }
  return payload;
}

export function buildNotifyWebhookRemovePayload() {
  return {};
}

export function buildEngineRotateTokenPayload() {
  return {};
}

export function buildUpkeepUndoPayload(actionId) {
  return {
    action_id: asText(actionId),
  };
}

export function buildUpkeepRunPayload() {
  return {};
}

export function buildUpdateCheckPayload() {
  return {};
}

export function buildUpdateInstallPayload() {
  return {};
}

/**
 * The webhook's scheme and host only, for a title or a row: `scheme://host` (ADR 0019 §2.4).
 */
export function webhookHostLabel(url) {
  return webhookOrigin(url);
}
