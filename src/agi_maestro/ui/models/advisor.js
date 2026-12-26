/**
 * View-model mapping for the Advisor panel (ADR 0018 §4, docs/gui-design.md).
 *
 * Wire field names match the GUI advisor panel contract:
 * - GET /ui/api/advisor/state
 * - GET /ui/api/advisor/conversations
 * - POST /ui/api/advisor/conversations
 * - GET /ui/api/advisor/conversations/<id>
 * - POST /ui/api/advisor/conversations/<id>/rename
 * - POST /ui/api/advisor/conversations/<id>/delete
 * - POST /ui/api/advisor/conversations/<id>/turns
 * - GET /ui/api/advisor/turns/<turn_id>/stream
 * - POST /ui/api/advisor/turns/<turn_id>/stop
 */

export const ADVISOR_STATE_KEYS = Object.freeze({
  root: Object.freeze({
    configured: "configured",
    panelSupported: "panel_supported",
    backend: "backend",
    model: "model",
    hint: "hint",
    runningTurn: "running_turn",
    permissionMode: "permission_mode",
    permissionModesOffered: "permission_modes_offered",
    workspace: "workspace",
    workspaceRefused: "workspace_refused",
  }),
});

export const ADVISOR_CONVERSATION_KEYS = Object.freeze({
  conversation: Object.freeze({
    id: "id",
    title: "title",
    createdAt: "created_at",
    updatedAt: "updated_at",
    turnCount: "turn_count",
    turns: "turns",
  }),
  turn: Object.freeze({
    turnId: "turn_id",
    createdAt: "created_at",
    question: "question",
    answer: "answer",
    status: "status",
    toolCalls: "tool_calls",
    screen: "screen",
    error: "error",
    errorCode: "error_code",
    continuationOf: "continuation_of",
  }),
  toolCall: Object.freeze({
    name: "name",
  }),
  screen: Object.freeze({
    route: "route",
    projectKey: "project_key",
    runId: "run_id",
    findingId: "finding_id",
    jobId: "job_id",
  }),
});

export const DEFAULT_CONVERSATION_TITLE = "New conversation";
export const ADVISOR_MAX_MESSAGE_LENGTH = 8000;
export const ADVISOR_COUNTER_THRESHOLD = 7000;
export const ADVISOR_MAX_TITLE_LENGTH = 120;
export const ADVISOR_DEFAULT_COMMAND = "agimaestro advisor set";

const SCREEN_ID_RE = /^[A-Za-z0-9._:/-]{1,120}$/;

/**
 * Human-readable catalog keys for known AGI Maestro MCP tool names.
 * Unknown tool names fall back to their raw name in the UI.
 */
export const ADVISOR_TOOL_LABEL_KEYS = Object.freeze({
  agimaestro_get_status: "advisor.tool.agimaestro_get_status",
  agimaestro_alerts: "advisor.tool.agimaestro_alerts",
  agimaestro_get_context: "advisor.tool.agimaestro_get_context",
  agimaestro_list_findings: "advisor.tool.agimaestro_list_findings",
  agimaestro_export_report: "advisor.tool.agimaestro_export_report",
  agimaestro_quality_report: "advisor.tool.agimaestro_quality_report",
  agimaestro_models_overview: "advisor.tool.agimaestro_models_overview",
  agimaestro_agents_overview: "advisor.tool.agimaestro_agents_overview",
  agimaestro_usage: "advisor.tool.agimaestro_usage",
  agimaestro_runtime_context: "advisor.tool.agimaestro_runtime_context",
  agimaestro_benchmarks: "advisor.tool.agimaestro_benchmarks",
  agimaestro_learning_rules: "advisor.tool.agimaestro_learning_rules",
  agimaestro_project_settings: "advisor.tool.agimaestro_project_settings",
  agimaestro_schedule_status: "advisor.tool.agimaestro_schedule_status",
  agimaestro_advisor_turns: "advisor.tool.agimaestro_advisor_turns",
  agimaestro_audit_now: "advisor.tool.agimaestro_audit_now",
  agimaestro_cancel_job: "advisor.tool.agimaestro_cancel_job",
  agimaestro_get_verification_context: "advisor.tool.agimaestro_get_verification_context",
  agimaestro_get_verification_status: "advisor.tool.agimaestro_get_verification_status",
  agimaestro_publish_report: "advisor.tool.agimaestro_publish_report",
  agimaestro_submit_verification: "advisor.tool.agimaestro_submit_verification",
  agimaestro_finalize_verified_report: "advisor.tool.agimaestro_finalize_verified_report",
  agimaestro_save_decisions: "advisor.tool.agimaestro_save_decisions",
  agimaestro_authorize_execution: "advisor.tool.agimaestro_authorize_execution",
  agimaestro_start_execution: "advisor.tool.agimaestro_start_execution",
  agimaestro_update_finding_execution: "advisor.tool.agimaestro_update_finding_execution",
  agimaestro_finalize_execution: "advisor.tool.agimaestro_finalize_execution",
  agimaestro_delegate_analysis: "advisor.tool.agimaestro_delegate_analysis",
  agimaestro_register_project: "advisor.tool.agimaestro_register_project",
  agimaestro_propose_decision: "advisor.tool.agimaestro_propose_decision",
});

/**
 * Localized catalog keys for structured advisor turn error_code values.
 */
export const ADVISOR_TURN_ERROR_CODE_KEYS = Object.freeze({
  stopped: "advisor.turnError.stopped",
  timeout: "advisor.turnError.timeout",
  cli_missing: "advisor.turnError.cliMissing",
  budget: "advisor.turnError.budget",
  failed: "advisor.turnError.failed",
});

/**
 * The advisor's permission modes (ADR 0020 §1). The wire values are the ones `[advisor] permission_mode` takes;
 * the CLI's own names (`default`, `manual`, `bypassPermissions`) never reach the GUI. `auto_edits` is gone: a
 * configuration that still names it is read as Auto, and the settings document says so once.
 */
export const ADVISOR_PERMISSION_MODES = Object.freeze({
  READ: "read",
  MANUAL: "manual",
  AUTO: "auto",
  FULL: "full",
});

export const ADVISOR_PERMISSION_MODE_ORDER = Object.freeze([
  "read",
  "manual",
  "auto",
  "full",
]);

export const ADVISOR_PERMISSION_MODE_LABEL_KEYS = Object.freeze({
  read: "advisor.mode.read",
  manual: "advisor.mode.manual",
  auto: "advisor.mode.auto",
  full: "advisor.mode.full",
});

/**
 * The warning each acting mode carries (ADR 0019 §3.5, ADR 0020 §2). Read has none: it is the default and gives
 * nothing away.
 */
export const ADVISOR_PERMISSION_MODE_WARNING_KEYS = Object.freeze({
  manual: "advisor.modeWarning.manual",
  auto: "advisor.modeWarning.auto",
  full: "advisor.modeWarning.full",
});

export const ADVISOR_PERMISSION_MODE_TONES = Object.freeze({
  read: "neutral",
  manual: "warning",
  auto: "warning",
  full: "danger",
});

/**
 * How long a permission card waits for the owner (ADR 0020 §4): the wire values `[advisor] card_expiry` takes, and
 * the catalog key each one is shown with.
 */
export const ADVISOR_CARD_EXPIRY_CHOICES = Object.freeze(["10m", "1h", "24h", "never"]);

export const ADVISOR_CARD_EXPIRY_LABEL_KEYS = Object.freeze({
  "10m": "settings.advisorCardExpiry.10m",
  "1h": "settings.advisorCardExpiry.1h",
  "24h": "settings.advisorCardExpiry.24h",
  never: "settings.advisorCardExpiry.never",
});

export const ADVISOR_PERMISSION_DECISIONS = Object.freeze({
  ALLOW_ONCE: "allow_once",
  ALLOW_TURN: "allow_turn",
  DENY: "deny",
});

export const ADVISOR_PERMISSION_STATUS_KEYS = Object.freeze({
  waiting: "advisor.permission.statusWaiting",
  allowed: "advisor.permission.statusAllowed",
  denied: "advisor.permission.statusDenied",
  expired: "advisor.permission.statusExpired",
});

export const ADVISOR_PERMISSION_STATUS_TONES = Object.freeze({
  waiting: "warning",
  allowed: "success",
  denied: "danger",
  expired: "neutral",
});

/**
 * The advisor block of `GET /api/v1/settings` (ADR 0019 §3.1-§3.2): the chosen mode, the workspace folders, the
 * modes the configured backend and the installed CLI offer, and the catalog key of each acting mode's warning.
 */
export const ADVISOR_PERMISSION_SETTINGS_KEYS = Object.freeze({
  root: Object.freeze({
    groups: "groups",
  }),
  group: Object.freeze({
    table: "table",
    permission: "permission",
  }),
  advisor: Object.freeze({
    permissionMode: "permission_mode",
    workspace: "workspace",
    permissionModesOffered: "permission_modes_offered",
    permissionModeWarnings: "warnings",
    cardExpiry: "card_expiry",
    cardExpiryChoices: "card_expiry_choices",
    migratedFrom: "migrated_from",
  }),
});

/** The settings document's `advisor` group's `permission` block, or null (`gui_settings._advisor_permission_document`). */
function advisorPermissionBlock(root) {
  const groups = root ? root[ADVISOR_PERMISSION_SETTINGS_KEYS.root.groups] : null;
  if (!Array.isArray(groups)) {
    return null;
  }
  for (const group of groups) {
    const node = asObject(group);
    if (node && node[ADVISOR_PERMISSION_SETTINGS_KEYS.group.table] === "advisor") {
      return asObject(node[ADVISOR_PERMISSION_SETTINGS_KEYS.group.permission]);
    }
  }
  return null;
}

/**
 * A permission card, from `GET /ui/api/advisor/permissions` and from the panel stream's `permission_request` and
 * `permission_answer` events (ADR 0019 §3.3).
 */
export const ADVISOR_PERMISSION_REQUEST_KEYS = Object.freeze({
  root: Object.freeze({
    requests: "requests",
    count: "count",
  }),
  request: Object.freeze({
    requestId: "request_id",
    turnId: "turn_id",
    sessionId: "session_id",
    toolName: "tool_name",
    summary: "summary",
    nonce: "nonce",
    status: "status",
    scope: "scope",
    createdAt: "created_at",
    expiresAt: "expires_at",
    turnEndedAt: "turn_ended_at",
    continuationTurnId: "continuation_turn_id",
    lockedReason: "locked_reason",
  }),
});

export const ADVISOR_PERMISSION_SUMMARY_PREVIEW_LINES = 6;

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

function finiteNumber(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function isDefaultConversationTitle(title) {
  const cleaned = asText(title);
  return !cleaned || cleaned === DEFAULT_CONVERSATION_TITLE;
}

export function sanitizeScreenIdentifier(value) {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed || !SCREEN_ID_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function toolLabelKey(rawName) {
  const cleaned = asText(rawName);
  if (!cleaned) {
    return null;
  }
  if (Object.prototype.hasOwnProperty.call(ADVISOR_TOOL_LABEL_KEYS, cleaned)) {
    return ADVISOR_TOOL_LABEL_KEYS[cleaned];
  }
  // Support MCP-prefixed names such as mcp__agi-maestro__agimaestro_list_findings.
  const idx = cleaned.indexOf("agimaestro_");
  if (idx > 0) {
    const bare = cleaned.slice(idx);
    if (Object.prototype.hasOwnProperty.call(ADVISOR_TOOL_LABEL_KEYS, bare)) {
      return ADVISOR_TOOL_LABEL_KEYS[bare];
    }
  }
  return null;
}

export function turnErrorCodeKey(errorCode) {
  const cleaned = asText(errorCode).toLowerCase();
  if (!cleaned) {
    return null;
  }
  if (Object.prototype.hasOwnProperty.call(ADVISOR_TURN_ERROR_CODE_KEYS, cleaned)) {
    return ADVISOR_TURN_ERROR_CODE_KEYS[cleaned];
  }
  return null;
}

export function mapAdvisorState(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      configured: false,
      panelSupported: false,
      backend: null,
      model: null,
      hint: ADVISOR_DEFAULT_COMMAND,
      runningTurn: null,
      permissionMode: ADVISOR_PERMISSION_MODES.READ,
      permissionModesOffered: [ADVISOR_PERMISSION_MODES.READ],
      workspace: [],
      workspaceRefused: [],
    };
  }
  const configured = Boolean(root[ADVISOR_STATE_KEYS.root.configured]);
  const rawPanelSupported = root[ADVISOR_STATE_KEYS.root.panelSupported];
  const panelSupported =
    typeof rawPanelSupported === "boolean" ? rawPanelSupported : configured;
  const backend = asText(root[ADVISOR_STATE_KEYS.root.backend]) || null;
  const model = asText(root[ADVISOR_STATE_KEYS.root.model]) || null;
  const hint = asText(root[ADVISOR_STATE_KEYS.root.hint]) || null;
  const runningTurn = asText(root[ADVISOR_STATE_KEYS.root.runningTurn]) || null;
  const permissionMode =
    normalizePermissionMode(root[ADVISOR_STATE_KEYS.root.permissionMode]) ||
    ADVISOR_PERMISSION_MODES.READ;
  const rawOffered = root[ADVISOR_STATE_KEYS.root.permissionModesOffered];
  const permissionModesOffered = Array.isArray(rawOffered)
    ? rawOffered
        .map((item) => normalizePermissionMode(item))
        .filter((item) => Boolean(item))
    : [];
  const rawWorkspace = root[ADVISOR_STATE_KEYS.root.workspace];
  const workspace = Array.isArray(rawWorkspace)
    ? rawWorkspace.map((item) => asText(item)).filter(Boolean)
    : [];
  const rawRefused = root[ADVISOR_STATE_KEYS.root.workspaceRefused];
  const workspaceRefused = Array.isArray(rawRefused)
    ? rawRefused.map((item) => asText(item)).filter(Boolean)
    : [];
  return {
    configured,
    panelSupported,
    backend,
    model,
    hint,
    runningTurn,
    permissionMode,
    permissionModesOffered:
      permissionModesOffered.length > 0
        ? permissionModesOffered
        : [ADVISOR_PERMISSION_MODES.READ],
    workspace,
    workspaceRefused,
  };
}

/**
 * Whether the advisor's mode acts but no workspace folder is listed, so every turn would be refused (ADR 0019 §3.2).
 *
 * The panel asks this on open and after every state poll: the owner sees what is missing before typing anything, not
 * a refusal after sending.
 */
export function advisorWorkspaceMissing(state) {
  const obj = asObject(state);
  if (!obj) {
    return false;
  }
  if (!isActingPermissionMode(obj.permissionMode)) {
    return false;
  }
  const folders = Array.isArray(obj.workspace) ? obj.workspace.filter(Boolean) : [];
  return folders.length === 0;
}

/**
 * Whether the advisor's mode acts and the state names a folder the rule refuses, so every turn would be refused
 * (ADR 0019 §3.2).
 *
 * `workspace_refused` is the server's own computation — the same one the `409 workspace_required` payload's `refused`
 * makes — so the panel shows the "invalid folder" notice on open, before the owner types anything, and not only after
 * a refused send. A state that carries no list (an older server) answers false, and the 409 path still covers it.
 */
export function advisorWorkspaceInvalid(state) {
  const obj = asObject(state);
  if (!obj) {
    return false;
  }
  if (!isActingPermissionMode(obj.permissionMode)) {
    return false;
  }
  const refused = Array.isArray(obj.workspaceRefused) ? obj.workspaceRefused.filter(Boolean) : [];
  return refused.length > 0;
}

export function mapAdvisorScreen(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const route = sanitizeScreenIdentifier(obj[ADVISOR_CONVERSATION_KEYS.screen.route]);
  const projectKey = sanitizeScreenIdentifier(obj[ADVISOR_CONVERSATION_KEYS.screen.projectKey]);
  const runId = sanitizeScreenIdentifier(obj[ADVISOR_CONVERSATION_KEYS.screen.runId]);
  const findingId = sanitizeScreenIdentifier(obj[ADVISOR_CONVERSATION_KEYS.screen.findingId]);
  const jobId = sanitizeScreenIdentifier(obj[ADVISOR_CONVERSATION_KEYS.screen.jobId]);
  if (!route && !projectKey && !runId && !findingId && !jobId) {
    return null;
  }
  return {
    route: route || "",
    projectKey,
    runId,
    findingId,
    jobId,
  };
}

export function mapAdvisorToolCalls(rawList) {
  if (!Array.isArray(rawList)) {
    return [];
  }
  const calls = [];
  for (const item of rawList) {
    if (typeof item === "string") {
      const cleaned = asText(item);
      if (cleaned) {
        calls.push({ name: cleaned });
      }
      continue;
    }
    const obj = asObject(item);
    if (!obj) {
      continue;
    }
    const name = asText(obj[ADVISOR_CONVERSATION_KEYS.toolCall.name]);
    if (name) {
      calls.push({ name });
    }
  }
  return calls;
}

export function mapAdvisorTurn(doc) {
  const obj = asObject(doc);
  if (!obj) {
    return null;
  }
  const status = asText(obj[ADVISOR_CONVERSATION_KEYS.turn.status]).toUpperCase() || "OK";
  return {
    turnId: asText(obj[ADVISOR_CONVERSATION_KEYS.turn.turnId]),
    createdAt: obj[ADVISOR_CONVERSATION_KEYS.turn.createdAt] || null,
    question: asRawString(obj[ADVISOR_CONVERSATION_KEYS.turn.question]),
    answer: asRawString(obj[ADVISOR_CONVERSATION_KEYS.turn.answer]),
    status,
    toolCalls: mapAdvisorToolCalls(obj[ADVISOR_CONVERSATION_KEYS.turn.toolCalls]),
    screen: mapAdvisorScreen(obj[ADVISOR_CONVERSATION_KEYS.turn.screen]),
    error: asText(obj[ADVISOR_CONVERSATION_KEYS.turn.error]) || null,
    errorCode: asText(obj[ADVISOR_CONVERSATION_KEYS.turn.errorCode]).toLowerCase() || null,
    continuationOf: asText(obj[ADVISOR_CONVERSATION_KEYS.turn.continuationOf]) || null,
  };
}

export function mapAdvisorConversationSummary(doc) {
  const obj = asObject(doc);
  if (!obj) {
    return null;
  }
  const id = asText(obj[ADVISOR_CONVERSATION_KEYS.conversation.id]);
  if (!id) {
    return null;
  }
  const count = finiteNumber(obj[ADVISOR_CONVERSATION_KEYS.conversation.turnCount]);
  return {
    id,
    title: asText(obj[ADVISOR_CONVERSATION_KEYS.conversation.title]) || DEFAULT_CONVERSATION_TITLE,
    createdAt: obj[ADVISOR_CONVERSATION_KEYS.conversation.createdAt] || null,
    updatedAt: obj[ADVISOR_CONVERSATION_KEYS.conversation.updatedAt] || null,
    turnCount: count !== null ? count : 0,
  };
}

export function mapAdvisorConversations(doc) {
  const root = asObject(doc);
  if (!root) {
    return { conversations: [], count: 0 };
  }
  const rawList = Array.isArray(root.conversations) ? root.conversations : [];
  const conversations = rawList.map(mapAdvisorConversationSummary).filter(Boolean);
  const count = finiteNumber(root.count);
  return {
    conversations,
    count: count !== null ? count : conversations.length,
  };
}

export function mapAdvisorConversation(doc) {
  const summary = mapAdvisorConversationSummary(doc);
  if (!summary) {
    return null;
  }
  const obj = asObject(doc);
  const rawTurns = Array.isArray(obj[ADVISOR_CONVERSATION_KEYS.conversation.turns])
    ? obj[ADVISOR_CONVERSATION_KEYS.conversation.turns]
    : [];
  const turns = rawTurns.map(mapAdvisorTurn).filter(Boolean);
  return {
    ...summary,
    turnCount: summary.turnCount || turns.length,
    turns,
  };
}

/**
 * Build the screen context chip metadata and wire payload from router.js's current route.
 *
 * Wire values are short identifiers only (1..120 chars, [A-Za-z0-9._:/-]).
 */
export function buildScreenContext(route) {
  if (!route || typeof route !== "object" || route.name === "not-found") {
    return {
      kind: "none",
      routeName: "",
      objectId: null,
      payload: null,
    };
  }

  const routeName = asText(route.name);
  const routeValue =
    sanitizeScreenIdentifier(route.path) || sanitizeScreenIdentifier(routeName) || "/ui/";
  const params = asObject(route.params) || {};
  const payload = {
    [ADVISOR_CONVERSATION_KEYS.screen.route]: routeValue,
  };

  if (routeName === "project-detail") {
    const projectKey = sanitizeScreenIdentifier(params.projectKey);
    if (projectKey) {
      payload[ADVISOR_CONVERSATION_KEYS.screen.projectKey] = projectKey;
      return { kind: "project", routeName, objectId: projectKey, payload };
    }
  } else if (routeName === "run-detail") {
    const runId = sanitizeScreenIdentifier(params.runId);
    if (runId) {
      payload[ADVISOR_CONVERSATION_KEYS.screen.runId] = runId;
      return { kind: "run", routeName, objectId: runId, payload };
    }
  } else if (routeName === "finding-detail") {
    const findingId = sanitizeScreenIdentifier(params.findingId);
    if (findingId) {
      payload[ADVISOR_CONVERSATION_KEYS.screen.findingId] = findingId;
      return { kind: "finding", routeName, objectId: findingId, payload };
    }
  } else if (routeName === "job-detail") {
    const jobId = sanitizeScreenIdentifier(params.jobId);
    if (jobId) {
      payload[ADVISOR_CONVERSATION_KEYS.screen.jobId] = jobId;
      return { kind: "job", routeName, objectId: jobId, payload };
    }
  }

  return {
    kind: "screen",
    routeName,
    objectId: null,
    payload,
  };
}

export function mapTurnStreamEvent(eventName, data) {
  const name = asText(eventName).toLowerCase();
  const obj = asObject(data);
  if (name === "delta") {
    const text = obj && typeof obj.text === "string"
      ? obj.text
      : typeof data === "string"
        ? data
        : "";
    return { type: "delta", text };
  }
  if (name === "tool") {
    const toolName = obj ? asText(obj[ADVISOR_CONVERSATION_KEYS.toolCall.name]) : asText(data);
    return { type: "tool", name: toolName };
  }
  if (name === "done") {
    const status = obj ? asText(obj[ADVISOR_CONVERSATION_KEYS.turn.status]).toUpperCase() : "OK";
    const answer = obj && typeof obj[ADVISOR_CONVERSATION_KEYS.turn.answer] === "string"
      ? obj[ADVISOR_CONVERSATION_KEYS.turn.answer]
      : null;
    const error = obj ? asText(obj[ADVISOR_CONVERSATION_KEYS.turn.error]) || null : null;
    const errorCode = obj
      ? asText(obj[ADVISOR_CONVERSATION_KEYS.turn.errorCode]).toLowerCase() || null
      : null;
    return {
      type: "done",
      status: status || "OK",
      answer,
      error,
      errorCode,
    };
  }
  if (name === "permission_request") {
    return { type: "permission_request", request: mapAdvisorPermissionRequest(obj) };
  }
  if (name === "permission_answer") {
    const requestId = obj ? asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.requestId]) : "";
    const status = obj
      ? asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.status]).toLowerCase()
      : "";
    const scope = obj ? asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.scope]) : "";
    return {
      type: "permission_answer",
      requestId,
      status: status || "allowed",
      scope: scope || null,
    };
  }
  return { type: "unknown", event: name, data };
}

export function formatBackendModelLabel(state) {
  if (!state || !state.configured) {
    return "";
  }
  const parts = [];
  if (state.backend) {
    parts.push(state.backend);
  }
  if (state.model) {
    parts.push(state.model);
  }
  return parts.join(" · ");
}

/**
 * The canonical mode id for a wire value, or "" when the value names no mode the GUI knows.
 */
export function normalizePermissionMode(raw) {
  const cleaned = asText(raw).toLowerCase();
  if (!cleaned) {
    return "";
  }
  return Object.prototype.hasOwnProperty.call(ADVISOR_PERMISSION_MODE_LABEL_KEYS, cleaned)
    ? cleaned
    : "";
}

/**
 * Every mode but Read lets the advisor run commands or edit files as the owner (ADR 0019 §3.5).
 */
export function isActingPermissionMode(mode) {
  const normalized = normalizePermissionMode(mode);
  return Boolean(normalized) && normalized !== ADVISOR_PERMISSION_MODES.READ;
}

export function permissionModeLabelKey(mode) {
  const normalized = normalizePermissionMode(mode);
  return normalized ? ADVISOR_PERMISSION_MODE_LABEL_KEYS[normalized] : null;
}

export function permissionModeWarningKey(mode) {
  const normalized = normalizePermissionMode(mode);
  if (!normalized || normalized === ADVISOR_PERMISSION_MODES.READ) {
    return null;
  }
  return ADVISOR_PERMISSION_MODE_WARNING_KEYS[normalized] || null;
}

/**
 * The catalog key of one `[advisor] card_expiry` value, or null when the value names none (ADR 0020 §4).
 */
export function cardExpiryLabelKey(value) {
  const cleaned = asText(value).toLowerCase();
  return Object.prototype.hasOwnProperty.call(ADVISOR_CARD_EXPIRY_LABEL_KEYS, cleaned)
    ? ADVISOR_CARD_EXPIRY_LABEL_KEYS[cleaned]
    : null;
}

export function permissionModeTone(mode) {
  const normalized = normalizePermissionMode(mode);
  return normalized ? ADVISOR_PERMISSION_MODE_TONES[normalized] : "neutral";
}

export function permissionRequestStatusKey(status) {
  const cleaned = asText(status).toLowerCase();
  return Object.prototype.hasOwnProperty.call(ADVISOR_PERMISSION_STATUS_KEYS, cleaned)
    ? ADVISOR_PERMISSION_STATUS_KEYS[cleaned]
    : null;
}

export function permissionRequestStatusTone(status) {
  const cleaned = asText(status).toLowerCase();
  return Object.prototype.hasOwnProperty.call(ADVISOR_PERMISSION_STATUS_TONES, cleaned)
    ? ADVISOR_PERMISSION_STATUS_TONES[cleaned]
    : "neutral";
}

/**
 * Map the advisor block of the settings document: the chosen mode, the workspace folders, the modes the backend and
 * the installed CLI offer, and the catalog key of each acting mode's warning.
 *
 * A document that carries no block answers Read with no workspace, so the GUI never offers an acting mode the server
 * did not name.
 */
export function mapAdvisorPermissionSettings(doc) {
  const root = asObject(doc);
  const block = advisorPermissionBlock(root);
  const mode =
    normalizePermissionMode(
      block ? block[ADVISOR_PERMISSION_SETTINGS_KEYS.advisor.permissionMode] : null
    ) || ADVISOR_PERMISSION_MODES.READ;

  const rawWorkspace = block ? block[ADVISOR_PERMISSION_SETTINGS_KEYS.advisor.workspace] : null;
  const workspace = Array.isArray(rawWorkspace)
    ? rawWorkspace.map((item) => asText(item)).filter(Boolean)
    : [];

  const rawOffered = block
    ? block[ADVISOR_PERMISSION_SETTINGS_KEYS.advisor.permissionModesOffered]
    : null;
  const offeredSet = new Set();
  if (Array.isArray(rawOffered)) {
    for (const item of rawOffered) {
      const normalized = normalizePermissionMode(item);
      if (normalized) {
        offeredSet.add(normalized);
      }
    }
  }
  if (offeredSet.size === 0) {
    offeredSet.add(ADVISOR_PERMISSION_MODES.READ);
  }
  const offered = ADVISOR_PERMISSION_MODE_ORDER.filter((item) => offeredSet.has(item));

  const rawWarnings = block
    ? asObject(block[ADVISOR_PERMISSION_SETTINGS_KEYS.advisor.permissionModeWarnings])
    : null;
  const warnings = {};
  for (const item of ADVISOR_PERMISSION_MODE_ORDER) {
    const warningKey = permissionModeWarningKey(item);
    if (!warningKey) {
      continue;
    }
    const fromDocument = rawWarnings ? asText(rawWarnings[item]) : "";
    warnings[item] = fromDocument || warningKey;
  }

  const rawExpiry = block ? asText(block[ADVISOR_PERMISSION_SETTINGS_KEYS.advisor.cardExpiry]) : "";
  const cardExpiry = Object.prototype.hasOwnProperty.call(ADVISOR_CARD_EXPIRY_LABEL_KEYS, rawExpiry)
    ? rawExpiry
    : "never";
  const rawExpiryChoices = block
    ? block[ADVISOR_PERMISSION_SETTINGS_KEYS.advisor.cardExpiryChoices]
    : null;
  const expiryChoices = Array.isArray(rawExpiryChoices)
    ? rawExpiryChoices
        .map((item) => asText(item))
        .filter((item) => Object.prototype.hasOwnProperty.call(ADVISOR_CARD_EXPIRY_LABEL_KEYS, item))
    : [];
  const migratedFrom = block
    ? asText(block[ADVISOR_PERMISSION_SETTINGS_KEYS.advisor.migratedFrom]) || null
    : null;

  return {
    configured: Boolean(block),
    mode,
    workspace,
    offered,
    warnings,
    cardExpiry,
    cardExpiryChoices: expiryChoices.length > 0 ? expiryChoices : [...ADVISOR_CARD_EXPIRY_CHOICES],
    migratedFrom,
  };
}

/**
 * Map one permission card. The summary is the exact command or file change the card shows: it is kept whole, never
 * truncated here, so the panel can offer a "show all" instead of losing text.
 */
export function mapAdvisorPermissionRequest(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const requestId = asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.requestId]);
  if (!requestId) {
    return null;
  }
  const status =
    asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.status]).toLowerCase() || "waiting";
  const turnEndedAt = obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.turnEndedAt] || null;
  return {
    requestId,
    turnId: asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.turnId]) || null,
    sessionId: asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.sessionId]) || null,
    toolName: asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.toolName]) || "",
    summary: asRawString(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.summary]),
    nonce: asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.nonce]) || null,
    status,
    scope: asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.scope]) || null,
    createdAt: obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.createdAt] || null,
    expiresAt: obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.expiresAt] || null,
    turnEndedAt,
    continuationTurnId:
      asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.continuationTurnId]) || null,
    lockedReason: asText(obj[ADVISOR_PERMISSION_REQUEST_KEYS.request.lockedReason]) || null,
    waiting: status === "waiting",
    // A waiting card whose turn ended is the one the owner may still allow: allowing it starts a continuation turn,
    // so "allow for this turn" has no turn left to apply to (ADR 0020 §3).
    turnEnded: Boolean(turnEndedAt),
  };
}

export function mapAdvisorPermissionRequests(doc) {
  const root = asObject(doc);
  if (!root) {
    return { requests: [], count: 0 };
  }
  const rawList = Array.isArray(root[ADVISOR_PERMISSION_REQUEST_KEYS.root.requests])
    ? root[ADVISOR_PERMISSION_REQUEST_KEYS.root.requests]
    : [];
  const requests = rawList.map(mapAdvisorPermissionRequest).filter(Boolean);
  const count = finiteNumber(root[ADVISOR_PERMISSION_REQUEST_KEYS.root.count]);
  return {
    requests,
    count: count !== null ? count : requests.length,
  };
}

/**
 * The answer body of `POST /ui/api/advisor/permissions/<request_id>/answer`: the decision, the card's nonce, and the
 * GUI password only when the elevation window is closed.
 */
export function buildAdvisorPermissionAnswerPayload(decision, nonce, password = null) {
  const payload = {
    decision: asText(decision),
    nonce: asText(nonce),
  };
  if (typeof password === "string" && password.length > 0) {
    payload.password = password;
  }
  return payload;
}
