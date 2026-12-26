/**
 * View-model mappings and pure formatting helpers for the Upkeep screen (/ui/upkeep) (ADR 0025).
 *
 * Wire field names match the upkeep contract shared by GET /ui/api/upkeep and GET /api/v1/upkeep.
 */

import { settingLabelCatalogKey } from "./settings.js";

export const UPKEEP_KEYS = Object.freeze({
  root: Object.freeze({
    enabled: "enabled",
    lastCheck: "last_check",
    actions: "actions",
    counts: "counts",
    learned: "learned",
    review: "review",
    update: "update",
  }),
  action: Object.freeze({
    actionId: "action_id",
    kind: "kind",
    code: "code",
    subject: "subject",
    projectKey: "project_key",
    decidedBy: "decided_by",
    status: "status",
    reason: "reason",
    error: "error",
    before: "before",
    after: "after",
    metric: "metric",
    canUndo: "can_undo",
    createdAt: "created_at",
    updatedAt: "updated_at",
  }),
  counts: Object.freeze({
    last7Days: "last_7_days",
    failedLast7Days: "failed_last_7_days",
  }),
  learned: Object.freeze({
    key: "key",
    value: "value",
    defaultValue: "default",
    reason: "reason",
    decidedBy: "decided_by",
    setAt: "set_at",
    actionId: "action_id",
  }),
  review: Object.freeze({
    at: "at",
    status: "status",
    notes: "notes",
    accepted: "accepted",
    dropped: "dropped",
  }),
  update: Object.freeze({
    mode: "mode",
    current: "current",
    available: "available",
    status: "status",
    checkedAt: "checked_at",
    reason: "reason",
    blockers: "blockers",
    canInstall: "can_install",
    command: "command",
    lastResult: "last_result",
  }),
  updateCurrent: Object.freeze({
    version: "version",
    commit: "commit",
    source: "source",
  }),
  updateAvailable: Object.freeze({
    version: "version",
    commit: "commit",
    tag: "tag",
  }),
  updateLastResult: Object.freeze({
    status: "status",
    fromVersion: "from_version",
    toVersion: "to_version",
    finishedAt: "finished_at",
    message: "message",
  }),
});

export const OVERVIEW_UPKEEP_LIMIT = 3;

export const UPKEEP_ACTION_CODES = Object.freeze([
  "audit_retry",
  "delivery_retry",
  "repo_moved",
  "autostart_stale",
  "holder_missing",
  "disk_low",
  "database_compact",
  "time_limit",
  "advisor_tune",
  "owner",
  "review",
  "program_update",
]);

export const UPKEEP_ACTION_CODE_KEYS = Object.freeze({
  audit_retry: "upkeep.code.auditRetry",
  delivery_retry: "upkeep.code.deliveryRetry",
  repo_moved: "upkeep.code.repoMoved",
  autostart_stale: "upkeep.code.autostartStale",
  holder_missing: "upkeep.code.holderMissing",
  disk_low: "upkeep.code.diskLow",
  database_compact: "upkeep.code.databaseCompact",
  time_limit: "upkeep.code.timeLimit",
  advisor_tune: "upkeep.code.advisorTune",
  owner: "upkeep.code.owner",
  review: "upkeep.code.review",
  program_update: "upkeep.code.programUpdate",
});

/** The sentence of an action that did not work: the one of a success would claim what never happened. */
export const UPKEEP_FAILED_CODE_KEYS = Object.freeze({
  audit_retry: "upkeep.codeFailed.auditRetry",
  delivery_retry: "upkeep.codeFailed.deliveryRetry",
  repo_moved: "upkeep.codeFailed.repoMoved",
  autostart_stale: "upkeep.codeFailed.autostartStale",
  holder_missing: "upkeep.codeFailed.holderMissing",
  disk_low: "upkeep.codeFailed.diskLow",
  database_compact: "upkeep.codeFailed.databaseCompact",
  review: "upkeep.codeFailed.review",
  program_update: "upkeep.codeFailed.programUpdate",
});

/** The actions whose sentence already carries the value before and after, or has none a person can read. */
const CODES_WITHOUT_BEFORE_AFTER = Object.freeze(["time_limit", "advisor_tune", "owner", "audit_retry", "delivery_retry"]);

export function showsBeforeAfter(action) {
  return Boolean(action) && !CODES_WITHOUT_BEFORE_AFTER.includes(asText(action.code));
}

export const UPKEEP_ALERT_CODES = Object.freeze([
  "update_available",
  "update_failed",
  "repo_missing",
  "repositories_unregistered",
  "disk_low",
]);

export const UPDATE_MODES = Object.freeze(["notify", "auto", "off"]);

export const UPDATE_STATUSES = Object.freeze([
  "CURRENT",
  "AVAILABLE",
  "BLOCKED",
  "OFFLINE",
  "ERROR",
  "OFF",
  "UNKNOWN",
]);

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

export function normalizeUpdateMode(value) {
  const lowered = asText(value).toLowerCase();
  return UPDATE_MODES.includes(lowered) ? lowered : "notify";
}

export function normalizeUpdateStatus(value) {
  const upper = asText(value).toUpperCase();
  return UPDATE_STATUSES.includes(upper) ? upper : "UNKNOWN";
}

export function mapUpkeepAction(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const actionId = asText(obj[UPKEEP_KEYS.action.actionId]);
  if (!actionId) {
    return null;
  }
  return {
    actionId,
    kind: asText(obj[UPKEEP_KEYS.action.kind]).toUpperCase() || "REPAIR",
    code: asText(obj[UPKEEP_KEYS.action.code]),
    subject: asText(obj[UPKEEP_KEYS.action.subject]),
    projectKey: asText(obj[UPKEEP_KEYS.action.projectKey]) || null,
    decidedBy: asText(obj[UPKEEP_KEYS.action.decidedBy]).toLowerCase() || "rule",
    status: asText(obj[UPKEEP_KEYS.action.status]).toUpperCase() || "DONE",
    reason: asText(obj[UPKEEP_KEYS.action.reason]),
    error: asText(obj[UPKEEP_KEYS.action.error]) || null,
    before: asObject(obj[UPKEEP_KEYS.action.before]),
    after: asObject(obj[UPKEEP_KEYS.action.after]),
    metric: asObject(obj[UPKEEP_KEYS.action.metric]),
    canUndo: Boolean(obj[UPKEEP_KEYS.action.canUndo]),
    createdAt: obj[UPKEEP_KEYS.action.createdAt] || null,
    updatedAt: obj[UPKEEP_KEYS.action.updatedAt] || null,
  };
}

export function mapLearnedSetting(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const key = asText(obj[UPKEEP_KEYS.learned.key]);
  if (!key) {
    return null;
  }
  return {
    key,
    value: obj[UPKEEP_KEYS.learned.value],
    defaultValue: obj[UPKEEP_KEYS.learned.defaultValue],
    reason: asText(obj[UPKEEP_KEYS.learned.reason]),
    decidedBy: asText(obj[UPKEEP_KEYS.learned.decidedBy]).toLowerCase() || "rule",
    setAt: obj[UPKEEP_KEYS.learned.setAt] || null,
    actionId: asText(obj[UPKEEP_KEYS.learned.actionId]) || null,
  };
}

export function mapUpkeepReview(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  return {
    at: obj[UPKEEP_KEYS.review.at] || null,
    status: asText(obj[UPKEEP_KEYS.review.status]).toUpperCase() || "DONE",
    notes: asText(obj[UPKEEP_KEYS.review.notes]),
    accepted: Array.isArray(obj[UPKEEP_KEYS.review.accepted]) ? obj[UPKEEP_KEYS.review.accepted] : [],
    dropped: Array.isArray(obj[UPKEEP_KEYS.review.dropped]) ? obj[UPKEEP_KEYS.review.dropped] : [],
  };
}

export function mapUpkeepUpdate(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return {
      mode: "notify",
      current: { version: "", commit: null, source: "unknown" },
      available: null,
      status: "UNKNOWN",
      checkedAt: null,
      reason: "",
      blockers: [],
      canInstall: false,
      command: "agimaestro update",
      lastResult: null,
    };
  }

  const rawCurrent = asObject(obj[UPKEEP_KEYS.update.current]) || {};
  const rawAvailable = asObject(obj[UPKEEP_KEYS.update.available]);
  const rawLastResult = asObject(obj[UPKEEP_KEYS.update.lastResult]);
  const rawBlockers = Array.isArray(obj[UPKEEP_KEYS.update.blockers])
    ? obj[UPKEEP_KEYS.update.blockers].map((item) => asText(item)).filter(Boolean)
    : [];

  return {
    mode: normalizeUpdateMode(obj[UPKEEP_KEYS.update.mode]),
    current: {
      version: asText(rawCurrent[UPKEEP_KEYS.updateCurrent.version]),
      commit: asText(rawCurrent[UPKEEP_KEYS.updateCurrent.commit]) || null,
      source: asText(rawCurrent[UPKEEP_KEYS.updateCurrent.source]).toLowerCase() || "unknown",
    },
    available: rawAvailable
      ? {
          version: asText(rawAvailable[UPKEEP_KEYS.updateAvailable.version]) || null,
          commit: asText(rawAvailable[UPKEEP_KEYS.updateAvailable.commit]) || null,
          tag: asText(rawAvailable[UPKEEP_KEYS.updateAvailable.tag]) || null,
        }
      : null,
    status: normalizeUpdateStatus(obj[UPKEEP_KEYS.update.status]),
    checkedAt: obj[UPKEEP_KEYS.update.checkedAt] || null,
    reason: asText(obj[UPKEEP_KEYS.update.reason]),
    blockers: rawBlockers,
    canInstall: Boolean(obj[UPKEEP_KEYS.update.canInstall]),
    command: asText(obj[UPKEEP_KEYS.update.command]) || "agimaestro update",
    lastResult: rawLastResult
      ? {
          status: asText(rawLastResult[UPKEEP_KEYS.updateLastResult.status]).toUpperCase() || "FAILED",
          fromVersion: asText(rawLastResult[UPKEEP_KEYS.updateLastResult.fromVersion]),
          toVersion: asText(rawLastResult[UPKEEP_KEYS.updateLastResult.toVersion]),
          finishedAt: rawLastResult[UPKEEP_KEYS.updateLastResult.finishedAt] || null,
          message: asText(rawLastResult[UPKEEP_KEYS.updateLastResult.message]),
        }
      : null,
  };
}

export function mapUpkeepDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      enabled: true,
      lastCheck: null,
      actions: [],
      counts: { last7Days: 0, failedLast7Days: 0 },
      learned: [],
      review: null,
      update: mapUpkeepUpdate(null),
    };
  }

  const rawActions = Array.isArray(root[UPKEEP_KEYS.root.actions])
    ? root[UPKEEP_KEYS.root.actions]
    : [];
  const actions = rawActions.map(mapUpkeepAction).filter(Boolean);

  const rawCounts = asObject(root[UPKEEP_KEYS.root.counts]) || {};
  const last7 = finiteNumber(rawCounts[UPKEEP_KEYS.counts.last7Days]);
  const failed7 = finiteNumber(rawCounts[UPKEEP_KEYS.counts.failedLast7Days]);

  const rawLearned = Array.isArray(root[UPKEEP_KEYS.root.learned])
    ? root[UPKEEP_KEYS.root.learned]
    : [];
  const learned = rawLearned.map(mapLearnedSetting).filter(Boolean);

  return {
    enabled: root[UPKEEP_KEYS.root.enabled] !== false,
    lastCheck: root[UPKEEP_KEYS.root.lastCheck] || null,
    actions,
    counts: {
      last7Days: last7 !== null ? Math.max(0, Math.floor(last7)) : 0,
      failedLast7Days: failed7 !== null ? Math.max(0, Math.floor(failed7)) : 0,
    },
    learned,
    review: mapUpkeepReview(root[UPKEEP_KEYS.root.review]),
    update: mapUpkeepUpdate(root[UPKEEP_KEYS.root.update]),
  };
}

/**
 * Resolve a human-readable label for a setting key by reusing the Settings screen's catalog.
 */
export function resolveSettingLabel(dottedKey, { translate, hasTranslation } = {}) {
  const key = asText(dottedKey);
  if (!key) {
    return "";
  }
  const catalogKey = settingLabelCatalogKey(key);
  if (typeof hasTranslation === "function" && typeof translate === "function" && hasTranslation(catalogKey)) {
    // The settings form names the unit it stores ("(seconds)"); here the value carries its own.
    return translate(catalogKey).replace(/\s*\([^()]*\)\s*$/, "");
  }
  return key;
}

/**
 * Why the program tuned a value, in the reader's language: a rule only ever raises a limit that runs ended at, or
 * lowers one they stay far under. The advisor's own reason is a sentence it wrote, so it is shown as it is.
 */
export function learnedReason(row, { translate } = {}) {
  if (!row) {
    return "";
  }
  const value = finiteNumber(row.value);
  const fallback = finiteNumber(row.defaultValue);
  if (row.decidedBy === "rule" && typeof translate === "function" && value !== null && fallback !== null) {
    if (value > fallback) {
      return translate("upkeep.learnedReasonRaised");
    }
    if (value < fallback) {
      return translate("upkeep.learnedReasonLowered");
    }
  }
  return asText(row.reason);
}

/**
 * Format a setting or before/after value with human units (seconds as minutes when >= 60).
 */
export function formatSettingValueWithUnit(keyOrField, value, { translate, formatNumber } = {}) {
  if (value === null || value === undefined || value === "") {
    return typeof translate === "function" ? translate("common.none") : "—";
  }
  if (typeof value === "boolean") {
    if (typeof translate === "function") {
      return value ? translate("common.yes") : translate("common.no");
    }
    return value ? "true" : "false";
  }
  const numFmt = typeof formatNumber === "function" ? formatNumber : (v) => String(v);
  if (typeof value === "number" && Number.isFinite(value)) {
    const keyLower = asText(keyOrField).toLowerCase();
    const isSeconds =
      keyLower.endsWith("_seconds") ||
      keyLower === "seconds" ||
      keyLower.endsWith(".seconds") ||
      keyLower.includes("timeout");
    if (isSeconds) {
      if (value >= 60) {
        const minutes = Math.round((value / 60) * 10) / 10;
        const formatted = numFmt(minutes, { maximumFractionDigits: 1 });
        return typeof translate === "function"
          ? translate("upkeep.unit.minutes", { count: formatted })
          : `${formatted} min`;
      }
      const formatted = numFmt(value, { maximumFractionDigits: 1 });
      return typeof translate === "function"
        ? translate("upkeep.unit.seconds", { count: formatted })
        : `${formatted} s`;
    }
    return numFmt(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => String(item)).join(", ");
  }
  if (typeof value === "object") {
    try {
      return JSON.stringify(value);
    } catch {
      return String(value);
    }
  }
  return String(value);
}

function extractPrimaryPair(obj, fallbackKey = "") {
  const map = asObject(obj);
  if (!map) {
    return null;
  }
  const entries = Object.entries(map).filter(([, v]) => v !== undefined);
  if (entries.length === 0) {
    return null;
  }
  if (entries.length === 1) {
    const [k, v] = entries[0];
    const effectiveKey = k === "value" && fallbackKey ? fallbackKey : k;
    return { key: effectiveKey, value: v };
  }
  if (Object.prototype.hasOwnProperty.call(map, "value")) {
    return { key: fallbackKey || asText(map.key) || "value", value: map.value };
  }
  if (Object.prototype.hasOwnProperty.call(map, "version")) {
    return { key: "version", value: map.version };
  }
  if (Object.prototype.hasOwnProperty.call(map, "path")) {
    return { key: "path", value: map.path };
  }
  const [firstKey, firstVal] = entries[0];
  return { key: firstKey, value: firstVal };
}

/**
 * Format an action's before -> after transition as a short readable string, or "" when absent.
 */
export function formatActionBeforeAfter(action, helpers = {}) {
  if (!action || typeof action !== "object") {
    return "";
  }
  const { translate, formatNumber } = helpers;
  if (action.code === "review" && action.after) {
    const acceptedCount = Array.isArray(action.after.accepted) ? action.after.accepted.length : 0;
    const droppedCount = Array.isArray(action.after.dropped) ? action.after.dropped.length : 0;
    const numFmt = typeof formatNumber === "function" ? formatNumber : (v) => String(v);
    if (typeof translate === "function") {
      return translate("upkeep.reviewSummaryCounts", {
        accepted: numFmt(acceptedCount),
        dropped: numFmt(droppedCount),
      });
    }
    return `${acceptedCount} accepted, ${droppedCount} dropped`;
  }
  const beforePair = extractPrimaryPair(action.before, action.subject);
  const afterPair = extractPrimaryPair(action.after, action.subject);
  if (!beforePair && !afterPair) {
    return "";
  }
  const beforeText = beforePair
    ? formatSettingValueWithUnit(beforePair.key, beforePair.value, helpers)
    : "";
  const afterText = afterPair
    ? formatSettingValueWithUnit(afterPair.key, afterPair.value, helpers)
    : "";
  if (beforeText && afterText) {
    return `${beforeText} → ${afterText}`;
  }
  return afterText || beforeText;
}

/**
 * Build one plain localized sentence for an upkeep action from code + params.
 * An unknown code falls back to the action's `reason`.
 */
export function formatUpkeepActionSentence(action, helpers = {}) {
  if (!action || typeof action !== "object") {
    return "";
  }
  const { translate, hasTranslation, formatNumber } = helpers;
  const code = asText(action.code);
  const failed = asText(action.status).toUpperCase() === "FAILED";
  const keys =
    failed && Object.prototype.hasOwnProperty.call(UPKEEP_FAILED_CODE_KEYS, code)
      ? UPKEEP_FAILED_CODE_KEYS
      : UPKEEP_ACTION_CODE_KEYS;
  const key = code && Object.prototype.hasOwnProperty.call(keys, code) ? keys[code] : null;

  if (!key || typeof translate !== "function" || (typeof hasTranslation === "function" && !hasTranslation(key))) {
    return asText(action.reason) || code;
  }

  const project =
    asText(action.projectKey) ||
    asText(action.subject) ||
    translate("common.unknown");
  const setting = resolveSettingLabel(action.subject, helpers) || asText(action.subject) || translate("common.unknown");
  const beforePair = extractPrimaryPair(action.before, action.subject);
  const afterPair = extractPrimaryPair(action.after, action.subject);
  const beforeText = beforePair
    ? formatSettingValueWithUnit(beforePair.key, beforePair.value, helpers)
    : translate("common.unknown");
  const afterText = afterPair
    ? formatSettingValueWithUnit(afterPair.key, afterPair.value, helpers)
    : translate("common.unknown");
  const version =
    (afterPair && afterPair.key === "version" ? asText(afterPair.value) : "") ||
    (action.after && asText(action.after.version)) ||
    asText(action.subject) ||
    translate("common.unknown");
  const numFmt = typeof formatNumber === "function" ? formatNumber : (v) => String(v);
  const accepted =
    action.after && Array.isArray(action.after.accepted) ? numFmt(action.after.accepted.length) : "0";
  const dropped =
    action.after && Array.isArray(action.after.dropped) ? numFmt(action.after.dropped.length) : "0";

  const sentence = translate(key, {
    project,
    subject: asText(action.subject) || project,
    setting,
    before: beforeText,
    after: afterText,
    version,
    accepted,
    dropped,
  });

  if (action.kind === "REVERT" && typeof hasTranslation === "function" && hasTranslation("upkeep.revertPrefix")) {
    return translate("upkeep.revertPrefix", { sentence });
  }
  return sentence;
}

export function actionKindIcon(kind) {
  switch (asText(kind).toUpperCase()) {
    case "REPAIR":
      return "check";
    case "TUNE":
      return "settings";
    case "UPDATE":
      return "download";
    case "REVERT":
      return "refresh";
    default:
      return "info-circle";
  }
}

/** The icon of one journal row: its kind's, or a warning when the action did not work. */
export function actionRowIcon(action) {
  if (action && asText(action.status).toUpperCase() === "FAILED") {
    return "alert-triangle";
  }
  return actionKindIcon(action ? action.kind : "");
}

export function actionKindLabelKey(kind) {
  switch (asText(kind).toUpperCase()) {
    case "REPAIR":
      return "upkeep.kind.repair";
    case "TUNE":
      return "upkeep.kind.tune";
    case "UPDATE":
      return "upkeep.kind.update";
    case "REVERT":
      return "upkeep.kind.revert";
    default:
      return "upkeep.kind.repair";
  }
}

export function actionStatusMeta(status) {
  switch (asText(status).toUpperCase()) {
    case "DONE":
      return { tone: "success", icon: "check", labelKey: "upkeep.status.done" };
    case "KEPT":
      return { tone: "success", icon: "check", labelKey: "upkeep.status.kept" };
    case "FAILED":
      return { tone: "danger", icon: "alert-triangle", labelKey: "upkeep.status.failed" };
    case "REVERTED":
      return { tone: "warning", icon: "refresh", labelKey: "upkeep.status.reverted" };
    case "UNDONE":
      return { tone: "neutral", icon: "x", labelKey: "upkeep.status.undone" };
    default:
      return { tone: "neutral", icon: "info-circle", labelKey: "common.unknown" };
  }
}

export function decidedByLabelKey(decidedBy) {
  switch (asText(decidedBy).toLowerCase()) {
    case "advisor":
      return "upkeep.decidedBy.advisor";
    case "owner":
      return "upkeep.decidedBy.owner";
    default:
      return "upkeep.decidedBy.rule";
  }
}

export function updateStatusMeta(status) {
  switch (normalizeUpdateStatus(status)) {
    case "CURRENT":
      return { tone: "success", icon: "check", labelKey: "upkeep.updateStatus.current" };
    case "AVAILABLE":
      return { tone: "accent", icon: "download", labelKey: "upkeep.updateStatus.available" };
    case "BLOCKED":
      return { tone: "warning", icon: "alert-triangle", labelKey: "upkeep.updateStatus.blocked" };
    case "OFFLINE":
      return { tone: "neutral", icon: "info-circle", labelKey: "upkeep.updateStatus.offline" };
    case "ERROR":
      return { tone: "danger", icon: "alert-triangle", labelKey: "upkeep.updateStatus.error" };
    case "OFF":
      return { tone: "neutral", icon: "x", labelKey: "upkeep.updateStatus.off" };
    default:
      return { tone: "neutral", icon: "info-circle", labelKey: "upkeep.updateStatus.unknown" };
  }
}

export function updateLastResultMeta(status) {
  switch (asText(status).toUpperCase()) {
    case "SUCCEEDED":
      return { tone: "success", icon: "check", labelKey: "upkeep.lastResult.succeeded" };
    case "ROLLED_BACK":
      return { tone: "warning", icon: "refresh", labelKey: "upkeep.lastResult.rolledBack" };
    default:
      return { tone: "danger", icon: "alert-triangle", labelKey: "upkeep.lastResult.failed" };
  }
}

export function updateSourceLabelKey(source) {
  switch (asText(source).toLowerCase()) {
    case "git":
      return "upkeep.source.git";
    case "checkout":
      return "upkeep.source.checkout";
    case "pypi":
      return "upkeep.source.pypi";
    case "path":
      return "upkeep.source.path";
    default:
      return "upkeep.source.unknown";
  }
}

export function updateModeLabelKey(mode) {
  switch (normalizeUpdateMode(mode)) {
    case "auto":
      return "upkeep.updateMode.auto";
    case "off":
      return "upkeep.updateMode.off";
    default:
      return "upkeep.updateMode.notify";
  }
}

export function formatShortCommit(commit) {
  const raw = asText(commit);
  if (!raw) {
    return "";
  }
  return raw.length > 10 ? raw.slice(0, 10) : raw;
}

/**
 * Filter alerts whose remedy belongs to upkeep (ADR 0025).
 */
export function selectUpkeepAlerts(alerts) {
  if (!Array.isArray(alerts)) {
    return [];
  }
  return alerts.filter((item) => {
    if (!item || typeof item !== "object") {
      return false;
    }
    const code = asText(item.code);
    if (UPKEEP_ALERT_CODES.includes(code)) {
      return true;
    }
    const screen = asText(item.remedy && item.remedy.screen);
    return screen === "/ui/upkeep";
  });
}

/**
 * Select the newest actions for the Overview card.
 */
export function selectOverviewUpkeepActions(actions, limit = OVERVIEW_UPKEEP_LIMIT) {
  if (!Array.isArray(actions)) {
    return [];
  }
  return actions.filter(Boolean).slice(0, Math.max(0, limit));
}
