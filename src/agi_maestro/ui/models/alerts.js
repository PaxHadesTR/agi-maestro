/**
 * View-model mappings and localization helpers for Alerts (GET /api/v1/alerts).
 *
 * Wire field names match the alerts contract shared by GET /api/v1/alerts,
 * agimaestro_alerts, POST /ui/api/alerts/<id>/dismiss, and /restore.
 */

import { ADVISOR_CONVERSATION_KEYS, sanitizeScreenIdentifier } from "./advisor.js";
import { formatPoolDisplayName, formatPoolProviderLabel } from "./usage.js";

export const ALERTS_KEYS = Object.freeze({
  root: Object.freeze({
    alerts: "alerts",
    counts: "counts",
    generatedAt: "generated_at",
  }),
  counts: Object.freeze({
    error: "error",
    warning: "warning",
    info: "info",
  }),
  alert: Object.freeze({
    id: "id",
    code: "code",
    severity: "severity",
    subject: "subject",
    since: "since",
    title: "title",
    detail: "detail",
    remedy: "remedy",
    params: "params",
    dismissed: "dismissed",
  }),
  subject: Object.freeze({
    kind: "kind",
    id: "id",
    label: "label",
  }),
  remedy: Object.freeze({
    text: "text",
    command: "command",
    screen: "screen",
    operation: "operation",
  }),
});

export const ALERT_REMEDY_OPERATION_KEYS = Object.freeze({
  operation: Object.freeze({
    family: "family",
    payload: "payload",
    label: "label",
  }),
});

export const ALERTS_POLL_MS = 30000;
export const OVERVIEW_ALERTS_LIMIT = 5;

export const ALERT_SEVERITIES = Object.freeze(["error", "warning", "info"]);

const SEVERITY_ORDER = Object.freeze({
  error: 0,
  warning: 1,
  info: 2,
});

/**
 * Catalog key triplets (title, detail, remedy) for every alert code in the contract.
 * Unknown codes fall back to the server's English title, detail, and remedy.text.
 */
export const ALERT_CODE_KEYS = Object.freeze({
  job_failed: Object.freeze({
    title: "alerts.code.jobFailed.title",
    detail: "alerts.code.jobFailed.detail",
    remedy: "alerts.code.jobFailed.remedy",
  }),
  verification_parked: Object.freeze({
    title: "alerts.code.verificationParked.title",
    detail: "alerts.code.verificationParked.detail",
    remedy: "alerts.code.verificationParked.remedy",
  }),
  report_waiting: Object.freeze({
    title: "alerts.code.reportWaiting.title",
    detail: "alerts.code.reportWaiting.detail",
    remedy: "alerts.code.reportWaiting.remedy",
  }),
  lost_process: Object.freeze({
    title: "alerts.code.lostProcess.title",
    detail: "alerts.code.lostProcess.detail",
    remedy: "alerts.code.lostProcess.remedy",
  }),
  quota_unreadable: Object.freeze({
    title: "alerts.code.quotaUnreadable.title",
    detail: "alerts.code.quotaUnreadable.detail",
    remedy: "alerts.code.quotaUnreadable.remedy",
  }),
  quota_low: Object.freeze({
    title: "alerts.code.quotaLow.title",
    detail: "alerts.code.quotaLow.detail",
    remedy: "alerts.code.quotaLow.remedy",
  }),
  engine_stopped: Object.freeze({
    title: "alerts.code.engineStopped.title",
    detail: "alerts.code.engineStopped.detail",
    remedy: "alerts.code.engineStopped.remedy",
  }),
  autostart_missing: Object.freeze({
    title: "alerts.code.autostartMissing.title",
    detail: "alerts.code.autostartMissing.detail",
    remedy: "alerts.code.autostartMissing.remedy",
  }),
  advisor_missing: Object.freeze({
    title: "alerts.code.advisorMissing.title",
    detail: "alerts.code.advisorMissing.detail",
    remedy: "alerts.code.advisorMissing.remedy",
  }),
  advisor_panel_unsupported: Object.freeze({
    title: "alerts.code.advisorPanelUnsupported.title",
    detail: "alerts.code.advisorPanelUnsupported.detail",
    remedy: "alerts.code.advisorPanelUnsupported.remedy",
  }),
  permission_waiting: Object.freeze({
    title: "alerts.code.permissionWaiting.title",
    detail: "alerts.code.permissionWaiting.detail",
    remedy: "alerts.code.permissionWaiting.remedy",
  }),
  attestation_drift: Object.freeze({
    title: "alerts.code.attestationDrift.title",
    detail: "alerts.code.attestationDrift.detail",
    remedy: "alerts.code.attestationDrift.remedy",
  }),
  cli_updated: Object.freeze({
    title: "alerts.code.cliUpdated.title",
    detail: "alerts.code.cliUpdated.detail",
    remedy: "alerts.code.cliUpdated.remedy",
  }),
  models_changed: Object.freeze({
    title: "alerts.code.modelsChanged.title",
    detail: "alerts.code.modelsChanged.detail",
    remedy: "alerts.code.modelsChanged.remedy",
  }),
  model_identity_changed: Object.freeze({
    title: "alerts.code.modelIdentityChanged.title",
    detail: "alerts.code.modelIdentityChanged.detail",
    remedy: "alerts.code.modelIdentityChanged.remedy",
  }),
  backends_changed: Object.freeze({
    title: "alerts.code.backendsChanged.title",
    detail: "alerts.code.backendsChanged.detail",
    remedy: "alerts.code.backendsChanged.remedy",
  }),
  model_review_failed: Object.freeze({
    title: "alerts.code.modelReviewFailed.title",
    detail: "alerts.code.modelReviewFailed.detail",
    remedy: "alerts.code.modelReviewFailed.remedy",
  }),
  quota_pool_unknown: Object.freeze({
    title: "alerts.code.quotaPoolUnknown.title",
    detail: "alerts.code.quotaPoolUnknown.detail",
    remedy: "alerts.code.quotaPoolUnknown.remedy",
  }),
  published_index_unreadable: Object.freeze({
    title: "alerts.code.publishedIndexUnreadable.title",
    detail: "alerts.code.publishedIndexUnreadable.detail",
    remedy: "alerts.code.publishedIndexUnreadable.remedy",
  }),
  routing_missing: Object.freeze({
    title: "alerts.code.routingMissing.title",
    detail: "alerts.code.routingMissing.detail",
    remedy: "alerts.code.routingMissing.remedy",
  }),
  routing_unhealthy: Object.freeze({
    title: "alerts.code.routingUnhealthy.title",
    detail: "alerts.code.routingUnhealthy.detail",
    remedy: "alerts.code.routingUnhealthy.remedy",
  }),
  pinned_model_unavailable: Object.freeze({
    title: "alerts.code.pinnedModelUnavailable.title",
    detail: "alerts.code.pinnedModelUnavailable.detail",
    remedy: "alerts.code.pinnedModelUnavailable.remedy",
  }),
  tool_missing: Object.freeze({
    title: "alerts.code.toolMissing.title",
    detail: "alerts.code.toolMissing.detail",
    remedy: "alerts.code.toolMissing.remedy",
  }),
  notification_failed: Object.freeze({
    title: "alerts.code.notificationFailed.title",
    detail: "alerts.code.notificationFailed.detail",
    remedy: "alerts.code.notificationFailed.remedy",
  }),
  repo_unwritable: Object.freeze({
    title: "alerts.code.repoUnwritable.title",
    detail: "alerts.code.repoUnwritable.detail",
    remedy: "alerts.code.repoUnwritable.remedy",
  }),
  report_publish_failed: Object.freeze({
    title: "alerts.code.reportPublishFailed.title",
    detail: "alerts.code.reportPublishFailed.detail",
    remedy: "alerts.code.reportPublishFailed.remedy",
  }),
  embedding_remote_failed: Object.freeze({
    title: "alerts.code.embeddingRemoteFailed.title",
    detail: "alerts.code.embeddingRemoteFailed.detail",
    remedy: "alerts.code.embeddingRemoteFailed.remedy",
  }),
  repo_missing: Object.freeze({
    title: "alerts.code.repoMissing.title",
    detail: "alerts.code.repoMissing.detail",
    remedy: "alerts.code.repoMissing.remedy",
  }),
  repositories_unregistered: Object.freeze({
    title: "alerts.code.repositoriesUnregistered.title",
    detail: "alerts.code.repositoriesUnregistered.detail",
    remedy: "alerts.code.repositoriesUnregistered.remedy",
  }),
  disk_low: Object.freeze({
    title: "alerts.code.diskLow.title",
    detail: "alerts.code.diskLow.detail",
    remedy: "alerts.code.diskLow.remedy",
  }),
  update_available: Object.freeze({
    title: "alerts.code.updateAvailable.title",
    detail: "alerts.code.updateAvailable.detail",
    remedy: "alerts.code.updateAvailable.remedy",
  }),
  update_failed: Object.freeze({
    title: "alerts.code.updateFailed.title",
    detail: "alerts.code.updateFailed.detail",
    remedy: "alerts.code.updateFailed.remedy",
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

export function normalizeAlertSeverity(value) {
  const lowered = asText(value).toLowerCase();
  if (lowered === "error" || lowered === "warning" || lowered === "info") {
    return lowered;
  }
  return "info";
}

export function sanitizeUiScreenRoute(rawScreen) {
  const cleaned = asText(rawScreen);
  if (!cleaned) {
    return null;
  }
  if ((cleaned === "/ui" || cleaned.startsWith("/ui/")) && !cleaned.startsWith("//")) {
    return cleaned === "/ui" ? "/ui/" : cleaned;
  }
  return null;
}

export function mapAlertItem(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const id = asText(obj[ALERTS_KEYS.alert.id]);
  if (!id) {
    return null;
  }
  const rawSubject = asObject(obj[ALERTS_KEYS.alert.subject]) || {};
  const rawRemedy = asObject(obj[ALERTS_KEYS.alert.remedy]) || {};
  const rawParams = asObject(obj[ALERTS_KEYS.alert.params]) || {};

  const subjectId = asText(rawSubject[ALERTS_KEYS.subject.id]);
  const subjectLabel = asText(rawSubject[ALERTS_KEYS.subject.label]) || subjectId;

  const rawOperation = asObject(rawRemedy[ALERTS_KEYS.remedy.operation]);
  let operation = null;
  if (rawOperation) {
    const opFamily = asText(rawOperation[ALERT_REMEDY_OPERATION_KEYS.operation.family]);
    const opPayload = asObject(rawOperation[ALERT_REMEDY_OPERATION_KEYS.operation.payload]) || {};
    const opLabel = asText(rawOperation[ALERT_REMEDY_OPERATION_KEYS.operation.label]);
    if (opFamily) {
      operation = {
        family: opFamily,
        payload: { ...opPayload },
        label: opLabel,
      };
    }
  }

  return {
    id,
    code: asText(obj[ALERTS_KEYS.alert.code]),
    severity: normalizeAlertSeverity(obj[ALERTS_KEYS.alert.severity]),
    subject: {
      kind: asText(rawSubject[ALERTS_KEYS.subject.kind]) || "engine",
      id: subjectId,
      label: subjectLabel,
    },
    since: obj[ALERTS_KEYS.alert.since] || null,
    title: asText(obj[ALERTS_KEYS.alert.title]),
    detail: asText(obj[ALERTS_KEYS.alert.detail]),
    remedy: {
      text: asText(rawRemedy[ALERTS_KEYS.remedy.text]),
      command: asText(rawRemedy[ALERTS_KEYS.remedy.command]) || null,
      screen: sanitizeUiScreenRoute(rawRemedy[ALERTS_KEYS.remedy.screen]),
      operation,
    },
    params: { ...rawParams },
    dismissed: Boolean(obj[ALERTS_KEYS.alert.dismissed]),
  };
}

export function computeAlertCounts(alerts) {
  const counts = { error: 0, warning: 0, info: 0 };
  for (const item of alerts || []) {
    if (!item || item.dismissed) {
      continue;
    }
    const sev = normalizeAlertSeverity(item.severity);
    counts[sev] += 1;
  }
  return counts;
}

export function mapAlertsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      alerts: [],
      counts: { error: 0, warning: 0, info: 0 },
      generatedAt: null,
    };
  }
  const rawAlerts = Array.isArray(root[ALERTS_KEYS.root.alerts])
    ? root[ALERTS_KEYS.root.alerts]
    : [];
  const alerts = rawAlerts.map(mapAlertItem).filter(Boolean);
  const rawCounts = asObject(root[ALERTS_KEYS.root.counts]);
  const fallbackCounts = computeAlertCounts(alerts);

  const errorCount = rawCounts ? finiteNumber(rawCounts[ALERTS_KEYS.counts.error]) : null;
  const warningCount = rawCounts ? finiteNumber(rawCounts[ALERTS_KEYS.counts.warning]) : null;
  const infoCount = rawCounts ? finiteNumber(rawCounts[ALERTS_KEYS.counts.info]) : null;

  return {
    alerts,
    counts: {
      error: errorCount !== null ? Math.max(0, Math.floor(errorCount)) : fallbackCounts.error,
      warning: warningCount !== null ? Math.max(0, Math.floor(warningCount)) : fallbackCounts.warning,
      info: infoCount !== null ? Math.max(0, Math.floor(infoCount)) : fallbackCounts.info,
    },
    generatedAt: root[ALERTS_KEYS.root.generatedAt] || null,
  };
}

/**
 * Determine the bell/nav badge count and tone:
 * - errors in danger colour when errors > 0
 * - else warnings in warning colour when warnings > 0
 * - else no badge (infos never trigger a badge)
 */
export function selectAlertBadge(counts) {
  const err = counts && typeof counts.error === "number" ? counts.error : 0;
  const warn = counts && typeof counts.warning === "number" ? counts.warning : 0;
  if (err > 0) {
    return { count: err, tone: "danger", severity: "error" };
  }
  if (warn > 0) {
    return { count: warn, tone: "warning", severity: "warning" };
  }
  return { count: 0, tone: null, severity: null };
}

export function alertSeverityMeta(severity) {
  switch (normalizeAlertSeverity(severity)) {
    case "error":
      return {
        tone: "danger",
        icon: "alert-triangle",
        labelKey: "alerts.severityError",
        groupKey: "alerts.groupError",
      };
    case "warning":
      return {
        tone: "warning",
        icon: "alert-circle",
        labelKey: "alerts.severityWarning",
        groupKey: "alerts.groupWarning",
      };
    default:
      return {
        tone: "info",
        icon: "info-circle",
        labelKey: "alerts.severityInfo",
        groupKey: "alerts.groupInfo",
      };
  }
}

export function sortAlertsBySeverity(alerts) {
  return (alerts || [])
    .map((item, index) => ({ item, index }))
    .sort((a, b) => {
      const sa = SEVERITY_ORDER[normalizeAlertSeverity(a.item.severity)] ?? 9;
      const sb = SEVERITY_ORDER[normalizeAlertSeverity(b.item.severity)] ?? 9;
      if (sa !== sb) {
        return sa - sb;
      }
      if (Boolean(a.item.dismissed) !== Boolean(b.item.dismissed)) {
        return a.item.dismissed ? 1 : -1;
      }
      return a.index - b.index;
    })
    .map((entry) => entry.item);
}

export function groupAlertsBySeverity(alerts, { includeDismissed = false } = {}) {
  const groups = { error: [], warning: [], info: [] };
  let dismissedCount = 0;
  let activeCount = 0;
  for (const item of alerts || []) {
    if (!item) {
      continue;
    }
    if (item.dismissed) {
      dismissedCount += 1;
      if (!includeDismissed) {
        continue;
      }
    } else {
      activeCount += 1;
    }
    const sev = normalizeAlertSeverity(item.severity);
    groups[sev].push(item);
  }
  return {
    groups,
    activeCount,
    dismissedCount,
    visibleCount: groups.error.length + groups.warning.length + groups.info.length,
  };
}

export function selectOverviewAlerts(alerts, limit = OVERVIEW_ALERTS_LIMIT) {
  const active = (alerts || []).filter((item) => item && !item.dismissed);
  return sortAlertsBySeverity(active).slice(0, Math.max(0, limit));
}

/** The program's own parts an alert can be about; every other subject is a name (a project, a run, a tool). */
const SUBJECT_KEYS = Object.freeze({
  Advisor: "advisor.title",
  "Routing table": "models.routingHeading",
});

export function alertSubjectLabel(alert, translate) {
  const label = asText(alert && alert.subject && alert.subject.label);
  return Object.prototype.hasOwnProperty.call(SUBJECT_KEYS, label) ? translate(SUBJECT_KEYS[label]) : label;
}

function buildInterpolationParams(alert, helpers) {
  const { translate, formatDateTime, formatNumber, formatPercent } = helpers;
  const raw = asObject(alert && alert.params) || {};
  const subject = asObject(alert && alert.subject) || {};
  const subjectText = asText(subject.label) || asText(subject.id) || translate("common.unknown");

  const out = {};
  for (const [key, value] of Object.entries(raw)) {
    if (value !== null && value !== undefined && typeof value !== "object") {
      out[key] = typeof value === "number" ? formatNumber(value) : String(value);
    }
  }

  out.subject = subjectText;

  const rawPool = asText(raw.pool) || (subject.kind === "pool" ? subjectText : "");
  const displayPool = rawPool ? formatPoolDisplayName(rawPool, translate) : subjectText;
  out.pool = displayPool || subjectText;

  const providerLabel = formatPoolProviderLabel(raw.provider, raw.via, rawPool, translate);
  out.provider = providerLabel || translate("common.unknown");

  const rawRetryAt = raw.retry_at || raw.next_attempt_at || null;
  const formattedRetryAt = rawRetryAt ? formatDateTime(rawRetryAt) : "";
  out.retry_at = formattedRetryAt || (rawRetryAt ? String(rawRetryAt) : translate("common.unknown"));

  const rawResetAt = raw.reset_at || null;
  const formattedResetAt = rawResetAt ? formatDateTime(rawResetAt) : "";
  out.reset_at = formattedResetAt || (rawResetAt ? String(rawResetAt) : translate("common.unknown"));

  const rawPercentLeft =
    finiteNumber(raw.percent_left) !== null
      ? raw.percent_left
      : finiteNumber(raw.percent);
  out.percent_left =
    rawPercentLeft !== null ? formatPercent(rawPercentLeft) : translate("common.unknown");

  const rawReservePercent =
    finiteNumber(raw.reserve_percent) !== null
      ? raw.reserve_percent
      : finiteNumber(raw.reserve);
  out.reserve_percent =
    rawReservePercent !== null ? formatPercent(rawReservePercent) : translate("common.unknown");

  let daysVal = finiteNumber(raw.days);
  if (daysVal === null && alert && alert.since) {
    const parsed = Date.parse(alert.since);
    if (!Number.isNaN(parsed)) {
      daysVal = Math.max(0, Math.floor((Date.now() - parsed) / 86400000));
    }
  }
  out.days = daysVal !== null ? formatNumber(Math.round(daysVal)) : "0";

  const countVal = finiteNumber(raw.count);
  out.count = countVal !== null ? formatNumber(countVal) : "0";

  if (!out.project) {
    out.project =
      asText(raw.project_key) ||
      (subject.kind === "project" ? subjectText : "") ||
      subjectText;
  }

  return out;
}

function translateKeyOrFallback(catalogKey, params, fallback, { translate, hasTranslation }) {
  if (catalogKey && hasTranslation(catalogKey)) {
    const rendered = translate(catalogKey, params);
    if (rendered && !/\{[a-zA-Z0-9_]+\}/.test(rendered)) {
      return rendered;
    }
  }
  return asText(fallback);
}

/**
 * Resolve localized title, detail, and remedy for an alert by code + params,
 * falling back to the server's English strings when a code is unknown.
 */
export function resolveAlertCopy(alert, helpers) {
  const code = asText(alert && alert.code);
  const entry =
    code && Object.prototype.hasOwnProperty.call(ALERT_CODE_KEYS, code)
      ? ALERT_CODE_KEYS[code]
      : null;
  const params = buildInterpolationParams(alert, helpers);

  const title = translateKeyOrFallback(
    entry && entry.title,
    params,
    (alert && alert.title) || code,
    helpers
  );
  const detail = translateKeyOrFallback(
    entry && entry.detail,
    params,
    "",
    helpers
  );
  const remedy = translateKeyOrFallback(
    entry && entry.remedy,
    params,
    (alert && alert.remedy && alert.remedy.text) || "",
    helpers
  );

  return {
    title,
    detail,
    remedy,
    serverDetail: asText(alert && alert.detail),
  };
}

/**
 * Build the localized prefill prompt for "Ask the advisor" (does not send).
 */
export function buildAlertAdvisorPrompt(alert, helpers) {
  const { translate } = helpers;
  const copy = resolveAlertCopy(alert, helpers);
  const titleText = copy.title || asText(alert && alert.title) || asText(alert && alert.code);
  const detailText = copy.serverDetail || copy.detail || translate("common.none");
  const codeText = asText(alert && alert.code) || translate("common.unknown");
  const subjectText =
    asText(alert && alert.subject && alert.subject.label) ||
    asText(alert && alert.subject && alert.subject.id) ||
    translate("common.unknown");

  return translate("alerts.askAdvisorPrompt", {
    title: titleText,
    detail: detailText,
    code: codeText,
    subject: subjectText,
  });
}

/**
 * Build an advisor screen-context override representing the alert's subject.
 * Wire keys stay strictly within SCREEN_FIELDS (route, project_key, run_id, finding_id, job_id).
 */
export function buildAlertScreenContext(alert) {
  const subject = asObject(alert && alert.subject) || {};
  const params = asObject(alert && alert.params) || {};
  const kind = asText(subject.kind).toLowerCase();
  const subjectId = sanitizeScreenIdentifier(subject.id);
  const subjectLabel = asText(subject.label) || subjectId || asText(alert && alert.code);
  const screenRoute =
    sanitizeScreenIdentifier(alert && alert.remedy && alert.remedy.screen) || "/ui/alerts";

  const payload = {
    [ADVISOR_CONVERSATION_KEYS.screen.route]: screenRoute,
  };

  let ctxKind = "alert";
  let objectId = subjectId;

  if (kind === "project" && subjectId) {
    payload[ADVISOR_CONVERSATION_KEYS.screen.projectKey] = subjectId;
    ctxKind = "project";
  } else if (kind === "run" && subjectId) {
    payload[ADVISOR_CONVERSATION_KEYS.screen.runId] = subjectId;
    ctxKind = "run";
  } else if (kind === "finding" && subjectId) {
    payload[ADVISOR_CONVERSATION_KEYS.screen.findingId] = subjectId;
    ctxKind = "finding";
  } else if (kind === "job" && subjectId) {
    payload[ADVISOR_CONVERSATION_KEYS.screen.jobId] = subjectId;
    ctxKind = "job";
  }

  const paramProject = sanitizeScreenIdentifier(params.project_key || params.project);
  if (paramProject && !payload[ADVISOR_CONVERSATION_KEYS.screen.projectKey]) {
    payload[ADVISOR_CONVERSATION_KEYS.screen.projectKey] = paramProject;
  }
  const paramRun = sanitizeScreenIdentifier(params.run_id);
  if (paramRun && !payload[ADVISOR_CONVERSATION_KEYS.screen.runId]) {
    payload[ADVISOR_CONVERSATION_KEYS.screen.runId] = paramRun;
  }
  const paramJob = sanitizeScreenIdentifier(params.job_id);
  if (paramJob && !payload[ADVISOR_CONVERSATION_KEYS.screen.jobId]) {
    payload[ADVISOR_CONVERSATION_KEYS.screen.jobId] = paramJob;
  }
  const paramFinding = sanitizeScreenIdentifier(params.finding_id);
  if (paramFinding && !payload[ADVISOR_CONVERSATION_KEYS.screen.findingId]) {
    payload[ADVISOR_CONVERSATION_KEYS.screen.findingId] = paramFinding;
  }

  return {
    kind: ctxKind,
    routeName: "alerts",
    objectId,
    alertLabel: subjectLabel,
    payload,
  };
}
