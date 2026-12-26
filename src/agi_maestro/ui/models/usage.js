/**
 * View-model mappings for the Usage and quota dashboard screen (/ui/usage).
 *
 * Wire field names match the real builders:
 * - GET /api/v1/usage: usage.build_usage() / _quota_document() / _forecast() /
 *   quota_reserve.reserve_document()
 *
 * Every window carries `read_at` and `stale` (the reading is older than two refresh intervals, or no Engine refresh
 * produced it), and a window whose reset time has passed carries `percent_left: null` with `expired: true` and the
 * old value in `percent_left_before_reset`. `forecast.reason_code` is the stable code of the English `reason`, and
 * `WINDOW_NAME_KEYS` / `REASON_CODE_KEYS` map both to catalog keys, with the raw text as the fallback.
 */

export const USAGE_KEYS = Object.freeze({
  root: Object.freeze({
    generatedAt: "generated_at",
    period: "period",
    groupBy: "group_by",
    totals: "totals",
    groups: "groups",
    quota: "quota",
    retention: "retention",
  }),
  period: Object.freeze({
    name: "name",
    start: "start",
    end: "end",
    days: "days",
    requestedDays: "requested_days",
    cutToDays: "cut_to_days",
  }),
  totals: Object.freeze({
    requests: "requests",
    inputTokens: "input_tokens",
    outputTokens: "output_tokens",
    totalTokens: "total_tokens",
    costUsd: "cost_usd",
  }),
  group: Object.freeze({
    key: "key",
    requests: "requests",
    inputTokens: "input_tokens",
    outputTokens: "output_tokens",
    totalTokens: "total_tokens",
    costUsd: "cost_usd",
  }),
  quota: Object.freeze({
    windows: "windows",
    poolsWithoutReader: "pools_without_reader",
  }),
  quotaWindow: Object.freeze({
    pool: "pool",
    provider: "provider",
    via: "via",
    window: "window",
    percentLeft: "percent_left",
    percentLeftBeforeReset: "percent_left_before_reset",
    resetAt: "reset_at",
    readAt: "read_at",
    source: "source",
    stale: "stale",
    expired: "expired",
    forecast: "forecast",
    reserve: "reserve",
    capacity: "capacity",
  }),
  forecast: Object.freeze({
    status: "status",
    reason: "reason",
    reasonCode: "reason_code",
    runsOutAt: "runs_out_at",
    secondsLeft: "seconds_left",
    percentPerHour: "percent_per_hour",
    samples: "samples",
    beforeReset: "before_reset",
    exhausted: "exhausted",
  }),
  reserve: Object.freeze({
    percent: "percent",
    forKinds: "for",
    state: "state",
    reason: "reason",
  }),
  capacity: Object.freeze({
    callsPerWindow: "calls_per_window",
    percentPerCall: "percent_per_call",
    calls: "calls",
    pairs: "pairs",
    detail: "detail",
  }),
  retention: Object.freeze({
    recordDays: "record_days",
  }),
});

export const USAGE_PERIODS = Object.freeze(["today", "7d", "30d", "month"]);
export const USAGE_GROUP_BYS = Object.freeze(["project", "kind", "pool", "model"]);

export const POOL_PROVIDER_KEYS = Object.freeze({
  "google-antigravity": "usage.providerGoogleAntigravity",
  mistral: "usage.providerMistral",
  anthropic: "usage.providerAnthropic",
  openai: "usage.providerOpenai",
  local: "usage.providerLocal",
});

/**
 * The window labels the readers report, and the catalog key each one is shown as.
 *
 * `agy` prints "Five Hour Limit Remaining" and "Weekly Limit Remaining", and the Codex reader labels its windows
 * "5h", "30d" and "<n>m". A label that is not here is shown as the reader wrote it: the program never invents a
 * window name.
 */
export const WINDOW_NAME_KEYS = Object.freeze({
  "five hour limit remaining": "usage.window.fiveHour",
  "weekly limit remaining": "usage.window.weekly",
  "5h": "usage.window.fiveHour",
  "300m": "usage.window.fiveHour",
  "1440m": "usage.window.daily",
  "7d": "usage.window.weekly",
  daily: "usage.window.daily",
  weekly: "usage.window.weekly",
  "30d": "usage.window.thirtyDay",
});

/**
 * The stable `forecast.reason_code` values, and the catalog key each one is shown as.
 *
 * The document also carries the English `reason`, which is the fallback for a code this map does not know: the
 * screen never shows a raw code.
 */
export const REASON_CODE_KEYS = Object.freeze({
  no_reader: "usage.reason.noReader",
  no_sample: "usage.reason.noSample",
  no_reset: "usage.reason.noReset",
  too_few_samples: "usage.reason.tooFewSamples",
  no_consumption: "usage.reason.noConsumption",
  no_percentage: "usage.reason.noPercentage",
  unreadable_time: "usage.reason.unreadableTime",
  already_reset: "usage.reason.alreadyReset",
});

const POOL_VIA_TO_PROVIDER = Object.freeze({
  agy: "google-antigravity",
  vibe: "mistral",
  claude: "anthropic",
  codex: "openai",
  ollama: "local",
});

export function normalizePoolProvider(provider, via = null, pool = null) {
  const cleanedProvider = asText(provider).toLowerCase();
  if (cleanedProvider) {
    return cleanedProvider;
  }
  const cleanedVia = asText(via).toLowerCase();
  if (cleanedVia && Object.prototype.hasOwnProperty.call(POOL_VIA_TO_PROVIDER, cleanedVia)) {
    return POOL_VIA_TO_PROVIDER[cleanedVia];
  }
  const cleanedPool = asText(pool).toLowerCase();
  if (cleanedPool.startsWith("agy:") || cleanedPool === "claude and gpt models") {
    return "google-antigravity";
  }
  if (cleanedPool === "mistral" || cleanedPool === "mistral api" || cleanedPool === "vibe") {
    return "mistral";
  }
  if (cleanedPool === "claude") {
    return "anthropic";
  }
  if (cleanedPool === "codex") {
    return "openai";
  }
  if (cleanedPool === "local" || cleanedPool === "ollama") {
    return "local";
  }
  return "";
}

/** The pools the program knows, and the catalog key of the name a person reads; any other pool keeps its own name. */
export const POOL_NAME_KEYS = Object.freeze({
  "claude and gpt models": "usage.poolClaudeGpt",
  "agy:claude_gpt": "usage.poolClaudeGpt",
  claude_gpt: "usage.poolClaudeGpt",
  "gemini models": "usage.poolGemini",
  "agy:gemini": "usage.poolGemini",
  claude: "usage.poolClaude",
  codex: "usage.poolCodex",
  local: "usage.poolLocal",
});

export function formatPoolDisplayName(pool, translate) {
  const cleaned = asText(pool);
  const key = POOL_NAME_KEYS[cleaned.toLowerCase()];
  return key ? translate(key) : cleaned;
}

export function formatPoolProviderLabel(provider, via, pool, translate) {
  const resolved = normalizePoolProvider(provider, via, pool);
  const cleanedPool = asText(pool);
  if (resolved === "google-antigravity") {
    if (/claude|gpt/i.test(cleanedPool)) {
      return translate("usage.providerGoogleAntigravityVia");
    }
    return translate("usage.providerGoogleAntigravity");
  }
  if (resolved && Object.prototype.hasOwnProperty.call(POOL_PROVIDER_KEYS, resolved)) {
    return translate(POOL_PROVIDER_KEYS[resolved]);
  }
  const rawProvider = asText(provider);
  const rawVia = asText(via);
  if (rawProvider && rawVia && rawProvider.toLowerCase() !== rawVia.toLowerCase()) {
    return `${rawProvider} (${rawVia})`;
  }
  if (rawProvider) {
    return rawProvider;
  }
  if (rawVia) {
    return translate("usage.viaCli", { cli: rawVia });
  }
  return "";
}

export function formatPoolHeadline(win, translate) {
  const poolName = win && typeof win === "object" ? win.pool : "";
  const provider = win && typeof win === "object" ? win.provider : null;
  const via = win && typeof win === "object" ? win.via : null;
  const displayName = formatPoolDisplayName(poolName, translate);
  const providerLabel = formatPoolProviderLabel(provider, via, poolName, translate);
  const fullLabel =
    displayName && providerLabel && displayName.toLowerCase() !== providerLabel.toLowerCase()
      ? `${displayName} · ${providerLabel}`
      : displayName || providerLabel;
  return {
    displayName,
    providerLabel,
    fullLabel,
  };
}

/** The budget kinds the program records, and the catalog key of each one's name. */
export const KIND_NAME_KEYS = Object.freeze({
  audit: "usage.kind.audit",
  verification: "usage.kind.verification",
  repair: "usage.kind.repair",
  model_measure: "usage.kind.modelMeasure",
  model_sync: "usage.kind.modelSync",
  advisor_report: "usage.kind.advisorReport",
  cli: "usage.kind.cli",
});

/** A quota reserve's state codes (`quota_reserve.reserve_document`), and the catalog key of each. */
export const RESERVE_STATE_KEYS = Object.freeze({
  active: "usage.reserveState.active",
  enforced: "usage.reserveState.enforced",
  off: "usage.reserveState.off",
});

/** A breakdown row's name: pools and kinds are codes on the wire, a project or a model name is shown as it is. */
export function formatGroupLabel(groupBy, key, translate) {
  if (groupBy !== "pool" && groupBy !== "kind") {
    return key;
  }
  if (key === "unknown") {
    return translate("common.unknown");
  }
  if (groupBy === "pool") {
    return formatPoolDisplayName(key, translate);
  }
  return Object.prototype.hasOwnProperty.call(KIND_NAME_KEYS, key) ? translate(KIND_NAME_KEYS[key]) : key;
}

export function formatReserveState(state, translate) {
  return Object.prototype.hasOwnProperty.call(RESERVE_STATE_KEYS, state)
    ? translate(RESERVE_STATE_KEYS[state])
    : state;
}

/**
 * The window's name in the reader's own words, localized when the label is one the program knows.
 *
 * @param {string|null|undefined} window
 * @param {(key: string) => string} translate
 * @param {(key: string) => boolean} [hasKey] the catalog lookup, so an unknown label falls back to the raw text
 * @returns {string}
 */
export function formatWindowName(window, translate, hasKey) {
  const cleaned = asText(window);
  if (!cleaned) {
    return "";
  }
  const key = WINDOW_NAME_KEYS[cleaned.toLowerCase()];
  if (!key) {
    return cleaned;
  }
  if (typeof hasKey === "function" && !hasKey(key)) {
    return cleaned;
  }
  return translate(key);
}

/**
 * The forecast's reason, localized by its stable code and falling back to the English text the document carries.
 *
 * @param {{reasonCode?: string, reason?: string}|null|undefined} forecast
 * @param {(key: string) => string} translate
 * @param {(key: string) => boolean} [hasKey]
 * @returns {string}
 */
export function formatForecastReason(forecast, translate, hasKey) {
  const raw = asText(forecast && typeof forecast === "object" ? forecast.reason : "");
  const code = asText(forecast && typeof forecast === "object" ? forecast.reasonCode : "");
  const key = code ? REASON_CODE_KEYS[code] : "";
  if (key && (typeof hasKey !== "function" || hasKey(key))) {
    return translate(key);
  }
  return raw;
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

export function mapUsageDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      generatedAt: null,
      period: { name: "today", start: null, end: null, days: 0, requestedDays: 0, cutToDays: null },
      groupBy: "project",
      totals: { requests: 0, inputTokens: 0, outputTokens: 0, totalTokens: 0, costUsd: 0 },
      groups: [],
      quota: { windows: [], poolsWithoutReader: [] },
      retentionDays: null,
    };
  }

  const rawPeriod = asObject(root[USAGE_KEYS.root.period]) || {};
  const rawTotals = asObject(root[USAGE_KEYS.root.totals]) || {};
  const rawGroups = Array.isArray(root[USAGE_KEYS.root.groups]) ? root[USAGE_KEYS.root.groups] : [];
  const rawQuota = asObject(root[USAGE_KEYS.root.quota]) || {};
  const rawWindows = Array.isArray(rawQuota[USAGE_KEYS.quota.windows])
    ? rawQuota[USAGE_KEYS.quota.windows]
    : [];
  const rawRetention = asObject(root[USAGE_KEYS.root.retention]) || {};

  const groups = rawGroups
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((g) => ({
      key: asText(g[USAGE_KEYS.group.key]),
      requests: finiteNumber(g[USAGE_KEYS.group.requests]) || 0,
      inputTokens: finiteNumber(g[USAGE_KEYS.group.inputTokens]) || 0,
      outputTokens: finiteNumber(g[USAGE_KEYS.group.outputTokens]) || 0,
      totalTokens: finiteNumber(g[USAGE_KEYS.group.totalTokens]) || 0,
      costUsd: finiteNumber(g[USAGE_KEYS.group.costUsd]) || 0,
    }));

  const windows = rawWindows
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((w) => {
      const rawForecast = asObject(w[USAGE_KEYS.quotaWindow.forecast]) || {};
      const rawReserve = asObject(w[USAGE_KEYS.quotaWindow.reserve]) || {};
      const rawCapacity = asObject(w[USAGE_KEYS.quotaWindow.capacity]) || {};
      return {
        pool: asText(w[USAGE_KEYS.quotaWindow.pool]),
        provider: asText(w[USAGE_KEYS.quotaWindow.provider]) || null,
        via: asText(w[USAGE_KEYS.quotaWindow.via]) || null,
        window: asText(w[USAGE_KEYS.quotaWindow.window]) || null,
        percentLeft: finiteNumber(w[USAGE_KEYS.quotaWindow.percentLeft]),
        percentLeftBeforeReset: finiteNumber(w[USAGE_KEYS.quotaWindow.percentLeftBeforeReset]),
        resetAt: w[USAGE_KEYS.quotaWindow.resetAt] || null,
        readAt: w[USAGE_KEYS.quotaWindow.readAt] || null,
        source: asText(w[USAGE_KEYS.quotaWindow.source]),
        stale: Boolean(w[USAGE_KEYS.quotaWindow.stale]),
        expired: Boolean(w[USAGE_KEYS.quotaWindow.expired]),
        forecast: {
          status: asText(rawForecast[USAGE_KEYS.forecast.status]) || "unknown",
          reason: asText(rawForecast[USAGE_KEYS.forecast.reason]),
          reasonCode: asText(rawForecast[USAGE_KEYS.forecast.reasonCode]),
          runsOutAt: rawForecast[USAGE_KEYS.forecast.runsOutAt] || null,
          secondsLeft: finiteNumber(rawForecast[USAGE_KEYS.forecast.secondsLeft]),
          percentPerHour: finiteNumber(rawForecast[USAGE_KEYS.forecast.percentPerHour]),
          samples: finiteNumber(rawForecast[USAGE_KEYS.forecast.samples]) || 0,
          beforeReset: rawForecast[USAGE_KEYS.forecast.beforeReset],
          exhausted: Boolean(rawForecast[USAGE_KEYS.forecast.exhausted]),
        },
        reserve: {
          percent: finiteNumber(rawReserve[USAGE_KEYS.reserve.percent]),
          forKinds: Array.isArray(rawReserve[USAGE_KEYS.reserve.forKinds])
            ? rawReserve[USAGE_KEYS.reserve.forKinds].map((k) => String(k))
            : [],
          state: asText(rawReserve[USAGE_KEYS.reserve.state]) || "off",
          reason: asText(rawReserve[USAGE_KEYS.reserve.reason]),
        },
        // The window's measured capacity (ADR 0023 §3): how many calls it holds, or null when nobody measured it.
        capacity: {
          callsPerWindow: finiteNumber(rawCapacity[USAGE_KEYS.capacity.callsPerWindow]),
          percentPerCall: finiteNumber(rawCapacity[USAGE_KEYS.capacity.percentPerCall]),
          calls: finiteNumber(rawCapacity[USAGE_KEYS.capacity.calls]) || 0,
          pairs: finiteNumber(rawCapacity[USAGE_KEYS.capacity.pairs]) || 0,
          detail: asText(rawCapacity[USAGE_KEYS.capacity.detail]),
        },
      };
    });

  return {
    generatedAt: root[USAGE_KEYS.root.generatedAt] || null,
    period: {
      name: asText(rawPeriod[USAGE_KEYS.period.name]) || "today",
      start: rawPeriod[USAGE_KEYS.period.start] || null,
      end: rawPeriod[USAGE_KEYS.period.end] || null,
      days: finiteNumber(rawPeriod[USAGE_KEYS.period.days]) || 0,
      requestedDays: finiteNumber(rawPeriod[USAGE_KEYS.period.requestedDays]) || 0,
      cutToDays: finiteNumber(rawPeriod[USAGE_KEYS.period.cutToDays]),
    },
    groupBy: asText(root[USAGE_KEYS.root.groupBy]) || "project",
    totals: {
      requests: finiteNumber(rawTotals[USAGE_KEYS.totals.requests]) || 0,
      inputTokens: finiteNumber(rawTotals[USAGE_KEYS.totals.inputTokens]) || 0,
      outputTokens: finiteNumber(rawTotals[USAGE_KEYS.totals.outputTokens]) || 0,
      totalTokens: finiteNumber(rawTotals[USAGE_KEYS.totals.totalTokens]) || 0,
      costUsd: finiteNumber(rawTotals[USAGE_KEYS.totals.costUsd]) || 0,
    },
    groups,
    quota: {
      windows,
      poolsWithoutReader: Array.isArray(rawQuota[USAGE_KEYS.quota.poolsWithoutReader])
        ? rawQuota[USAGE_KEYS.quota.poolsWithoutReader].map((p) => String(p))
        : [],
    },
    retentionDays: finiteNumber(rawRetention[USAGE_KEYS.retention.recordDays]),
  };
}
