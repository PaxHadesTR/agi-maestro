/**
 * Internationalization and locale-aware formatting (docs/gui-design.md, ADR 0018).
 *
 * The page opens in the browser's language when the program has it, else in English; the owner's selection is
 * remembered in localStorage and comes before both.
 * Dates, times and numbers are formatted with Intl in the chosen locale.
 */

const STORAGE_KEY = "agm.lang";
const SUPPORTED_LOCALES = ["tr", "en"];
const DEFAULT_LOCALE = "en";

const INTL_LOCALE = {
  tr: "tr-TR",
  en: "en-US",
};

const catalogCache = new Map();
const listeners = new Set();

let currentLocale = DEFAULT_LOCALE;
let currentCatalog = {};

function normalizeLocale(value) {
  if (typeof value !== "string") {
    return DEFAULT_LOCALE;
  }
  const lowered = value.trim().toLowerCase();
  return SUPPORTED_LOCALES.includes(lowered) ? lowered : DEFAULT_LOCALE;
}

/** The first language the browser asks for that the program has. */
function browserLocale() {
  const asked = (navigator.languages && navigator.languages.length) ? navigator.languages : [navigator.language];
  for (const tag of asked) {
    const language = String(tag || "").toLowerCase().split("-")[0];
    if (SUPPORTED_LOCALES.includes(language)) {
      return language;
    }
  }
  return DEFAULT_LOCALE;
}

function readStoredLocale() {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    return stored ? normalizeLocale(stored) : browserLocale();
  } catch {
    return browserLocale();
  }
}

function writeStoredLocale(locale) {
  try {
    window.localStorage.setItem(STORAGE_KEY, locale);
  } catch {
    // Private browsing or blocked storage: keep the choice in memory.
  }
}

async function loadCatalog(locale) {
  if (catalogCache.has(locale)) {
    return catalogCache.get(locale);
  }
  const url = new URL(`./i18n/${locale}.json`, import.meta.url);
  const response = await fetch(url, {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`Failed to load locale catalog: ${locale}`);
  }
  const data = await response.json();
  catalogCache.set(locale, data);
  return data;
}

export async function initI18n() {
  const locale = readStoredLocale();
  currentCatalog = await loadCatalog(locale);
  currentLocale = locale;
  document.documentElement.lang = locale;
  return locale;
}

export function getLocale() {
  return currentLocale;
}

export async function setLocale(nextLocale) {
  const normalized = normalizeLocale(nextLocale);
  const catalog = await loadCatalog(normalized);
  currentLocale = normalized;
  currentCatalog = catalog;
  document.documentElement.lang = normalized;
  writeStoredLocale(normalized);
  for (const listener of listeners) {
    listener(normalized);
  }
  return normalized;
}

export function onLocaleChange(listener) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function hasTranslation(key) {
  return Object.prototype.hasOwnProperty.call(currentCatalog, key);
}

/**
 * Translate a catalog key with optional {param} interpolation.
 */
export function t(key, params) {
  const template = Object.prototype.hasOwnProperty.call(currentCatalog, key)
    ? currentCatalog[key]
    : key;
  if (!params || typeof template !== "string") {
    return String(template);
  }
  return template.replace(/\{([a-zA-Z0-9_]+)\}/g, (match, name) => {
    if (Object.prototype.hasOwnProperty.call(params, name) && params[name] !== undefined && params[name] !== null) {
      return String(params[name]);
    }
    return match;
  });
}

function intlLocale() {
  return INTL_LOCALE[currentLocale] || INTL_LOCALE[DEFAULT_LOCALE];
}

/**
 * Parse ISO 8601 or SQLite UTC timestamp strings ("YYYY-MM-DD HH:MM:SS") safely.
 */
export function parseTimestamp(value) {
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    const fromNum = new Date(value);
    return Number.isNaN(fromNum.getTime()) ? null : fromNum;
  }
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  // SQLite CURRENT_TIMESTAMP emits "YYYY-MM-DD HH:MM:SS" in UTC without "T" or "Z".
  let normalized = trimmed;
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}/.test(normalized)) {
    normalized = normalized.replace(" ", "T");
    if (!/[zZ]|[+-]\d{2}:?\d{2}$/.test(normalized)) {
      normalized += "Z";
    }
  }
  const parsed = new Date(normalized);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

export function formatDate(value) {
  const date = parseTimestamp(value);
  if (!date) {
    return "";
  }
  return new Intl.DateTimeFormat(intlLocale(), { dateStyle: "medium" }).format(date);
}

export function formatTime(value) {
  const date = parseTimestamp(value);
  if (!date) {
    return "";
  }
  return new Intl.DateTimeFormat(intlLocale(), {
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function formatDateTime(value) {
  const date = parseTimestamp(value);
  if (!date) {
    return "";
  }
  return new Intl.DateTimeFormat(intlLocale(), {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

export function formatNumber(value, options) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return String(value ?? "");
  }
  return new Intl.NumberFormat(intlLocale(), options).format(value);
}

export function formatPercent(value, { fractionDigits = 0, isFraction = false } = {}) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return "";
  }
  const ratio = isFraction ? value : value / 100;
  return new Intl.NumberFormat(intlLocale(), {
    style: "percent",
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits,
  }).format(ratio);
}

export function formatCurrencyUsd(value) {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return "";
  }
  const abs = Math.abs(value);
  const maxDigits = abs > 0 && abs < 0.01 ? 4 : 2;
  return new Intl.NumberFormat(intlLocale(), {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: 2,
    maximumFractionDigits: maxDigits,
  }).format(value);
}

export function formatDuration(totalSeconds) {
  if (typeof totalSeconds !== "number" || !Number.isFinite(totalSeconds) || totalSeconds < 0) {
    return "";
  }
  const whole = Math.floor(totalSeconds);
  const days = Math.floor(whole / 86400);
  const hours = Math.floor((whole % 86400) / 3600);
  const minutes = Math.floor((whole % 3600) / 60);
  const seconds = whole % 60;

  const parts = [];
  if (days > 0) {
    parts.push(t("duration.days", { count: formatNumber(days) }));
  }
  if (hours > 0) {
    parts.push(t("duration.hours", { count: formatNumber(hours) }));
  }
  if (minutes > 0 && days === 0) {
    parts.push(t("duration.minutes", { count: formatNumber(minutes) }));
  }
  if (parts.length === 0) {
    parts.push(t("duration.seconds", { count: formatNumber(seconds) }));
  }
  return parts.join(" ");
}

export function formatCountdown(remainingMs) {
  const totalSeconds = Math.max(0, Math.ceil(remainingMs / 1000));
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

export function formatRelativeTime(value, nowMs = Date.now()) {
  const date = parseTimestamp(value);
  if (!date) {
    return "";
  }
  const diffSeconds = Math.round((date.getTime() - nowMs) / 1000);
  const absSeconds = Math.abs(diffSeconds);
  if (absSeconds < 45) {
    return t("advisor.justNow");
  }
  if (typeof Intl.RelativeTimeFormat === "function") {
    const rtf = new Intl.RelativeTimeFormat(intlLocale(), { numeric: "auto", style: "short" });
    if (absSeconds < 3600) {
      return rtf.format(Math.round(diffSeconds / 60), "minute");
    }
    if (absSeconds < 86400) {
      return rtf.format(Math.round(diffSeconds / 3600), "hour");
    }
    if (absSeconds < 86400 * 30) {
      return rtf.format(Math.round(diffSeconds / 86400), "day");
    }
  }
  return formatDate(date);
}
