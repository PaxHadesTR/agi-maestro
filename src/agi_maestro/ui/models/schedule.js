/**
 * Pure schedule model (no DOM): cron parsing, cron building, human-readable
 * descriptions, and local-time next-run calculation.
 *
 * Wire spec shapes (GET /api/v1/schedules):
 * - { kind: "daily", time: "04:00" }
 * - { kind: "weekdays", time: "04:00" }
 * - { kind: "weekly", days: [1], time: "04:00" }  (0 = Sunday .. 6 = Saturday)
 * - { kind: "monthly", day: 1, time: "04:00" }
 * - { kind: "custom", cron?: "..." }
 * - { kind: "off" } (UI-only state for "Not automatically")
 */

export const SCHEDULE_KINDS = Object.freeze([
  "weekly",
  "daily",
  "weekdays",
  "monthly",
  "off",
  "custom",
]);

/** Monday-first display order for weekday toggle buttons (0 = Sunday). */
export const WEEKDAY_DISPLAY_ORDER = Object.freeze([1, 2, 3, 4, 5, 6, 0]);

export const DEFAULT_SCHEDULE_TIME = "04:00";

export const DEFAULT_SCHEDULE_SPEC = Object.freeze({
  kind: "weekly",
  days: Object.freeze([1]),
  time: DEFAULT_SCHEDULE_TIME,
});

const DAY_NAME_MAP = Object.freeze({
  SUN: 0,
  MON: 1,
  TUE: 2,
  WED: 3,
  THU: 4,
  FRI: 5,
  SAT: 6,
});

const DAY_LABEL_KEYS = Object.freeze({
  0: "schedule.day.0",
  1: "schedule.day.1",
  2: "schedule.day.2",
  3: "schedule.day.3",
  4: "schedule.day.4",
  5: "schedule.day.5",
  6: "schedule.day.6",
});

const DAY_SHORT_KEYS = Object.freeze({
  0: "schedule.dayShort.0",
  1: "schedule.dayShort.1",
  2: "schedule.dayShort.2",
  3: "schedule.dayShort.3",
  4: "schedule.dayShort.4",
  5: "schedule.dayShort.5",
  6: "schedule.dayShort.6",
});

export function weekdayLabelKey(day) {
  return DAY_LABEL_KEYS[day] || "schedule.day.1";
}

export function weekdayShortKey(day) {
  return DAY_SHORT_KEYS[day] || "schedule.dayShort.1";
}

/**
 * Parse an "HH:MM" time string into { hour, minute, formatted } or null.
 */
export function parseTimeString(value) {
  if (typeof value !== "string") {
    return null;
  }
  const match = value.trim().match(/^(\d{1,2}):(\d{2})$/);
  if (!match) {
    return null;
  }
  const hour = Number.parseInt(match[1], 10);
  const minute = Number.parseInt(match[2], 10);
  if (!Number.isInteger(hour) || !Number.isInteger(minute)) {
    return null;
  }
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59) {
    return null;
  }
  return {
    hour,
    minute,
    formatted: `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`,
  };
}

function normalizeDays(rawDays) {
  if (!Array.isArray(rawDays)) {
    return [];
  }
  const set = new Set();
  for (const item of rawDays) {
    const num = typeof item === "number" ? item : Number.parseInt(String(item), 10);
    if (Number.isInteger(num) && num >= 0 && num <= 7) {
      set.add(num === 7 ? 0 : num);
    }
  }
  return WEEKDAY_DISPLAY_ORDER.filter((d) => set.has(d));
}

function parseDowToken(token) {
  const clean = token.trim().toUpperCase();
  if (/^\d+$/.test(clean)) {
    const num = Number.parseInt(clean, 10);
    if (num >= 0 && num <= 7) {
      return num === 7 ? 0 : num;
    }
    return null;
  }
  if (Object.prototype.hasOwnProperty.call(DAY_NAME_MAP, clean)) {
    return DAY_NAME_MAP[clean];
  }
  return null;
}

function parseDowField(dowStr) {
  const parts = dowStr.split(",");
  const set = new Set();
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) {
      return null;
    }
    if (trimmed.includes("-")) {
      const bounds = trimmed.split("-");
      if (bounds.length !== 2) {
        return null;
      }
      const start = parseDowToken(bounds[0]);
      const end = parseDowToken(bounds[1]);
      if (start === null || end === null || start > end) {
        return null;
      }
      for (let d = start; d <= end; d += 1) {
        set.add(d);
      }
    } else {
      const val = parseDowToken(trimmed);
      if (val === null) {
        return null;
      }
      set.add(val);
    }
  }
  if (set.size === 0) {
    return null;
  }
  return WEEKDAY_DISPLAY_ORDER.filter((d) => set.has(d));
}

/**
 * Parse a 5-field cron expression into a structured schedule spec.
 * Returns { kind: "custom", cron } for expressions outside the simple forms.
 */
export function parseCron(cron) {
  const raw = typeof cron === "string" ? cron.trim() : "";
  if (!raw) {
    return { kind: "custom", cron: "" };
  }
  const fields = raw.split(/\s+/);
  if (fields.length !== 5) {
    return { kind: "custom", cron: raw };
  }
  const [minStr, hourStr, domStr, monthStr, dowStr] = fields;
  if (!/^\d+$/.test(minStr) || !/^\d+$/.test(hourStr) || monthStr !== "*") {
    return { kind: "custom", cron: raw };
  }
  const minute = Number.parseInt(minStr, 10);
  const hour = Number.parseInt(hourStr, 10);
  if (minute < 0 || minute > 59 || hour < 0 || hour > 23) {
    return { kind: "custom", cron: raw };
  }
  const time = `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`;

  if (domStr === "*" && dowStr === "*") {
    return { kind: "daily", time };
  }

  if (domStr === "*" && dowStr !== "*") {
    const days = parseDowField(dowStr);
    if (!days) {
      return { kind: "custom", cron: raw };
    }
    if (days.length === 7) {
      return { kind: "daily", time };
    }
    if (
      days.length === 5 &&
      days[0] === 1 &&
      days[1] === 2 &&
      days[2] === 3 &&
      days[3] === 4 &&
      days[4] === 5
    ) {
      return { kind: "weekdays", time };
    }
    return { kind: "weekly", days, time };
  }

  if (dowStr === "*" && /^\d+$/.test(domStr)) {
    const day = Number.parseInt(domStr, 10);
    if (day >= 1 && day <= 31) {
      return { kind: "monthly", day, time };
    }
  }

  return { kind: "custom", cron: raw };
}

/**
 * Normalize a server-supplied spec object, falling back to parseCron(cron)
 * when the server omits `spec` (defensive against older Engines).
 */
export function normalizeScheduleSpec(rawSpec, cron = "") {
  const cleanCron = typeof cron === "string" ? cron.trim() : "";
  if (rawSpec && typeof rawSpec === "object" && !Array.isArray(rawSpec)) {
    const kind = typeof rawSpec.kind === "string" ? rawSpec.kind.trim().toLowerCase() : "";
    if (kind === "off") {
      return { kind: "off" };
    }
    if (kind === "daily") {
      const parsedTime = parseTimeString(rawSpec.time);
      if (parsedTime) {
        return { kind: "daily", time: parsedTime.formatted };
      }
    }
    if (kind === "weekdays") {
      const parsedTime = parseTimeString(rawSpec.time);
      if (parsedTime) {
        return { kind: "weekdays", time: parsedTime.formatted };
      }
    }
    if (kind === "weekly") {
      const parsedTime = parseTimeString(rawSpec.time);
      const days = normalizeDays(rawSpec.days);
      if (parsedTime && days.length > 0) {
        return { kind: "weekly", days, time: parsedTime.formatted };
      }
    }
    if (kind === "monthly") {
      const parsedTime = parseTimeString(rawSpec.time);
      const day = Number.parseInt(String(rawSpec.day), 10);
      if (parsedTime && Number.isInteger(day) && day >= 1 && day <= 31) {
        return { kind: "monthly", day, time: parsedTime.formatted };
      }
    }
    if (kind === "custom") {
      return {
        kind: "custom",
        cron: typeof rawSpec.cron === "string" && rawSpec.cron.trim() ? rawSpec.cron.trim() : cleanCron,
      };
    }
  }
  return cleanCron ? parseCron(cleanCron) : { kind: "weekly", days: [1], time: DEFAULT_SCHEDULE_TIME };
}

/**
 * Build a 5-field cron expression from a schedule spec.
 * Returns null for kind === "off" or invalid inputs.
 */
export function buildCron(spec) {
  if (!spec || typeof spec !== "object") {
    return null;
  }
  const kind = String(spec.kind || "").toLowerCase();
  if (kind === "off") {
    return null;
  }
  if (kind === "custom") {
    const raw = typeof spec.cron === "string" ? spec.cron.trim() : "";
    return raw || null;
  }
  const parsedTime = parseTimeString(spec.time || DEFAULT_SCHEDULE_TIME);
  if (!parsedTime) {
    return null;
  }
  const { hour, minute } = parsedTime;
  if (kind === "daily") {
    return `${minute} ${hour} * * *`;
  }
  if (kind === "weekdays") {
    return `${minute} ${hour} * * 1-5`;
  }
  if (kind === "weekly") {
    const days = normalizeDays(spec.days);
    if (days.length === 0) {
      return null;
    }
    const sorted = [...days].sort((a, b) => a - b);
    return `${minute} ${hour} * * ${sorted.join(",")}`;
  }
  if (kind === "monthly") {
    const day = Number.parseInt(String(spec.day), 10);
    if (!Number.isInteger(day) || day < 1 || day > 31) {
      return null;
    }
    return `${minute} ${hour} ${day} * *`;
  }
  return null;
}

/**
 * Produce a plain-language sentence describing the schedule using the
 * caller's translation function `t(key, params)`.
 *
 * Uses suffix-free Turkish phrasing ("Her Pazartesi · 04:00") so every time
 * reads naturally without Turkish vowel-harmony suffix errors.
 */
export function describeSchedule(spec, t, _lang = "tr") {
  const translate = typeof t === "function" ? t : (key) => key;
  if (!spec || typeof spec !== "object") {
    return translate("schedule.descOff");
  }
  const kind = String(spec.kind || "").toLowerCase();
  if (kind === "off") {
    return translate("schedule.descOff");
  }
  if (kind === "daily") {
    const time = (parseTimeString(spec.time) || { formatted: DEFAULT_SCHEDULE_TIME }).formatted;
    return translate("schedule.descDaily", { time });
  }
  if (kind === "weekdays") {
    const time = (parseTimeString(spec.time) || { formatted: DEFAULT_SCHEDULE_TIME }).formatted;
    return translate("schedule.descWeekdays", { time });
  }
  if (kind === "weekly") {
    const time = (parseTimeString(spec.time) || { formatted: DEFAULT_SCHEDULE_TIME }).formatted;
    const days = normalizeDays(spec.days);
    if (days.length === 0) {
      return translate("schedule.descOff");
    }
    const dayNames = days.map((d) => translate(weekdayLabelKey(d))).join(", ");
    return translate("schedule.descWeekly", { days: dayNames, time });
  }
  if (kind === "monthly") {
    const time = (parseTimeString(spec.time) || { formatted: DEFAULT_SCHEDULE_TIME }).formatted;
    const day = Number.parseInt(String(spec.day), 10);
    const safeDay = Number.isInteger(day) && day >= 1 && day <= 31 ? day : 1;
    return translate("schedule.descMonthly", { day: String(safeDay), time });
  }
  const rawCron = typeof spec.cron === "string" ? spec.cron.trim() : "";
  if (rawCron) {
    return translate("schedule.descCustomWithCron", { cron: rawCron });
  }
  return translate("schedule.descCustom");
}

/**
 * Compute the next local Date strictly after `now` for a structured schedule spec.
 * Returns null for "off", "custom", or invalid specs.
 */
export function nextRun(spec, now = new Date()) {
  if (!spec || typeof spec !== "object") {
    return null;
  }
  const base = now instanceof Date ? now : new Date(now);
  if (Number.isNaN(base.getTime())) {
    return null;
  }
  const kind = String(spec.kind || "").toLowerCase();
  if (kind === "off" || kind === "custom") {
    return null;
  }
  const parsedTime = parseTimeString(spec.time || DEFAULT_SCHEDULE_TIME);
  if (!parsedTime) {
    return null;
  }
  const { hour, minute } = parsedTime;
  const baseMs = base.getTime();
  const year = base.getFullYear();
  const month = base.getMonth();
  const date = base.getDate();

  if (kind === "daily") {
    for (let offset = 0; offset <= 2; offset += 1) {
      const candidate = new Date(year, month, date + offset, hour, minute, 0, 0);
      if (candidate.getTime() > baseMs) {
        return candidate;
      }
    }
    return null;
  }

  if (kind === "weekdays") {
    for (let offset = 0; offset <= 8; offset += 1) {
      const candidate = new Date(year, month, date + offset, hour, minute, 0, 0);
      const dow = candidate.getDay();
      if (dow >= 1 && dow <= 5 && candidate.getTime() > baseMs) {
        return candidate;
      }
    }
    return null;
  }

  if (kind === "weekly") {
    const days = normalizeDays(spec.days);
    if (days.length === 0) {
      return null;
    }
    const daySet = new Set(days);
    for (let offset = 0; offset <= 8; offset += 1) {
      const candidate = new Date(year, month, date + offset, hour, minute, 0, 0);
      if (daySet.has(candidate.getDay()) && candidate.getTime() > baseMs) {
        return candidate;
      }
    }
    return null;
  }

  if (kind === "monthly") {
    const targetDay = Number.parseInt(String(spec.day), 10);
    if (!Number.isInteger(targetDay) || targetDay < 1 || targetDay > 31) {
      return null;
    }
    // Search up to 48 months to handle day 29/30/31 across leap years.
    for (let monthOffset = 0; monthOffset <= 48; monthOffset += 1) {
      const candidate = new Date(year, month + monthOffset, targetDay, hour, minute, 0, 0);
      if (candidate.getDate() === targetDay && candidate.getTime() > baseMs) {
        return candidate;
      }
    }
    return null;
  }

  return null;
}

/**
 * Format a next-run Date in a readable local form including weekday, date, and HH:MM.
 */
export function formatNextRun(date, lang = "tr") {
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) {
    return "";
  }
  const locale = lang === "en" ? "en-GB" : "tr-TR";
  try {
    return new Intl.DateTimeFormat(locale, {
      weekday: "long",
      day: "numeric",
      month: "long",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(date);
  } catch {
    return date.toLocaleString();
  }
}

/**
 * Human-readable display name for a schedule row, giving the global schedules
 * (maintenance, model sync) clear names instead of raw IDs.
 */
export function scheduleDisplayName(schedule, t) {
  const translate = typeof t === "function" ? t : (key) => key;
  if (!schedule || typeof schedule !== "object") {
    return "";
  }
  const kind = String(schedule.kind || "").toLowerCase();
  const id = String(schedule.scheduleId || "").toLowerCase();
  if (kind === "maintenance" || id === "maintenance") {
    return translate("jobs.scheduleNameMaintenance");
  }
  if (kind === "model_sync" || id === "model_sync" || id === "models_sync") {
    return translate("jobs.scheduleNameModelSync");
  }
  if (kind === "audit" || id.startsWith("audit:")) {
    if (schedule.projectKey) {
      return translate("jobs.scheduleNameAuditProject", { project: schedule.projectKey });
    }
    return translate("jobs.scheduleNameAudit");
  }
  return schedule.scheduleId || schedule.kind || "";
}
