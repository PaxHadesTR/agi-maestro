/**
 * Reusable schedule picker control (docs/gui-design.md).
 *
 * Used everywhere an audit or maintenance schedule is chosen: Add project
 * dialog and Change schedule dialog. Shows only the inputs needed for the
 * selected frequency and renders a live plain-language sentence plus local
 * next-run time underneath.
 */

import { field } from "./field.js";
import { getLocale, t } from "../i18n.js";
import {
  DEFAULT_SCHEDULE_SPEC,
  DEFAULT_SCHEDULE_TIME,
  WEEKDAY_DISPLAY_ORDER,
  buildCron,
  describeSchedule,
  formatNextRun,
  nextRun,
  normalizeScheduleSpec,
  parseTimeString,
  weekdayLabelKey,
  weekdayShortKey,
} from "../models/schedule.js";

let nextPickerId = 1;

/**
 * Create a schedule picker DOM control.
 *
 * @param {{
 *   idPrefix?: string,
 *   initialSpec?: object|null,
 *   initialCron?: string,
 *   initialEnabled?: boolean,
 *   allowOff?: boolean,
 *   customPreviewNode?: HTMLElement|null,
 *   onChange?: (value: {kind: string, enabled: boolean, spec: object, cron: string|null, valid: boolean, error: string|null}) => void,
 *   onCustomCronInput?: (cron: string) => void,
 * }} [options]
 */
export function schedulePicker(options = {}) {
  const prefix = options.idPrefix || `agm-schedule-picker-${nextPickerId++}`;
  const allowOff = options.allowOff !== false;
  const initialEnabled = options.initialEnabled !== false;
  const normalized = normalizeScheduleSpec(
    options.initialSpec || null,
    typeof options.initialCron === "string" ? options.initialCron : ""
  );

  const state = {
    kind: !initialEnabled && allowOff ? "off" : normalized.kind || DEFAULT_SCHEDULE_SPEC.kind,
    days:
      normalized.kind === "weekly" && Array.isArray(normalized.days) && normalized.days.length > 0
        ? [...normalized.days]
        : [1],
    day:
      normalized.kind === "monthly" && Number.isInteger(normalized.day)
        ? normalized.day
        : 1,
    time:
      (normalized.time && parseTimeString(normalized.time)?.formatted) || DEFAULT_SCHEDULE_TIME,
    customCron:
      normalized.kind === "custom"
        ? normalized.cron || ""
        : (typeof options.initialCron === "string" && options.initialCron.trim()) ||
          buildCron(normalized) ||
          "0 4 * * 1",
  };

  const root = document.createElement("div");
  root.className = "agm-schedule-picker";

  // 1. Frequency select ("How often")
  const freqSelect = document.createElement("select");
  freqSelect.className = "agm-input agm-select";
  const freqOptions = [
    { value: "weekly", label: t("schedule.freqWeekly") },
    { value: "daily", label: t("schedule.freqDaily") },
    { value: "weekdays", label: t("schedule.freqWeekdays") },
    { value: "monthly", label: t("schedule.freqMonthly") },
  ];
  if (allowOff) {
    freqOptions.push({ value: "off", label: t("schedule.freqOff") });
  }
  freqOptions.push({ value: "custom", label: t("schedule.freqCustom") });

  for (const opt of freqOptions) {
    const optEl = document.createElement("option");
    optEl.value = opt.value;
    optEl.textContent = opt.label;
    freqSelect.appendChild(optEl);
  }
  freqSelect.value = state.kind;

  const freqField = field(t("schedule.frequencyLabel"), freqSelect, {
    id: `${prefix}-freq`,
  });
  root.appendChild(freqField);

  // 2. Weekday toggle buttons (weekly only)
  const daysWrap = document.createElement("div");
  daysWrap.className = "agm-field agm-schedule-days-wrap";
  const daysLabel = document.createElement("span");
  daysLabel.className = "agm-field-label";
  daysLabel.id = `${prefix}-days-label`;
  daysLabel.textContent = t("schedule.daysLabel");
  daysWrap.appendChild(daysLabel);

  const daysGroup = document.createElement("div");
  daysGroup.className = "agm-day-buttons";
  daysGroup.setAttribute("role", "group");
  daysGroup.setAttribute("aria-labelledby", `${prefix}-days-label`);

  const dayButtons = new Map();
  for (const dayNum of WEEKDAY_DISPLAY_ORDER) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "agm-day-btn";
    btn.textContent = t(weekdayShortKey(dayNum));
    btn.setAttribute("aria-label", t(weekdayLabelKey(dayNum)));
    btn.setAttribute("aria-pressed", state.days.includes(dayNum) ? "true" : "false");
    btn.addEventListener("click", () => {
      const active = state.days.includes(dayNum);
      if (active) {
        if (state.days.length <= 1) {
          // At least one day must stay selected.
          return;
        }
        state.days = state.days.filter((d) => d !== dayNum);
      } else {
        state.days = WEEKDAY_DISPLAY_ORDER.filter(
          (d) => d === dayNum || state.days.includes(d)
        );
      }
      syncDayButtons();
      syncSummary();
      emitChange();
    });
    daysGroup.appendChild(btn);
    dayButtons.set(dayNum, btn);
  }
  daysWrap.appendChild(daysGroup);
  root.appendChild(daysWrap);

  // 3. Day of month (monthly only)
  const domInput = document.createElement("input");
  domInput.type = "number";
  domInput.className = "agm-input agm-mono";
  domInput.min = "1";
  domInput.max = "31";
  domInput.step = "1";
  domInput.value = String(state.day);
  const domField = field(t("schedule.dayOfMonthLabel"), domInput, {
    id: `${prefix}-dom`,
    help: t("schedule.dayOfMonthHelp"),
  });

  // 4. Time input (daily, weekdays, weekly, monthly)
  const timeInput = document.createElement("input");
  timeInput.type = "time";
  timeInput.className = "agm-input agm-mono";
  timeInput.value = state.time;
  const timeField = field(t("schedule.timeLabel"), timeInput, {
    id: `${prefix}-time`,
  });

  const detailRow = document.createElement("div");
  detailRow.className = "agm-schedule-detail-row";
  detailRow.appendChild(domField);
  detailRow.appendChild(timeField);
  root.appendChild(detailRow);

  // 5. Custom cron input (custom only)
  const customWrap = document.createElement("div");
  customWrap.className = "agm-schedule-custom-wrap";
  const customCronInput = document.createElement("input");
  customCronInput.type = "text";
  customCronInput.className = "agm-input agm-mono";
  customCronInput.autocomplete = "off";
  customCronInput.spellcheck = false;
  customCronInput.placeholder = "0 4 * * 1";
  customCronInput.value = state.customCron;
  const customCronField = field(t("schedule.customCronLabel"), customCronInput, {
    id: `${prefix}-cron`,
    help: t("schedule.customCronHelp"),
  });
  customWrap.appendChild(customCronField);
  if (options.customPreviewNode instanceof Node) {
    customWrap.appendChild(options.customPreviewNode);
  }
  root.appendChild(customWrap);

  // 6. Live plain-language summary + next run
  const summaryBox = document.createElement("div");
  summaryBox.className = "agm-schedule-summary";
  summaryBox.setAttribute("aria-live", "polite");

  const summarySentence = document.createElement("div");
  summarySentence.className = "agm-schedule-sentence";
  const summaryNext = document.createElement("div");
  summaryNext.className = "agm-schedule-next";
  summaryBox.appendChild(summarySentence);
  summaryBox.appendChild(summaryNext);
  root.appendChild(summaryBox);

  function buildCurrentSpec() {
    if (state.kind === "off") {
      return { kind: "off" };
    }
    if (state.kind === "daily") {
      return { kind: "daily", time: state.time };
    }
    if (state.kind === "weekdays") {
      return { kind: "weekdays", time: state.time };
    }
    if (state.kind === "weekly") {
      return { kind: "weekly", days: [...state.days], time: state.time };
    }
    if (state.kind === "monthly") {
      return { kind: "monthly", day: state.day, time: state.time };
    }
    return { kind: "custom", cron: (state.customCron || "").trim() };
  }

  function getValue() {
    const spec = buildCurrentSpec();
    if (state.kind === "off") {
      return {
        kind: "off",
        enabled: false,
        spec,
        cron: null,
        valid: true,
        error: null,
      };
    }
    if (state.kind === "monthly") {
      const parsed = Number.parseInt(String(domInput.value || ""), 10);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 31) {
        return {
          kind: "monthly",
          enabled: true,
          spec,
          cron: null,
          valid: false,
          error: t("schedule.errorDayOfMonth"),
        };
      }
    }
    if (state.kind !== "custom" && !parseTimeString(timeInput.value || "")) {
      return {
        kind: state.kind,
        enabled: true,
        spec,
        cron: null,
        valid: false,
        error: t("schedule.errorTime"),
      };
    }
    const cron = buildCron(spec);
    if (!cron) {
      return {
        kind: state.kind,
        enabled: true,
        spec,
        cron: null,
        valid: false,
        error: state.kind === "custom" ? t("jobs.editCronRequired") : t("schedule.errorInvalid"),
      };
    }
    return {
      kind: state.kind,
      enabled: true,
      spec,
      cron,
      valid: true,
      error: null,
    };
  }

  function syncDayButtons() {
    for (const [dayNum, btn] of dayButtons.entries()) {
      const active = state.days.includes(dayNum);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
      btn.classList.toggle("agm-day-btn--active", active);
    }
  }

  function syncVisibility() {
    const showDays = state.kind === "weekly";
    const showDom = state.kind === "monthly";
    const showTime =
      state.kind === "daily" ||
      state.kind === "weekdays" ||
      state.kind === "weekly" ||
      state.kind === "monthly";
    const showCustom = state.kind === "custom";

    daysWrap.classList.toggle("agm-hidden", !showDays);
    domField.classList.toggle("agm-hidden", !showDom);
    timeField.classList.toggle("agm-hidden", !showTime);
    detailRow.classList.toggle("agm-hidden", !showDom && !showTime);
    customWrap.classList.toggle("agm-hidden", !showCustom);
  }

  function syncSummary() {
    const lang = getLocale();
    const spec = buildCurrentSpec();
    summarySentence.textContent = describeSchedule(spec, t, lang);
    const next = nextRun(spec, new Date());
    if (next) {
      summaryNext.textContent = t("schedule.nextRunLine", { time: formatNextRun(next, lang) });
      summaryNext.classList.remove("agm-hidden");
    } else {
      summaryNext.textContent = "";
      summaryNext.classList.add("agm-hidden");
    }
  }

  function emitChange() {
    if (typeof options.onChange === "function") {
      options.onChange(getValue());
    }
  }

  freqSelect.addEventListener("change", () => {
    const prevKind = state.kind;
    if (prevKind !== "custom" && prevKind !== "off") {
      const generated = buildCron(buildCurrentSpec());
      if (generated) {
        state.customCron = generated;
        customCronInput.value = generated;
      }
    }
    state.kind = freqSelect.value;
    domField.clearError();
    timeField.clearError();
    customCronField.clearError();
    syncVisibility();
    syncSummary();
    emitChange();
    if (state.kind === "custom" && typeof options.onCustomCronInput === "function") {
      options.onCustomCronInput(customCronInput.value);
    }
  });

  domInput.addEventListener("input", () => {
    domField.clearError();
    const parsed = Number.parseInt(domInput.value, 10);
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 31) {
      state.day = parsed;
    }
    syncSummary();
    emitChange();
  });

  timeInput.addEventListener("input", () => {
    timeField.clearError();
    const parsed = parseTimeString(timeInput.value);
    if (parsed) {
      state.time = parsed.formatted;
    }
    syncSummary();
    emitChange();
  });

  customCronInput.addEventListener("input", () => {
    customCronField.clearError();
    state.customCron = customCronInput.value;
    syncSummary();
    emitChange();
    if (typeof options.onCustomCronInput === "function") {
      options.onCustomCronInput(customCronInput.value);
    }
  });

  syncDayButtons();
  syncVisibility();
  syncSummary();

  root.getValue = getValue;
  root.getCronInput = () => customCronInput;
  root.setError = (message) => {
    if (state.kind === "custom") {
      customCronField.setError(message);
      customCronInput.focus();
    } else if (state.kind === "monthly") {
      domField.setError(message);
      domInput.focus();
    } else if (state.kind !== "off") {
      timeField.setError(message);
      timeInput.focus();
    } else {
      freqField.setError(message);
      freqSelect.focus();
    }
  };
  root.clearError = () => {
    freqField.clearError();
    domField.clearError();
    timeField.clearError();
    customCronField.clearError();
  };
  root.focusFirst = () => {
    if (state.kind === "custom") {
      customCronInput.focus();
      customCronInput.select();
    } else {
      freqSelect.focus();
    }
  };

  return root;
}
