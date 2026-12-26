/**
 * Settings screen (/ui/settings) (docs/gui-design.md, ADR 0018, ADR 0019 §2.3).
 *
 * Displays:
 * - Top critical-decision notice explaining that configuration changes require
 *   the GUI password (secrets live outside config.toml and are never shown).
 * - Browser-local GUI preferences (language, advisor panel default, theme).
 * - Session and elevation controls (open elevation window, sign out everywhere).
 * - Advisor configuration card (backend/model selects from agents/models +
 *   weekly report toggle -> advisor.set).
 * - Global APPLY auto-approval policy card (-> apply_policy.set / remove).
 * - Full config.toml editor from GET /api/v1/settings: search box filtering by
 *   label/key/description, sticky left index of groups, and one collapsible
 *   section per group:
 *   - keys groups: inline editors driven by type (integer/number with bounds,
 *     boolean toggle, choice select, string, string_list chips, path/url text
 *     with critical warning note) -> config.set / config.reset.
 *   - list groups: table of items with add/edit in a side sheet generated from
 *     item_schema and remove -> config.set_table.
 *   - map groups: one card per entry with the same generated form plus add
 *     (side sheet) and remove -> config.set_table.
 * - Notifications: the webhook named by its scheme and host only, with "Webhook'u ayarla"
 *   (a form whose address is a password field, cleared before the preview) and
 *   "Kaldır" -> notify.webhook_set / notify.webhook_remove (ADR 0019 §2.4).
 */

import {
  ApiError,
  elevateSession,
  getAdvisorState,
  getAgents,
  getApplyPolicy,
  getMcpClients,
  getNotificationsWebhook,
  getModels,
  getSettings,
  getStatus,
  onElevationChange,
  refreshElevationState,
  setElevatedUntil,
} from "../api.js";
import { renderApplyPolicyCard } from "../components/apply-policy-card.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { chipsInput } from "../components/chips-input.js";
import { openDecisionDialog } from "../components/decision-dialog.js";
import { dialog } from "../components/dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { field } from "../components/field.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { closePathInputs, pathInput as pathWithBrowse } from "../components/path-input.js";
import { sideSheet } from "../components/side-sheet.js";
import { skeleton } from "../components/skeleton.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import {
  formatCountdown,
  formatDateTime,
  formatNumber,
  formatTime,
  getLocale,
  hasTranslation,
  parseTimestamp,
  setLocale,
  t,
} from "../i18n.js";
import {
  cardExpiryLabelKey,
  isActingPermissionMode,
  mapAdvisorPermissionSettings,
  mapAdvisorState,
  permissionModeLabelKey,
  permissionModeWarningKey,
} from "../models/advisor.js";
import { mapApplyPolicyDocument } from "../models/apply-policy.js";
import {
  DECISION_FAMILIES,
  buildAdvisorSetPayload,
  buildConfigResetPayload,
  buildConfigSetPayload,
  buildConfigSetTablePayload,
  buildEmbeddingsProviderRemovePayload,
  buildEmbeddingsProviderSetPayload,
  buildEmbeddingsSetPayload,
  buildGuiLogoutAllPayload,
  buildMcpRegisterPayload,
  buildMcpRevokePayload,
  buildNotifyWebhookRemovePayload,
  buildNotifyWebhookSetPayload,
} from "../models/decisions.js";
import {
  DEFAULT_WEBHOOK_FORMAT,
  EMBEDDING_DAILY_LIMIT_MAX,
  EMBEDDING_DAILY_LIMIT_MIN,
  EMBEDDING_PRESETS,
  EMBEDDING_PRESET_ACCOUNT,
  EMBEDDING_PRESET_CUSTOM,
  EMBEDDING_PROVIDERS,
  SUPPORTED_MCP_CLIENTS,
  WEBHOOK_FORMATS,
  mapEmbeddingsDocument,
  mapEmbeddingsRemote,
  mapMcpClientsDocument,
  mapNotificationsDocument,
  webhookHasUserinfo,
  webhookOrigin,
} from "../models/integrations.js";
import { mapAgentsDocument, mapModelsDocument } from "../models/models.js";
import {
  SETTINGS_APPLIES,
  SETTING_GROUP_KINDS,
  SETTING_TYPES,
  extractSettingValue,
  fieldDescriptionCatalogKeys,
  filterSettingsGroups,
  isPathOrUrlType,
  mapSettingsDocument,
  parseSchemaFieldValue,
  parseSettingEditorValue,
  settingAppliesCatalogKey,
  settingDescriptionCatalogKey,
  settingGroupLabelKey,
  settingLabelCatalogKey,
  valuesDiffer,
} from "../models/settings.js";
import { formatSettingValueWithUnit } from "../models/upkeep.js";

const ADVISOR_OPEN_KEY = "agm.advisor.open";
const THEME_STORAGE_KEY = "agm.theme";

function readAdvisorPreference() {
  try {
    const stored = window.localStorage.getItem(ADVISOR_OPEN_KEY);
    if (stored === "true") {
      return "open";
    }
    if (stored === "false") {
      return "collapsed";
    }
  } catch {
    // Ignore blocked storage.
  }
  return "auto";
}

function writeAdvisorPreference(mode) {
  try {
    if (mode === "open") {
      window.localStorage.setItem(ADVISOR_OPEN_KEY, "true");
    } else if (mode === "collapsed") {
      window.localStorage.setItem(ADVISOR_OPEN_KEY, "false");
    } else {
      window.localStorage.removeItem(ADVISOR_OPEN_KEY);
    }
  } catch {
    // Ignore blocked storage.
  }
}

function readThemePreference() {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (stored === "light" || stored === "dark") {
      return stored;
    }
  } catch {
    // Ignore blocked storage.
  }
  return "system";
}

function writeThemePreference(theme) {
  try {
    if (theme === "light" || theme === "dark") {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } else {
      window.localStorage.removeItem(THEME_STORAGE_KEY);
    }
  } catch {
    // Ignore blocked storage.
  }
  if (theme === "light" || theme === "dark") {
    document.documentElement.dataset.theme = theme;
  } else {
    delete document.documentElement.dataset.theme;
  }
}

function segmentedControl(ariaLabel, options, activeValue, onSelect) {
  const group = document.createElement("div");
  group.className = "agm-segmented";
  group.setAttribute("role", "group");
  group.setAttribute("aria-label", ariaLabel);

  const buttons = new Map();

  function sync(current) {
    for (const [val, btn] of buttons.entries()) {
      btn.setAttribute("aria-pressed", val === current ? "true" : "false");
    }
  }

  for (const opt of options) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "agm-segmented-btn";
    btn.textContent = opt.label;
    btn.setAttribute("aria-pressed", opt.value === activeValue ? "true" : "false");
    btn.addEventListener("click", () => {
      sync(opt.value);
      onSelect(opt.value);
    });
    buttons.set(opt.value, btn);
    group.appendChild(btn);
  }

  return group;
}

function groupHeadingLabel(group) {
  const tableId = typeof group === "string" ? group : group && group.table ? group.table : "";
  const catalogKey = settingGroupLabelKey(tableId);
  if (catalogKey && hasTranslation(catalogKey)) {
    return t(catalogKey);
  }
  if (group && typeof group === "object" && group.label) {
    return group.label;
  }
  return tableId;
}

function settingHumanLabel(dottedKey) {
  const catalogKey = settingLabelCatalogKey(dottedKey);
  return hasTranslation(catalogKey) ? t(catalogKey) : dottedKey;
}

function settingAppliesLabel(applies) {
  if (!applies) {
    return "";
  }
  const catalogKey = settingAppliesCatalogKey(applies);
  if (catalogKey && hasTranslation(catalogKey)) {
    return t(catalogKey);
  }
  return String(applies);
}

/**
 * One setting's description in the owner's language: the server sends the English sentence, and the catalog key
 * `settings.desc.<dotted key>` is what the screen says instead when it has one (ADR 0018).
 */
function settingDescription(row) {
  if (!row) {
    return "";
  }
  const catalogKey = settingDescriptionCatalogKey(row.key);
  if (catalogKey && hasTranslation(catalogKey)) {
    return t(catalogKey);
  }
  return row.description || "";
}

/**
 * One schema field's description in the owner's language, from the keys `fieldDescriptionCatalogKeys` names: the
 * field's own key first, then the key of its type for a schema the registry generates.
 */
function fieldDescription(table, spec) {
  for (const catalogKey of fieldDescriptionCatalogKeys(table, spec)) {
    if (hasTranslation(catalogKey)) {
      return t(catalogKey);
    }
  }
  return (spec && spec.description) || "";
}

function formatEditorError(result) {
  if (!result || !result.errorKey) {
    return t("settings.errorInvalidValue");
  }
  if (result.params && typeof result.params === "object") {
    const formatted = {};
    for (const [k, v] of Object.entries(result.params)) {
      formatted[k] = typeof v === "number" ? formatNumber(v) : String(v);
    }
    return t(result.errorKey, formatted);
  }
  return t(result.errorKey);
}

/** A choice as the owner reads it; the option keeps the raw value, which is what gets saved. */
function settingChoiceLabel(settingKey, choice) {
  const catalogKey = `settings.choice.${settingKey}.${choice}`;
  return hasTranslation(catalogKey) ? t(catalogKey) : String(choice);
}

/** A table setting's field name in words, or the raw name for a field the catalog does not know. */
function settingFieldLabel(table, name) {
  const catalogKey = `settings.fieldLabel.${table}.${name}`;
  return hasTranslation(catalogKey) ? t(catalogKey) : name;
}

export function formatSettingValue(value, type, keyOrField) {
  if (type === SETTING_TYPES.BOOLEAN || typeof value === "boolean") {
    return value ? t("common.yes") : t("common.no");
  }
  if (Array.isArray(value)) {
    return value.length > 0 ? value.join(", ") : t("common.none");
  }
  if (typeof value === "number") {
    // Seconds and timeouts carry their unit; any other number is formatted as before.
    return formatSettingValueWithUnit(keyOrField, value, { translate: t, formatNumber });
  }
  if (value === null || value === undefined || value === "") {
    return t("common.none");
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

function sourceBadge(source, reason) {
  switch (String(source || "").toLowerCase()) {
    case "config":
      return badge(t("settings.sourceConfig"), { tone: "accent", icon: "settings" });
    case "project":
      return badge(t("settings.sourceProject"), { tone: "info", icon: "folder" });
    // A value the program chose for itself: the badge says so, and its title carries the reason it recorded
    // (ADR 0025 §2). The row also shows the reason in words, because a tooltip is not a reason a reader finds.
    case "learned": {
      const learnedBadge = badge(t("settings.sourceLearned"), { tone: "warning", icon: "cpu" });
      if (reason) {
        learnedBadge.title = reason;
      }
      return learnedBadge;
    }
    default:
      return badge(t("settings.sourceDefault"), { tone: "neutral", icon: "info-circle" });
  }
}

function formatBoundsOrChoices(row) {
  if (row.choices && row.choices.length > 0) {
    return row.choices.join(", ");
  }
  if (row.minimum !== null && row.maximum !== null) {
    return `${formatNumber(row.minimum)} – ${formatNumber(row.maximum)}`;
  }
  if (row.minimum !== null) {
    return `≥ ${formatNumber(row.minimum)}`;
  }
  if (row.maximum !== null) {
    return `≤ ${formatNumber(row.maximum)}`;
  }
  if (row.type === SETTING_TYPES.BOOLEAN) {
    return `${t("common.yes")} / ${t("common.no")}`;
  }
  if (row.type === SETTING_TYPES.STRING_LIST) {
    return t("settings.typeList");
  }
  if (row.type === SETTING_TYPES.PATH) {
    return t("settings.typePath");
  }
  if (row.type === SETTING_TYPES.URL) {
    return t("settings.typeUrl");
  }
  return "—";
}

function buildPathUrlCriticalNote() {
  const note = document.createElement("div");
  note.className = "agm-setting-path-url-note";
  note.appendChild(icon("alert-triangle", { size: 14 }));
  const span = document.createElement("span");
  span.textContent = t("settings.pathUrlCriticalNote");
  note.appendChild(span);
  return note;
}

function buildInlineSwitch(id, labelText, helpText, checked, onChange) {
  const toggleWrap = document.createElement("div");
  toggleWrap.className = "agm-toggle-field agm-toggle-field--inline";

  const info = document.createElement("div");
  info.className = "agm-toggle-info";
  const lbl = document.createElement("label");
  lbl.className = "agm-field-label";
  lbl.htmlFor = id;
  lbl.textContent = labelText;
  info.appendChild(lbl);
  if (helpText) {
    const help = document.createElement("div");
    help.className = "agm-field-help";
    help.textContent = helpText;
    info.appendChild(help);
  }

  const switchLabel = document.createElement("label");
  switchLabel.className = "agm-toggle";
  switchLabel.htmlFor = id;

  const checkbox = document.createElement("input");
  checkbox.id = id;
  checkbox.type = "checkbox";
  checkbox.className = "agm-toggle-input";
  checkbox.setAttribute("role", "switch");
  checkbox.checked = Boolean(checked);

  const track = document.createElement("span");
  track.className = "agm-toggle-track";
  track.setAttribute("aria-hidden", "true");
  const thumb = document.createElement("span");
  thumb.className = "agm-toggle-thumb";
  track.appendChild(thumb);

  const stateText = document.createElement("span");
  stateText.className = "agm-toggle-state";
  stateText.textContent = checkbox.checked ? t("common.yes") : t("common.no");

  checkbox.addEventListener("change", () => {
    stateText.textContent = checkbox.checked ? t("common.yes") : t("common.no");
    if (typeof onChange === "function") {
      onChange(checkbox.checked);
    }
  });

  switchLabel.appendChild(checkbox);
  switchLabel.appendChild(track);
  switchLabel.appendChild(stateText);
  toggleWrap.appendChild(info);
  toggleWrap.appendChild(switchLabel);
  return { wrap: toggleWrap, checkbox };
}

export function renderSettingInlineEditor(row, { onSave, onReset, onCancel }) {
  const form = document.createElement("form");
  form.className = "agm-setting-editor";
  form.noValidate = true;

  const editorId = `agm-setting-edit-${row.key.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
  const humanLabel = settingHumanLabel(row.key);
  const appliesText = settingAppliesLabel(row.applies);
  const boundsText = formatBoundsOrChoices(row);
  const helpParts = [];
  const descriptionText = settingDescription(row);
  if (descriptionText) {
    helpParts.push(descriptionText);
  }
  if (boundsText && boundsText !== "—") {
    helpParts.push(`${t("settings.colBounds")}: ${boundsText}`);
  }
  helpParts.push(`${t("settings.colDefault")}: ${formatSettingValue(row.defaultValue, row.type, row.key)}`);
  const helpText = helpParts.join(" · ");

  let getRawValue = () => "";
  let focusTarget = null;
  let errorHost = null;
  let inlineErrorEl = null;

  const controlSlot = document.createElement("div");
  controlSlot.className = "agm-setting-editor-control";

  if (row.type === SETTING_TYPES.CHOICE || (row.choices && row.choices.length > 0)) {
    const select = document.createElement("select");
    select.className = "agm-input";
    const options = [...row.choices];
    const currentStr = row.value !== null && row.value !== undefined ? String(row.value) : "";
    if (currentStr && !options.includes(currentStr)) {
      options.push(currentStr);
    }
    for (const choice of options) {
      const opt = document.createElement("option");
      opt.value = choice;
      opt.textContent = settingChoiceLabel(row.key, choice);
      select.appendChild(opt);
    }
    select.value = currentStr;
    const f = field(humanLabel, select, { id: editorId, help: helpText });
    controlSlot.appendChild(f);
    errorHost = f;
    focusTarget = select;
    getRawValue = () => select.value;
    select.addEventListener("change", () => syncEditorState());
  } else if (row.type === SETTING_TYPES.BOOLEAN) {
    const { wrap, checkbox } = buildInlineSwitch(
      editorId,
      humanLabel,
      helpText,
      Boolean(row.value),
      () => syncEditorState()
    );
    controlSlot.appendChild(wrap);

    inlineErrorEl = document.createElement("div");
    inlineErrorEl.className = "agm-field-error agm-hidden";
    inlineErrorEl.setAttribute("role", "alert");
    controlSlot.appendChild(inlineErrorEl);

    focusTarget = checkbox;
    getRawValue = () => checkbox.checked;
  } else if (row.type === SETTING_TYPES.STRING_LIST) {
    const chips = chipsInput({
      id: editorId,
      values: Array.isArray(row.value) ? row.value : [],
      placeholder: t("settings.chipPlaceholder"),
      ariaLabel: humanLabel,
      mono: true,
      onChange: () => syncEditorState(),
    });
    const f = field(humanLabel, chips, { id: editorId, help: helpText });
    controlSlot.appendChild(f);
    errorHost = f;
    focusTarget = chips.input;
    getRawValue = () => chips.getValues();
    chips.input.addEventListener("input", () => syncEditorState());
  } else if (row.type === SETTING_TYPES.INTEGER || row.type === SETTING_TYPES.NUMBER) {
    const numInput = document.createElement("input");
    numInput.type = "number";
    numInput.className = "agm-input agm-mono";
    numInput.step = row.type === SETTING_TYPES.INTEGER ? "1" : "any";
    if (row.minimum !== null) {
      numInput.min = String(row.minimum);
    }
    if (row.maximum !== null) {
      numInput.max = String(row.maximum);
    }
    numInput.value = row.value !== null && row.value !== undefined ? String(row.value) : "";
    const f = field(humanLabel, numInput, { id: editorId, help: helpText });
    controlSlot.appendChild(f);
    errorHost = f;
    focusTarget = numInput;
    getRawValue = () => numInput.value;
    numInput.addEventListener("input", () => syncEditorState());
  } else {
    const textInput = document.createElement("input");
    textInput.type = "text";
    textInput.className = "agm-input agm-mono";
    textInput.autocomplete = "off";
    textInput.spellcheck = false;
    textInput.value = row.value !== null && row.value !== undefined ? String(row.value) : "";
    const f = field(humanLabel, textInput, { id: editorId, help: helpText });
    controlSlot.appendChild(f);
    if (isPathOrUrlType(row.type)) {
      controlSlot.appendChild(buildPathUrlCriticalNote());
    }
    errorHost = f;
    focusTarget = textInput;
    getRawValue = () => textInput.value;
    textInput.addEventListener("input", () => syncEditorState());
  }

  form.appendChild(controlSlot);

  if (appliesText) {
    const appliesNote = document.createElement("div");
    appliesNote.className =
      row.applies === SETTINGS_APPLIES.ENGINE_RESTART
        ? "agm-setting-applies agm-setting-applies--restart"
        : "agm-setting-applies";
    appliesNote.textContent = appliesText;
    form.appendChild(appliesNote);
  }

  const actionsRow = document.createElement("div");
  actionsRow.className = "agm-setting-editor-actions";

  const saveBtn = button(t("settings.save"), {
    kind: "primary",
    type: "submit",
    iconName: "lock",
  });
  actionsRow.appendChild(saveBtn);

  if (row.source === "config" || row.source === "learned") {
    actionsRow.appendChild(
      button(t("settings.resetToDefault"), {
        kind: "secondary",
        iconName: "refresh",
        onClick: () => {
          if (typeof onReset === "function") {
            onReset(row);
          }
        },
      })
    );
  }

  actionsRow.appendChild(
    button(t("common.cancel"), {
      kind: "ghost",
      onClick: () => {
        if (typeof onCancel === "function") {
          onCancel();
        }
      },
    })
  );

  const unchangedHint = document.createElement("span");
  unchangedHint.className = "agm-section-meta";
  unchangedHint.textContent = t("settings.noChangeHint");
  actionsRow.appendChild(unchangedHint);

  form.appendChild(actionsRow);

  function setError(message) {
    if (errorHost) {
      errorHost.setError(message);
    } else if (inlineErrorEl) {
      inlineErrorEl.textContent = message;
      inlineErrorEl.classList.toggle("agm-hidden", !message);
    }
  }

  function clearError() {
    if (errorHost) {
      errorHost.clearError();
    } else if (inlineErrorEl) {
      inlineErrorEl.textContent = "";
      inlineErrorEl.classList.add("agm-hidden");
    }
  }

  function syncEditorState() {
    const parsed = parseSettingEditorValue(row, getRawValue());
    const unchanged = parsed.ok && !valuesDiffer(parsed.value, row.value);
    saveBtn.disabled = unchanged;
    unchangedHint.classList.toggle("agm-hidden", !unchanged);
  }

  form.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      event.preventDefault();
      if (typeof onCancel === "function") {
        onCancel();
      }
    }
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    clearError();
    const parsed = parseSettingEditorValue(row, getRawValue());
    if (!parsed.ok) {
      setError(formatEditorError(parsed));
      if (focusTarget) {
        focusTarget.focus();
      }
      return;
    }
    if (!valuesDiffer(parsed.value, row.value)) {
      return;
    }
    if (typeof onSave === "function") {
      onSave(row, parsed.value);
    }
  });

  syncEditorState();
  window.queueMicrotask(() => {
    if (focusTarget && focusTarget.isConnected) {
      focusTarget.focus();
    }
  });

  return form;
}

/**
 * Generate a typed form from an `item_schema` or `entry_schema` definition.
 * Used identically for list group side sheets and map group entry cards.
 *
 * `table` is the group's table, which is what names each field's description in the catalog
 * (`settings.fieldDesc.<table>.<field>`): the server sends the English sentence, the screen says it in the owner's
 * language when the catalog has it (ADR 0018).
 */
function renderSchemaForm(schemaFields, initialValue, { idPrefix, onChange, table } = {}) {
  const wrap = document.createElement("div");
  wrap.className = "agm-schema-form";

  const valueObj =
    initialValue && typeof initialValue === "object" && !Array.isArray(initialValue)
      ? initialValue
      : {};
  const fieldControllers = [];
  let firstFocus = null;

  for (const spec of schemaFields || []) {
    const fieldId = `${idPrefix}-${spec.name.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
    const fieldName = settingFieldLabel(table, spec.name);
    const labelText = spec.required ? `${fieldName} *` : fieldName;
    const rawCurrent = Object.prototype.hasOwnProperty.call(valueObj, spec.name)
      ? valueObj[spec.name]
      : undefined;

    let getRawValue = () => "";
    let focusEl = null;
    let errorHost = null;
    let inlineErrorEl = null;

    if (spec.type === SETTING_TYPES.CHOICE || (spec.choices && spec.choices.length > 0)) {
      const select = document.createElement("select");
      select.className = "agm-input";
      if (!spec.required) {
        const emptyOpt = document.createElement("option");
        emptyOpt.value = "";
        emptyOpt.textContent = t("common.none");
        select.appendChild(emptyOpt);
      }
      const choices = [...(spec.choices || [])];
      const curStr = rawCurrent !== undefined && rawCurrent !== null ? String(rawCurrent) : "";
      if (curStr && !choices.includes(curStr)) {
        choices.push(curStr);
      }
      for (const ch of choices) {
        const opt = document.createElement("option");
        opt.value = ch;
        opt.textContent = settingChoiceLabel(`${table}.${spec.name}`, ch);
        select.appendChild(opt);
      }
      select.value = curStr;
      const f = field(labelText, select, { id: fieldId, help: fieldDescription(table, spec) });
      wrap.appendChild(f);
      errorHost = f;
      focusEl = select;
      getRawValue = () => select.value;
      select.addEventListener("change", () => {
        if (typeof onChange === "function") {
          onChange();
        }
      });
    } else if (spec.type === SETTING_TYPES.BOOLEAN) {
      const { wrap: switchWrap, checkbox } = buildInlineSwitch(
        fieldId,
        labelText,
        fieldDescription(table, spec),
        Boolean(rawCurrent),
        () => {
          if (typeof onChange === "function") {
            onChange();
          }
        }
      );
      wrap.appendChild(switchWrap);
      inlineErrorEl = document.createElement("div");
      inlineErrorEl.className = "agm-field-error agm-hidden";
      inlineErrorEl.setAttribute("role", "alert");
      wrap.appendChild(inlineErrorEl);
      focusEl = checkbox;
      getRawValue = () => checkbox.checked;
    } else if (spec.type === SETTING_TYPES.STRING_LIST) {
      const chips = chipsInput({
        id: fieldId,
        values: Array.isArray(rawCurrent) ? rawCurrent : [],
        placeholder: t("settings.chipPlaceholder"),
        ariaLabel: fieldName,
        mono: true,
        onChange: () => {
          if (typeof onChange === "function") {
            onChange();
          }
        },
      });
      const f = field(labelText, chips, { id: fieldId, help: fieldDescription(table, spec) });
      wrap.appendChild(f);
      errorHost = f;
      focusEl = chips.input;
      getRawValue = () => chips.getValues();
      chips.input.addEventListener("input", () => {
        if (typeof onChange === "function") {
          onChange();
        }
      });
    } else if (spec.type === SETTING_TYPES.INTEGER || spec.type === SETTING_TYPES.NUMBER) {
      const numInput = document.createElement("input");
      numInput.type = "number";
      numInput.className = "agm-input agm-mono";
      numInput.step = spec.type === SETTING_TYPES.INTEGER ? "1" : "any";
      if (spec.minimum !== null && spec.minimum !== undefined) {
        numInput.min = String(spec.minimum);
      }
      if (spec.maximum !== null && spec.maximum !== undefined) {
        numInput.max = String(spec.maximum);
      }
      numInput.value = rawCurrent !== undefined && rawCurrent !== null ? String(rawCurrent) : "";
      const f = field(labelText, numInput, { id: fieldId, help: fieldDescription(table, spec) });
      wrap.appendChild(f);
      errorHost = f;
      focusEl = numInput;
      getRawValue = () => numInput.value;
      numInput.addEventListener("input", () => {
        if (typeof onChange === "function") {
          onChange();
        }
      });
    } else if (
      spec.type === "object" ||
      spec.type === "list" ||
      spec.type === "json" ||
      spec.type === "table" ||
      spec.type === "table_list"
    ) {
      const textarea = document.createElement("textarea");
      textarea.className = "agm-input agm-mono agm-decision-textarea";
      textarea.rows = 3;
      textarea.spellcheck = false;
      if (rawCurrent !== undefined && rawCurrent !== null) {
        try {
          textarea.value = JSON.stringify(rawCurrent, null, 2);
        } catch {
          textarea.value = String(rawCurrent);
        }
      }
      const f = field(labelText, textarea, { id: fieldId, help: fieldDescription(table, spec) });
      wrap.appendChild(f);
      errorHost = f;
      focusEl = textarea;
      getRawValue = () => textarea.value;
      textarea.addEventListener("input", () => {
        if (typeof onChange === "function") {
          onChange();
        }
      });
    } else {
      const textInput = document.createElement("input");
      textInput.type = "text";
      textInput.className = "agm-input agm-mono";
      textInput.autocomplete = "off";
      textInput.spellcheck = false;
      textInput.value = rawCurrent !== undefined && rawCurrent !== null ? String(rawCurrent) : "";
      const f = field(labelText, textInput, { id: fieldId, help: fieldDescription(table, spec) });
      wrap.appendChild(f);
      if (isPathOrUrlType(spec.type)) {
        wrap.appendChild(buildPathUrlCriticalNote());
      }
      errorHost = f;
      focusEl = textInput;
      getRawValue = () => textInput.value;
      textInput.addEventListener("input", () => {
        if (typeof onChange === "function") {
          onChange();
        }
      });
    }

    if (!firstFocus && focusEl) {
      firstFocus = focusEl;
    }

    fieldControllers.push({
      spec,
      getRawValue,
      focusEl,
      setError(msg) {
        if (errorHost) {
          errorHost.setError(msg);
        } else if (inlineErrorEl) {
          inlineErrorEl.textContent = msg;
          inlineErrorEl.classList.toggle("agm-hidden", !msg);
        }
      },
      clearError() {
        if (errorHost) {
          errorHost.clearError();
        } else if (inlineErrorEl) {
          inlineErrorEl.textContent = "";
          inlineErrorEl.classList.add("agm-hidden");
        }
      },
    });
  }

  function collect() {
    // Preserve any extra keys present on the original object that aren't in schema.
    const schemaNames = new Set((schemaFields || []).map((s) => s.name));
    const result = {};
    for (const [k, v] of Object.entries(valueObj)) {
      if (!schemaNames.has(k)) {
        result[k] = v;
      }
    }
    let ok = true;
    let firstInvalidFocus = null;
    for (const ctrl of fieldControllers) {
      ctrl.clearError();
      const parsed = parseSchemaFieldValue(ctrl.spec, ctrl.getRawValue());
      if (!parsed.ok) {
        ok = false;
        ctrl.setError(formatEditorError(parsed));
        if (!firstInvalidFocus && ctrl.focusEl) {
          firstInvalidFocus = ctrl.focusEl;
        }
        continue;
      }
      if (!parsed.omit && parsed.value !== undefined) {
        result[ctrl.spec.name] = parsed.value;
      }
    }
    return { ok, value: result, firstInvalidFocus };
  }

  return {
    element: wrap,
    collect,
    focusFirst() {
      if (firstFocus && firstFocus.isConnected) {
        firstFocus.focus();
      }
    },
  };
}

function renderPreferencesSection(context) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("settings.prefsHeading");
  const meta = document.createElement("span");
  meta.className = "agm-section-meta";
  meta.textContent = t("settings.prefsLocalNote");
  head.appendChild(heading);
  head.appendChild(meta);
  section.appendChild(head);

  const rows = [];

  // Language preference
  const langRow = document.createElement("div");
  langRow.className = "agm-pref-row";
  const langInfo = document.createElement("div");
  langInfo.className = "agm-pref-info";
  const langLabel = document.createElement("div");
  langLabel.className = "agm-pref-label";
  langLabel.textContent = t("settings.prefLanguage");
  const langHelp = document.createElement("div");
  langHelp.className = "agm-pref-help";
  langHelp.textContent = t("settings.prefLanguageHelp");
  langInfo.appendChild(langLabel);
  langInfo.appendChild(langHelp);
  langRow.appendChild(langInfo);
  langRow.appendChild(
    segmentedControl(
      t("settings.prefLanguage"),
      [
        { value: "tr", label: t("lang.tr") },
        { value: "en", label: t("lang.en") },
      ],
      getLocale(),
      (nextLang) => {
        if (nextLang !== getLocale()) {
          setLocale(nextLang);
        }
      }
    )
  );
  rows.push(langRow);

  // Advisor panel default preference
  const advisorRow = document.createElement("div");
  advisorRow.className = "agm-pref-row";
  const advisorInfo = document.createElement("div");
  advisorInfo.className = "agm-pref-info";
  const advisorLabel = document.createElement("div");
  advisorLabel.className = "agm-pref-label";
  advisorLabel.textContent = t("settings.prefAdvisor");
  const advisorHelp = document.createElement("div");
  advisorHelp.className = "agm-pref-help";
  advisorHelp.textContent = t("settings.prefAdvisorHelp");
  advisorInfo.appendChild(advisorLabel);
  advisorInfo.appendChild(advisorHelp);
  advisorRow.appendChild(advisorInfo);
  advisorRow.appendChild(
    segmentedControl(
      t("settings.prefAdvisor"),
      [
        { value: "auto", label: t("settings.prefAdvisorAuto") },
        { value: "open", label: t("settings.prefAdvisorOpen") },
        { value: "collapsed", label: t("settings.prefAdvisorCollapsed") },
      ],
      readAdvisorPreference(),
      (nextMode) => {
        writeAdvisorPreference(nextMode);
        if (typeof context.onAdvisorPreferenceChange === "function") {
          context.onAdvisorPreferenceChange(nextMode);
        }
        toast(t("settings.prefSaved"), { tone: "success", duration: 2500 });
      }
    )
  );
  rows.push(advisorRow);

  // Theme preference
  const themeRow = document.createElement("div");
  themeRow.className = "agm-pref-row";
  const themeInfo = document.createElement("div");
  themeInfo.className = "agm-pref-info";
  const themeLabel = document.createElement("div");
  themeLabel.className = "agm-pref-label";
  themeLabel.textContent = t("settings.prefTheme");
  const themeHelp = document.createElement("div");
  themeHelp.className = "agm-pref-help";
  themeHelp.textContent = t("settings.prefThemeHelp");
  themeInfo.appendChild(themeLabel);
  themeInfo.appendChild(themeHelp);
  themeRow.appendChild(themeInfo);
  themeRow.appendChild(
    segmentedControl(
      t("settings.prefTheme"),
      [
        { value: "system", label: t("settings.prefThemeSystem") },
        { value: "light", label: t("settings.prefThemeLight") },
        { value: "dark", label: t("settings.prefThemeDark") },
      ],
      readThemePreference(),
      (nextTheme) => {
        writeThemePreference(nextTheme);
        toast(t("settings.prefSaved"), { tone: "success", duration: 2500 });
      }
    )
  );
  rows.push(themeRow);

  const prefList = document.createElement("div");
  prefList.className = "agm-pref-list";
  for (const row of rows) {
    prefList.appendChild(row);
  }
  section.appendChild(card(prefList, { className: "agm-card--flush", tag: "div" }));
  return section;
}

function openElevateDialog({ onElevated, onClose } = {}) {
  let closed = false;
  let submitting = false;
  let activeController = null;
  let lockTimer = null;
  let passwordInput = null;
  let passwordField = null;
  let errorBannerEl = null;
  let errorTextEl = null;
  let submitBtn = null;
  let cancelBtn = null;

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-decision-dialog-body";

  function clearPassword() {
    if (passwordInput) {
      passwordInput.value = "";
    }
  }

  function clearLockTimer() {
    if (lockTimer !== null) {
      window.clearInterval(lockTimer);
      lockTimer = null;
    }
  }

  function abortRequest() {
    if (activeController) {
      try {
        activeController.abort();
      } catch {
        // Ignore already aborted controller.
      }
      activeController = null;
    }
  }

  const dlg = dialog(t("settings.elevateDialogTitle"), bodyEl, [], {
    onClose: () => {
      closed = true;
      clearPassword();
      passwordInput = null;
      passwordField = null;
      clearLockTimer();
      abortRequest();
      if (typeof onClose === "function") {
        onClose();
      }
    },
  });

  function renderLocked(lockedUntilIso) {
    clearPassword();
    passwordInput = null;
    passwordField = null;
    clearLockTimer();
    dlg.setBusy(false);
    submitting = false;
    bodyEl.replaceChildren();

    const banner = document.createElement("div");
    banner.className = "agm-banner agm-banner--danger";
    banner.setAttribute("role", "alert");
    banner.appendChild(icon("lock", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const msg = document.createElement("div");
    msg.className = "agm-banner-title";
    const countdown = document.createElement("div");
    countdown.className = "agm-banner-meta";
    content.appendChild(msg);
    content.appendChild(countdown);
    banner.appendChild(content);
    bodyEl.appendChild(banner);

    const parsed = parseTimestamp(lockedUntilIso);
    function updateLockText() {
      if (!parsed || parsed.getTime() <= Date.now()) {
        clearLockTimer();
        msg.textContent = t("decisions.lockedBannerGeneric");
        countdown.textContent = "";
        return;
      }
      msg.textContent = t("decisions.lockedBanner", { time: formatTime(parsed) });
      countdown.textContent = t("signin.lockedCountdown", {
        remaining: formatCountdown(parsed.getTime() - Date.now()),
      });
    }
    updateLockText();
    if (parsed && parsed.getTime() > Date.now()) {
      lockTimer = window.setInterval(() => {
        if (closed) {
          clearLockTimer();
          return;
        }
        updateLockText();
      }, 1000);
    }

    dlg.setActions([
      button(t("common.close"), {
        kind: "secondary",
        onClick: () => dlg.close(),
      }),
    ]);
    dlg.focusFirst();
  }

  function setBusy(nextBusy) {
    submitting = Boolean(nextBusy);
    dlg.setBusy(submitting);
    if (passwordInput) {
      passwordInput.disabled = submitting;
    }
    if (cancelBtn) {
      cancelBtn.disabled = submitting;
    }
    if (submitBtn) {
      submitBtn.disabled = submitting;
      if (submitting) {
        submitBtn.setAttribute("aria-busy", "true");
      } else {
        submitBtn.removeAttribute("aria-busy");
      }
    }
  }

  async function handleSubmit() {
    if (closed || submitting || !passwordInput) {
      return;
    }
    if (passwordField) {
      passwordField.clearError();
    }
    if (errorBannerEl) {
      errorBannerEl.classList.add("agm-hidden");
    }
    const pw = passwordInput.value;
    if (!pw) {
      if (passwordField) {
        passwordField.setError(t("decisions.errorPasswordRequired"));
      }
      passwordInput.focus();
      return;
    }

    setBusy(true);
    abortRequest();
    const controller = new AbortController();
    activeController = controller;

    try {
      const response = await elevateSession(pw, { signal: controller.signal });
      clearPassword();
      if (closed) {
        return;
      }
      activeController = null;
      if (response && typeof response.elevated_until === "string") {
        setElevatedUntil(response.elevated_until);
      } else {
        await refreshElevationState();
      }
      dlg.setBusy(false);
      dlg.close();
      toast(t("settings.elevatedToast"), { tone: "success" });
      if (typeof onElevated === "function") {
        onElevated(response);
      }
    } catch (error) {
      clearPassword();
      if (closed || (error && error.name === "AbortError")) {
        return;
      }
      if (activeController === controller) {
        activeController = null;
      }
      setBusy(false);

      if (error instanceof ApiError) {
        if (error.status === 423 || error.code === "locked") {
          renderLocked(error.data && error.data.locked_until ? error.data.locked_until : null);
          return;
        }
        if (error.status === 401 && error.code !== "password_required") {
          dlg.close();
          return;
        }
        if (
          (error.status === 403 || error.status === 401) &&
          error.code === "wrong_password"
        ) {
          const rawLeft = error.data ? error.data.attempts_left : null;
          const hasNumericLeft =
            typeof rawLeft === "number" && Number.isFinite(rawLeft) && rawLeft >= 0;
          const msg = !hasNumericLeft
            ? t("decisions.wrongPasswordGeneric")
            : rawLeft === 1
              ? t("signin.wrongPasswordOne")
              : t("signin.wrongPassword", { count: formatNumber(rawLeft) });
          if (passwordField) {
            passwordField.setError(msg);
          }
          if (passwordInput) {
            passwordInput.focus();
          }
          return;
        }
      }
      if (errorBannerEl && errorTextEl) {
        errorTextEl.textContent = t("settings.elevateErrorGeneric");
        errorBannerEl.classList.remove("agm-hidden");
      }
    }
  }

  const form = document.createElement("form");
  form.className = "agm-decision-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("settings.elevateDialogBody");
  form.appendChild(intro);

  errorBannerEl = document.createElement("div");
  errorBannerEl.className = "agm-banner agm-banner--danger agm-hidden";
  errorBannerEl.setAttribute("role", "alert");
  errorBannerEl.appendChild(icon("alert-triangle", { size: 16 }));
  const errContent = document.createElement("div");
  errContent.className = "agm-banner-content";
  errorTextEl = document.createElement("div");
  errContent.appendChild(errorTextEl);
  errorBannerEl.appendChild(errContent);
  form.appendChild(errorBannerEl);

  passwordInput = document.createElement("input");
  passwordInput.type = "password";
  passwordInput.name = "password";
  passwordInput.autocomplete = "current-password";
  passwordInput.placeholder = t("signin.passwordPlaceholder");
  passwordInput.addEventListener("input", () => {
    if (errorBannerEl) {
      errorBannerEl.classList.add("agm-hidden");
    }
  });
  passwordField = field(t("decisions.passwordLabel"), passwordInput, {
    id: "agm-settings-elevate-password",
  });
  form.appendChild(passwordField);

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    handleSubmit();
  });

  bodyEl.appendChild(form);

  cancelBtn = button(t("common.cancel"), {
    kind: "secondary",
    onClick: () => {
      if (!submitting) {
        dlg.close();
      }
    },
  });
  submitBtn = button(t("settings.elevateButton"), {
    kind: "primary",
    iconName: "lock",
    onClick: () => handleSubmit(),
  });
  dlg.setActions([cancelBtn, submitBtn]);
  dlg.open();
  window.queueMicrotask(() => {
    if (!closed && passwordInput && !passwordInput.disabled) {
      passwordInput.focus();
    }
  });

  return {
    close() {
      dlg.close();
    },
  };
}

function renderSessionSection({ onElevate, onLogoutAll }) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("settings.sessionHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const list = document.createElement("div");
  list.className = "agm-pref-list";

  // Elevation window row
  const elevateRow = document.createElement("div");
  elevateRow.className = "agm-pref-row";
  const elevateInfo = document.createElement("div");
  elevateInfo.className = "agm-pref-info";
  const elevateLabel = document.createElement("div");
  elevateLabel.className = "agm-pref-label";
  elevateLabel.textContent = t("settings.elevationLabel");
  const elevateHelp = document.createElement("div");
  elevateHelp.className = "agm-pref-help";
  elevateHelp.textContent = t("settings.elevationHelp");
  elevateInfo.appendChild(elevateLabel);
  elevateInfo.appendChild(elevateHelp);
  elevateRow.appendChild(elevateInfo);

  const elevateActions = document.createElement("div");
  elevateActions.className = "agm-inline-badges";
  const elevateStatusSlot = document.createElement("span");
  elevateActions.appendChild(elevateStatusSlot);
  elevateActions.appendChild(
    button(t("settings.elevateButton"), {
      kind: "secondary",
      iconName: "lock",
      onClick: onElevate,
    })
  );
  elevateRow.appendChild(elevateActions);
  list.appendChild(elevateRow);

  // Sign out everywhere row
  const logoutRow = document.createElement("div");
  logoutRow.className = "agm-pref-row";
  const logoutInfo = document.createElement("div");
  logoutInfo.className = "agm-pref-info";
  const logoutLabel = document.createElement("div");
  logoutLabel.className = "agm-pref-label";
  logoutLabel.textContent = t("settings.logoutAllLabel");
  const logoutHelp = document.createElement("div");
  logoutHelp.className = "agm-pref-help";
  logoutHelp.textContent = t("settings.logoutAllHelp");
  logoutInfo.appendChild(logoutLabel);
  logoutInfo.appendChild(logoutHelp);
  logoutRow.appendChild(logoutInfo);
  logoutRow.appendChild(
    button(t("settings.logoutAllButton"), {
      kind: "secondary",
      iconName: "log-out",
      onClick: onLogoutAll,
    })
  );
  list.appendChild(logoutRow);

  section.appendChild(card(list, { className: "agm-card--flush", tag: "div" }));

  function updateElevation(iso) {
    elevateStatusSlot.replaceChildren();
    const parsed = parseTimestamp(iso);
    if (parsed && parsed.getTime() > Date.now()) {
      const minutes = Math.max(1, Math.ceil((parsed.getTime() - Date.now()) / 60000));
      elevateStatusSlot.appendChild(
        badge(t("header.elevatedBadge", { minutes: formatNumber(minutes) }), {
          tone: "accent",
          icon: "lock",
        })
      );
      elevateHelp.textContent = t("settings.elevationActiveHelp", {
        minutes: formatNumber(minutes),
        time: formatTime(parsed),
      });
    } else {
      elevateHelp.textContent = t("settings.elevationHelp");
    }
  }

  return { element: section, updateElevation };
}

function normalizeModelAliasForBackend(rawModel, backend) {
  const clean = String(rawModel || "").trim();
  if (!clean) {
    return "";
  }
  const prefix = `${String(backend || "").trim().toLowerCase()}:`;
  if (prefix !== ":" && clean.toLowerCase().startsWith(prefix)) {
    return clean.slice(prefix.length).trim();
  }
  return clean;
}

function collectAdvisorOptions({ agentsModel, modelsModel, advisorState, settingsRaw }) {
  const backendMap = new Map();

  if (agentsModel && agentsModel.snapshot && Array.isArray(agentsModel.snapshot.backends)) {
    for (const b of agentsModel.snapshot.backends) {
      if (!b.backend) {
        continue;
      }
      backendMap.set(b.backend, {
        name: b.backend,
        installed: Boolean(b.installed),
        loggedIn: b.loggedIn,
      });
    }
  }
  if (modelsModel && Array.isArray(modelsModel.dispatchBackends)) {
    for (const b of modelsModel.dispatchBackends) {
      if (b.backend && !backendMap.has(b.backend)) {
        backendMap.set(b.backend, {
          name: b.backend,
          installed: Boolean(b.available),
          loggedIn: null,
        });
      }
    }
  }
  const currentBackend =
    (advisorState && advisorState.backend) ||
    (agentsModel && agentsModel.advisor && agentsModel.advisor.backend) ||
    String(extractSettingValue(settingsRaw, "advisor.backend") || "").trim() ||
    "";
  if (currentBackend && !backendMap.has(currentBackend)) {
    backendMap.set(currentBackend, { name: currentBackend, installed: true, loggedIn: null });
  }

  const modelsByBackend = new Map();
  function addModelOption(backendName, alias, label) {
    const cleanBackend = String(backendName || "").trim().toLowerCase();
    const cleanAlias = normalizeModelAliasForBackend(alias, cleanBackend);
    if (!cleanBackend || !cleanAlias) {
      return;
    }
    if (!modelsByBackend.has(cleanBackend)) {
      modelsByBackend.set(cleanBackend, new Map());
    }
    const bucket = modelsByBackend.get(cleanBackend);
    if (!bucket.has(cleanAlias)) {
      bucket.set(cleanAlias, label || cleanAlias);
    }
  }

  if (agentsModel && agentsModel.snapshot && Array.isArray(agentsModel.snapshot.models)) {
    for (const m of agentsModel.snapshot.models) {
      const bName = m.backend || (m.ref && m.ref.includes(":") ? m.ref.split(":")[0] : "");
      const alias = normalizeModelAliasForBackend(m.ref || m.providerModelId, bName);
      const display = m.ref ? `${alias} (${m.ref})` : alias;
      addModelOption(bName, alias, display);
    }
  }
  if (modelsModel && modelsModel.catalog && Array.isArray(modelsModel.catalog.models)) {
    const catBackend = modelsModel.catalog.backend || "";
    for (const m of modelsModel.catalog.models) {
      const label =
        m.displayModelName && m.displayModelName !== m.slug
          ? `${m.slug} (${m.displayModelName})`
          : m.slug;
      addModelOption(catBackend, m.slug, label);
    }
  }

  const currentModelRaw =
    (advisorState && advisorState.model) ||
    (agentsModel && agentsModel.advisor && agentsModel.advisor.model) ||
    String(extractSettingValue(settingsRaw, "advisor.model") || "").trim() ||
    "";
  const currentModel = normalizeModelAliasForBackend(currentModelRaw, currentBackend);
  if (currentBackend && currentModel) {
    addModelOption(currentBackend, currentModel, currentModel);
  }

  const rawWeekly = extractSettingValue(settingsRaw, "advisor.weekly_report");
  const currentWeekly = typeof rawWeekly === "boolean" ? rawWeekly : true;

  return {
    backends: Array.from(backendMap.values()).sort((a, b) => a.name.localeCompare(b.name)),
    modelsByBackend,
    currentBackend,
    currentModel,
    currentWeekly,
  };
}

function advisorPermissionModeLabel(mode) {
  const key = permissionModeLabelKey(mode);
  return key && hasTranslation(key) ? t(key) : String(mode || "");
}

function advisorCardExpiryLabel(value) {
  const key = cardExpiryLabelKey(value);
  return key && hasTranslation(key) ? t(key) : String(value || "");
}

/**
 * The permission mode selector (ADR 0019 §3.1, §3.2, §3.5): only the modes the configured backend and the installed
 * CLI offer, each acting mode carries its warning next to it before it can be chosen, and the workspace lives in the
 * same card. An acting mode with no folder is a state the server refuses, so the save button is disabled and the note
 * says why, with the folder field right there: the owner adds a folder and saves the mode without leaving the card.
 */
function renderAdvisorPermissionModeCard({ permissionSettings, onSaveMode, onSaveWorkspace }) {
  const form = document.createElement("form");
  form.className = "agm-advisor-permission-form";
  form.noValidate = true;

  const heading = document.createElement("h3");
  heading.className = "agm-advisor-subheading";
  heading.textContent = t("settings.advisorPermissionModeLabel");
  form.appendChild(heading);

  const intro = document.createElement("p");
  intro.className = "agm-section-meta";
  intro.textContent = t("settings.advisorPermissionModeHelp");
  form.appendChild(intro);

  // A configuration that still names the removed `auto_edits` mode is read as Auto, and the screen says so once
  // (ADR 0020 §1). Saving is what writes the new value to disk, so the button stays enabled while the file still
  // names the old one, even though the selected mode already equals the effective one.
  const migrated = Boolean(permissionSettings.migratedFrom);
  if (migrated) {
    const migratedEl = document.createElement("p");
    migratedEl.className = "agm-advisor-mode-migrated";
    migratedEl.textContent = t("settings.advisorPermissionModeMigrated", {
      mode: advisorPermissionModeLabel(permissionSettings.migratedFrom),
      current: advisorPermissionModeLabel(permissionSettings.mode),
    });
    form.appendChild(migratedEl);
  }

  let selectedMode = permissionSettings.mode;
  let workspace = [...permissionSettings.workspace];

  const group = document.createElement("div");
  group.className = "agm-advisor-mode-options";
  group.setAttribute("role", "radiogroup");
  group.setAttribute("aria-label", t("settings.advisorPermissionModeLabel"));

  for (const mode of permissionSettings.offered) {
    const option = document.createElement("label");
    option.className = "agm-advisor-mode-option";

    const input = document.createElement("input");
    input.type = "radio";
    input.className = "agm-radio";
    input.name = "agm-advisor-permission-mode";
    input.value = mode;
    input.checked = mode === selectedMode;
    input.addEventListener("change", () => {
      if (input.checked) {
        selectedMode = mode;
        syncSaveState();
      }
    });

    const body = document.createElement("span");
    body.className = "agm-advisor-mode-option-body";

    const labelEl = document.createElement("span");
    labelEl.className = "agm-advisor-mode-option-label";
    labelEl.textContent = advisorPermissionModeLabel(mode);
    body.appendChild(labelEl);

    const warningKey = permissionSettings.warnings[mode];
    if (isActingPermissionMode(mode) && warningKey && hasTranslation(warningKey)) {
      const warningEl = document.createElement("span");
      warningEl.className = "agm-advisor-mode-option-warning";
      warningEl.appendChild(icon("alert-triangle", { size: 16 }));
      const warningText = document.createElement("span");
      warningText.textContent = t(warningKey);
      warningEl.appendChild(warningText);
      body.appendChild(warningEl);
    }

    option.appendChild(input);
    option.appendChild(body);
    group.appendChild(option);
  }
  form.appendChild(group);

  // The workspace, in the same card (ADR 0019 §3.2): an acting mode works only in the folders the owner lists, so the
  // mode and the list are decided together. The server refuses a mode with no usable folder; the screen says why
  // before the owner saves, and the field that fixes it is right here.
  const workspaceBlock = document.createElement("div");
  workspaceBlock.className = "agm-advisor-mode-workspace";

  const workspaceNote = document.createElement("p");
  workspaceNote.className = "agm-advisor-mode-workspace-note";
  workspaceNote.setAttribute("role", "status");
  workspaceBlock.appendChild(workspaceNote);

  const workspaceList = document.createElement("ul");
  workspaceList.className = "agm-advisor-mode-workspace-list";
  workspaceBlock.appendChild(workspaceList);

  const workspaceEmpty = document.createElement("p");
  workspaceEmpty.className = "agm-advisor-mode-workspace-empty";
  workspaceEmpty.textContent = t("settings.advisorWorkspaceEmpty");
  workspaceBlock.appendChild(workspaceEmpty);

  const addRow = document.createElement("div");
  addRow.className = "agm-advisor-mode-workspace-add";

  const pathInput = document.createElement("input");
  pathInput.type = "text";
  pathInput.className = "agm-input agm-mono";
  pathInput.autocomplete = "off";
  pathInput.spellcheck = false;
  pathInput.placeholder = t("settings.advisorWorkspacePlaceholder");
  pathInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      handleAddFolder();
    }
  });
  const pathRow = pathWithBrowse(pathInput, {
    title: t("settings.advisorWorkspaceBrowseTitle"),
    onPicked: () => handleAddFolder(),
  });
  const pathField = field(t("settings.advisorModeWorkspacePathLabel"), pathRow, {
    id: "agm-settings-advisor-mode-workspace-path",
    help: t("settings.advisorWorkspacePathHelp"),
  });

  const addBtn = button(t("settings.advisorModeWorkspaceAdd"), {
    kind: "secondary",
    iconName: "folder",
    onClick: () => handleAddFolder(),
  });

  addRow.appendChild(pathField);
  addRow.appendChild(addBtn);
  workspaceBlock.appendChild(addRow);
  form.appendChild(workspaceBlock);

  const actionsRow = document.createElement("div");
  actionsRow.className = "agm-settings-form-actions";
  const saveBtn = button(t("settings.advisorPermissionModeSave"), {
    kind: "primary",
    type: "submit",
    iconName: "lock",
  });
  const hintEl = document.createElement("span");
  hintEl.className = "agm-section-meta";
  actionsRow.appendChild(saveBtn);
  actionsRow.appendChild(hintEl);
  form.appendChild(actionsRow);

  function needsWorkspace() {
    return isActingPermissionMode(selectedMode) && workspace.length === 0;
  }

  // The list is read-only here: the workspace card below owns removing a folder, so a removal is never a local edit
  // this card would silently drop when it saves the mode. Adding one is this card's own job, because an acting mode
  // cannot be saved without it.
  function renderWorkspace() {
    workspaceList.replaceChildren();
    for (const folder of workspace) {
      const li = document.createElement("li");
      li.className = "agm-advisor-mode-workspace-item";
      const pathEl = document.createElement("span");
      pathEl.className = "agm-advisor-mode-workspace-path agm-mono";
      pathEl.textContent = folder;
      pathEl.title = folder;
      li.appendChild(pathEl);
      workspaceList.appendChild(li);
    }
    workspaceEmpty.classList.toggle("agm-hidden", workspace.length > 0);
  }

  function handleAddFolder() {
    pathField.clearError();
    const value = (pathInput.value || "").trim();
    if (!value) {
      pathField.setError(t("settings.advisorModeWorkspaceRequired"));
      pathInput.focus();
      return;
    }
    if (workspace.includes(value)) {
      pathField.setError(t("settings.advisorModeWorkspaceDuplicate"));
      pathInput.focus();
      return;
    }
    const next = [...workspace, value];
    if (typeof onSaveWorkspace !== "function") {
      return;
    }
    // The folder is written first and the mode the owner picked right after it, from this same card: each write is
    // Critical and asks for the GUI password (ADR 0019 §2.2).
    const saveModeAfter =
      isActingPermissionMode(selectedMode) && selectedMode !== permissionSettings.mode;
    onSaveWorkspace(next, saveModeAfter ? { then: () => onSaveMode(selectedMode) } : {});
  }

  function syncSaveState() {
    // A migrated file needs one save to write the new value, so the button is enabled even when the selected mode is
    // already the effective one (ADR 0020 §1). An acting mode with no folder is refused by the server, so it cannot be
    // saved at all: the note says what is missing and the field above fixes it.
    const changed = selectedMode !== permissionSettings.mode || migrated;
    const blocked = needsWorkspace();
    saveBtn.disabled = !changed || blocked;
    workspaceNote.textContent = blocked
      ? t("settings.advisorModeNeedsWorkspace", { mode: advisorPermissionModeLabel(selectedMode) })
      : "";
    workspaceNote.classList.toggle("agm-hidden", !blocked);
    hintEl.textContent = changed || blocked ? "" : t("settings.noChangeHint");
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (saveBtn.disabled) {
      return;
    }
    if (selectedMode === permissionSettings.mode && !migrated) {
      return;
    }
    if (typeof onSaveMode === "function") {
      onSaveMode(selectedMode);
    }
  });

  renderWorkspace();
  syncSaveState();
  return form;
}

/**
 * How long a permission card waits for the owner (ADR 0020 §4): `10m`, `1h`, `24h` or `never`, saved through
 * `config.set`, which is Critical and asks for the password.
 */
function renderAdvisorCardExpiryCard({ permissionSettings, onSaveExpiry }) {
  const form = document.createElement("form");
  form.className = "agm-advisor-card-expiry-form";
  form.noValidate = true;

  const heading = document.createElement("h3");
  heading.className = "agm-advisor-subheading";
  heading.textContent = t("settings.advisorCardExpiryLabel");
  form.appendChild(heading);

  const intro = document.createElement("p");
  intro.className = "agm-section-meta";
  intro.textContent = t("settings.advisorCardExpiryHelp");
  form.appendChild(intro);

  let selected = permissionSettings.cardExpiry;

  const group = document.createElement("div");
  group.className = "agm-advisor-mode-options";
  group.setAttribute("role", "radiogroup");
  group.setAttribute("aria-label", t("settings.advisorCardExpiryLabel"));

  for (const value of permissionSettings.cardExpiryChoices) {
    const option = document.createElement("label");
    option.className = "agm-advisor-mode-option";

    const input = document.createElement("input");
    input.type = "radio";
    input.className = "agm-radio";
    input.name = "agm-advisor-card-expiry";
    input.value = value;
    input.checked = value === selected;
    input.addEventListener("change", () => {
      if (input.checked) {
        selected = value;
        syncSaveState();
      }
    });

    const body = document.createElement("span");
    body.className = "agm-advisor-mode-option-body";
    const labelEl = document.createElement("span");
    labelEl.className = "agm-advisor-mode-option-label";
    labelEl.textContent = advisorCardExpiryLabel(value);
    body.appendChild(labelEl);

    option.appendChild(input);
    option.appendChild(body);
    group.appendChild(option);
  }
  form.appendChild(group);

  const actionsRow = document.createElement("div");
  actionsRow.className = "agm-settings-form-actions";
  const saveBtn = button(t("settings.advisorCardExpirySave"), {
    kind: "primary",
    type: "submit",
    iconName: "lock",
  });
  const hintEl = document.createElement("span");
  hintEl.className = "agm-section-meta";
  actionsRow.appendChild(saveBtn);
  actionsRow.appendChild(hintEl);
  form.appendChild(actionsRow);

  function syncSaveState() {
    const changed = selected !== permissionSettings.cardExpiry;
    saveBtn.disabled = !changed;
    hintEl.textContent = changed ? "" : t("settings.noChangeHint");
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (selected === permissionSettings.cardExpiry) {
      return;
    }
    if (typeof onSaveExpiry === "function") {
      onSaveExpiry(selected);
    }
  });

  syncSaveState();
  return form;
}

/**
 * The workspace list editor (ADR 0019 §3.2): the folders the advisor may work in, added and removed here and
 * validated by the server on save.
 */
function renderAdvisorWorkspaceCard({ permissionSettings, onSaveWorkspace }) {
  const form = document.createElement("form");
  form.className = "agm-advisor-workspace-form";
  form.noValidate = true;

  let folders = [...permissionSettings.workspace];

  const heading = document.createElement("h3");
  heading.className = "agm-advisor-subheading";
  heading.textContent = t("settings.advisorWorkspaceLabel");
  form.appendChild(heading);

  const intro = document.createElement("p");
  intro.className = "agm-section-meta";
  intro.textContent = t("settings.advisorWorkspaceHelp");
  form.appendChild(intro);

  const listEl = document.createElement("ul");
  listEl.className = "agm-advisor-workspace-list";
  form.appendChild(listEl);

  const emptyEl = document.createElement("p");
  emptyEl.className = "agm-advisor-workspace-empty";
  emptyEl.textContent = t("settings.advisorWorkspaceEmpty");
  form.appendChild(emptyEl);

  const addRow = document.createElement("div");
  addRow.className = "agm-advisor-workspace-add";

  const pathInput = document.createElement("input");
  pathInput.type = "text";
  pathInput.className = "agm-input agm-mono";
  pathInput.autocomplete = "off";
  pathInput.spellcheck = false;
  pathInput.placeholder = t("settings.advisorWorkspacePlaceholder");
  pathInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      handleAdd();
    }
  });
  const pathRow = pathWithBrowse(pathInput, {
    title: t("settings.advisorWorkspaceBrowseTitle"),
    onPicked: () => handleAdd(),
  });
  const pathField = field(t("settings.advisorWorkspacePathLabel"), pathRow, {
    id: "agm-settings-advisor-workspace-path",
    help: t("settings.advisorWorkspacePathHelp"),
  });

  const addBtn = button(t("settings.advisorWorkspaceAdd"), {
    kind: "secondary",
    iconName: "plus",
    onClick: () => handleAdd(),
  });

  addRow.appendChild(pathField);
  addRow.appendChild(addBtn);
  form.appendChild(addRow);

  const actionsRow = document.createElement("div");
  actionsRow.className = "agm-settings-form-actions";
  const saveBtn = button(t("settings.advisorWorkspaceSave"), {
    kind: "primary",
    type: "submit",
    iconName: "lock",
  });
  const hintEl = document.createElement("span");
  hintEl.className = "agm-section-meta";
  actionsRow.appendChild(saveBtn);
  actionsRow.appendChild(hintEl);
  form.appendChild(actionsRow);

  function renderFolders() {
    listEl.replaceChildren();
    for (const folder of folders) {
      const li = document.createElement("li");
      li.className = "agm-advisor-workspace-item";
      const pathEl = document.createElement("span");
      pathEl.className = "agm-advisor-workspace-path agm-mono";
      pathEl.textContent = folder;
      pathEl.title = folder;
      li.appendChild(pathEl);
      li.appendChild(
        button(t("settings.advisorWorkspaceRemove"), {
          kind: "ghost",
          iconName: "trash",
          iconOnly: true,
          ariaLabel: t("settings.advisorWorkspaceRemoveLabel", { path: folder }),
          title: t("settings.advisorWorkspaceRemove"),
          onClick: () => {
            folders = folders.filter((item) => item !== folder);
            renderFolders();
            syncSaveState();
            form.dispatchEvent(new Event("change", { bubbles: true }));
          },
        })
      );
      listEl.appendChild(li);
    }
    emptyEl.classList.toggle("agm-hidden", folders.length > 0);
  }

  function handleAdd() {
    pathField.clearError();
    const value = (pathInput.value || "").trim();
    if (!value) {
      pathField.setError(t("settings.advisorWorkspacePathRequired"));
      pathInput.focus();
      return;
    }
    if (folders.includes(value)) {
      pathField.setError(t("settings.advisorWorkspaceDuplicate"));
      pathInput.focus();
      return;
    }
    folders = [...folders, value];
    pathInput.value = "";
    renderFolders();
    syncSaveState();
    form.dispatchEvent(new Event("change", { bubbles: true }));
    pathInput.focus();
  }

  function syncSaveState() {
    const changed =
      folders.length !== permissionSettings.workspace.length ||
      folders.some((item, index) => item !== permissionSettings.workspace[index]);
    // Removing the last folder while an acting mode is set is the state the server refuses (ADR 0019 §3.2): the card
    // says so instead of opening a confirmation the commit would refuse.
    const blocked = folders.length === 0 && isActingPermissionMode(permissionSettings.mode);
    saveBtn.disabled = !changed || blocked;
    hintEl.textContent = blocked
      ? t("settings.advisorWorkspaceEmptyActing", {
          mode: advisorPermissionModeLabel(permissionSettings.mode),
        })
      : changed
        ? ""
        : t("settings.noChangeHint");
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (saveBtn.disabled) {
      return;
    }
    if (typeof onSaveWorkspace === "function") {
      onSaveWorkspace([...folders]);
    }
  });

  renderFolders();
  syncSaveState();
  return form;
}

function renderAdvisorSection({ agentsModel, modelsModel, advisorState, settingsRaw, onSave, onConfigSet }) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("settings.advisorHeading");
  head.appendChild(heading);

  const statusBadges = document.createElement("div");
  statusBadges.className = "agm-inline-badges";
  if (advisorState && advisorState.configured) {
    statusBadges.appendChild(
      badge(
        advisorState.model
          ? `${advisorState.backend}:${advisorState.model}`
          : advisorState.backend,
        { tone: advisorState.panelSupported ? "success" : "warning", icon: "message-circle" }
      )
    );
  } else {
    statusBadges.appendChild(
      badge(t("models.advisorNotSet"), { tone: "neutral", icon: "info-circle" })
    );
  }
  head.appendChild(statusBadges);
  section.appendChild(head);

  const opts = collectAdvisorOptions({ agentsModel, modelsModel, advisorState, settingsRaw });
  let selectedBackend = opts.currentBackend;
  let selectedModel = opts.currentModel;
  let weeklyReport = opts.currentWeekly;

  const form = document.createElement("form");
  form.className = "agm-advisor-settings-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-section-meta";
  intro.textContent = t("settings.advisorHelp");
  form.appendChild(intro);

  const grid = document.createElement("div");
  grid.className = "agm-form-grid";

  const backendSelect = document.createElement("select");
  backendSelect.className = "agm-input";
  const emptyBackendOpt = document.createElement("option");
  emptyBackendOpt.value = "";
  emptyBackendOpt.textContent = t("settings.advisorBackendChoose");
  backendSelect.appendChild(emptyBackendOpt);
  for (const b of opts.backends) {
    const opt = document.createElement("option");
    opt.value = b.name;
    const statusParts = [];
    if (!b.installed) {
      statusParts.push(t("settings.advisorNotInstalled"));
    } else if (b.loggedIn === false) {
      statusParts.push(t("settings.advisorNotLoggedIn"));
    }
    opt.textContent = statusParts.length > 0 ? `${b.name} (${statusParts.join(", ")})` : b.name;
    backendSelect.appendChild(opt);
  }
  backendSelect.value = selectedBackend;
  const backendField = field(t("settings.advisorBackendLabel"), backendSelect, {
    id: "agm-settings-advisor-backend",
  });

  const modelSelect = document.createElement("select");
  modelSelect.className = "agm-input";
  const modelField = field(t("settings.advisorModelLabel"), modelSelect, {
    id: "agm-settings-advisor-model",
    help: t("settings.advisorModelHelp"),
  });

  function syncModelOptions() {
    modelSelect.replaceChildren();
    const defOpt = document.createElement("option");
    defOpt.value = "";
    defOpt.textContent = t("settings.advisorModelDefault");
    modelSelect.appendChild(defOpt);

    const bucket = opts.modelsByBackend.get(selectedBackend.toLowerCase());
    const entries = bucket ? Array.from(bucket.entries()) : [];
    if (selectedModel && !entries.some(([alias]) => alias === selectedModel)) {
      entries.push([selectedModel, selectedModel]);
    }
    for (const [alias, label] of entries) {
      const opt = document.createElement("option");
      opt.value = alias;
      opt.textContent = label;
      modelSelect.appendChild(opt);
    }
    modelSelect.value = selectedModel;
    modelSelect.disabled = !selectedBackend;
  }

  grid.appendChild(backendField);
  grid.appendChild(modelField);
  form.appendChild(grid);

  const { wrap: weeklyWrap } = buildInlineSwitch(
    "agm-settings-advisor-weekly",
    t("settings.advisorWeeklyLabel"),
    t("settings.advisorWeeklyHelp"),
    weeklyReport,
    (next) => {
      weeklyReport = next;
      syncSaveState();
    }
  );
  form.appendChild(weeklyWrap);

  const actionsRow = document.createElement("div");
  actionsRow.className = "agm-settings-form-actions";

  const saveBtn = button(t("settings.advisorSave"), {
    kind: "primary",
    type: "submit",
    iconName: "lock",
  });
  const hintEl = document.createElement("span");
  hintEl.className = "agm-section-meta";
  actionsRow.appendChild(saveBtn);
  actionsRow.appendChild(hintEl);
  form.appendChild(actionsRow);

  function syncSaveState() {
    const changed =
      selectedBackend !== opts.currentBackend ||
      selectedModel !== opts.currentModel ||
      weeklyReport !== opts.currentWeekly;
    if (!selectedBackend) {
      saveBtn.disabled = true;
      hintEl.textContent = t("settings.advisorSelectBackendHint");
    } else if (!changed) {
      saveBtn.disabled = true;
      hintEl.textContent = t("settings.noChangeHint");
    } else {
      saveBtn.disabled = false;
      hintEl.textContent = "";
    }
  }

  backendSelect.addEventListener("change", () => {
    selectedBackend = backendSelect.value;
    backendField.clearError();
    const bucket = opts.modelsByBackend.get(selectedBackend.toLowerCase());
    if (!bucket || !bucket.has(selectedModel)) {
      selectedModel = "";
    }
    syncModelOptions();
    syncSaveState();
  });

  modelSelect.addEventListener("change", () => {
    selectedModel = modelSelect.value;
    syncSaveState();
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!selectedBackend) {
      backendField.setError(t("settings.advisorBackendRequired"));
      backendSelect.focus();
      return;
    }
    if (typeof onSave === "function") {
      onSave(
        buildAdvisorSetPayload({
          backend: selectedBackend,
          model: selectedModel || null,
          weeklyReport,
        })
      );
    }
  });

  syncModelOptions();
  syncSaveState();

  section.appendChild(card(form, { className: "agm-engine-card agm-advisor-settings-card", tag: "div" }));

  const permissionSettings = mapAdvisorPermissionSettings(settingsRaw);
  section.appendChild(
    card(
      renderAdvisorPermissionModeCard({
        permissionSettings,
        onSaveMode: (mode) => {
          if (typeof onConfigSet === "function") {
            onConfigSet("advisor.permission_mode", mode);
          }
        },
        onSaveWorkspace: (folders, options) => {
          if (typeof onConfigSet === "function") {
            onConfigSet("advisor.workspace", folders, options);
          }
        },
      }),
      { className: "agm-engine-card agm-advisor-permission-card", tag: "div" }
    )
  );
  section.appendChild(
    card(
      renderAdvisorWorkspaceCard({
        permissionSettings,
        onSaveWorkspace: (folders) => {
          if (typeof onConfigSet === "function") {
            onConfigSet("advisor.workspace", folders);
          }
        },
      }),
      { className: "agm-engine-card agm-advisor-workspace-card", tag: "div" }
    )
  );
  section.appendChild(
    card(
      renderAdvisorCardExpiryCard({
        permissionSettings,
        onSaveExpiry: (value) => {
          if (typeof onConfigSet === "function") {
            onConfigSet("advisor.card_expiry", value);
          }
        },
      }),
      { className: "agm-engine-card agm-advisor-card-expiry-card", tag: "div" }
    )
  );
  return section;
}

function renderKeysGroupBody(group, editorState) {
  const { editingKey, onToggleEdit, onSave, onReset, onCancelEdit } = editorState;
  const columns = [
    {
      key: "key",
      label: t("settings.colSetting"),
      wrap: true,
      render: (row) => {
        const stack = document.createElement("div");
        stack.className = "agm-cell-stack";
        const human = document.createElement("span");
        human.className = "agm-setting-label";
        human.textContent = settingHumanLabel(row.key);
        const dotted = document.createElement("span");
        dotted.className = "agm-list-meta agm-mono";
        dotted.textContent = row.key;
        stack.appendChild(human);
        stack.appendChild(dotted);
        const descriptionText = settingDescription(row);
        if (descriptionText) {
          const desc = document.createElement("span");
          desc.className = "agm-list-meta";
          desc.textContent = descriptionText;
          stack.appendChild(desc);
        }
        const appliesText = settingAppliesLabel(row.applies);
        if (appliesText) {
          const appliesEl = document.createElement("span");
          appliesEl.className =
            row.applies === SETTINGS_APPLIES.ENGINE_RESTART
              ? "agm-setting-applies agm-setting-applies--restart"
              : "agm-setting-applies";
          appliesEl.textContent = appliesText;
          stack.appendChild(appliesEl);
        }
        return stack;
      },
    },
    {
      key: "value",
      label: t("settings.colValue"),
      wrap: true,
      render: (row) => {
        const wrap = document.createElement("div");
        wrap.className = "agm-inline-badges";
        const valSpan = document.createElement("span");
        valSpan.className = row.differsFromDefault
          ? "agm-mono agm-setting-value--modified"
          : "agm-mono";
        valSpan.textContent = formatSettingValue(row.value, row.type, row.key);
        wrap.appendChild(valSpan);
        if (row.differsFromDefault) {
          wrap.appendChild(
            badge(t("settings.modifiedBadge"), { tone: "warning", icon: "alert-circle" })
          );
        }
        if (row.source === "learned" && row.reason) {
          const why = document.createElement("div");
          why.className = "agm-section-meta";
          why.textContent = t("settings.learnedReason", { reason: row.reason });
          wrap.appendChild(why);
        }
        return wrap;
      },
    },
    {
      key: "defaultValue",
      label: t("settings.colDefault"),
      mono: true,
      wrap: true,
      render: (row) => formatSettingValue(row.defaultValue, row.type, row.key),
    },
    {
      key: "source",
      label: t("settings.colSource"),
      render: (row) => {
        const wrap = document.createElement("div");
        wrap.className = "agm-inline-badges";
        wrap.appendChild(sourceBadge(row.source, row.reason));
        return wrap;
      },
    },
    {
      key: "bounds",
      label: t("settings.colBounds"),
      mono: true,
      wrap: true,
      render: (row) => formatBoundsOrChoices(row),
    },
    {
      key: "actions",
      label: t("settings.colActions"),
      render: (row) => {
        const isEditing = editingKey === row.key;
        const btn = button(isEditing ? t("common.close") : t("settings.edit"), {
          kind: "ghost",
          iconName: isEditing ? "x" : "edit",
          onClick: () => onToggleEdit(row.key),
        });
        btn.setAttribute("aria-expanded", isEditing ? "true" : "false");
        return btn;
      },
    },
  ];

  return table(columns, group.items, {
    ariaLabel: groupHeadingLabel(group),
    caption: groupHeadingLabel(group),
    showCount: false,
    stickyHeader: false,
    rowClass: (row) => (row.differsFromDefault ? "agm-table-row--modified" : null),
    isRowExpanded: (row) => editingKey === row.key,
    renderExpandedRow: (row) =>
      renderSettingInlineEditor(row, {
        onSave,
        onReset,
        onCancel: onCancelEdit,
      }),
  });
}

function renderListGroupBody(group, fullGroup, { onOpenSheet, onSaveTable }) {
  const wrap = document.createElement("div");
  wrap.className = "agm-section";

  const toolbar = document.createElement("div");
  toolbar.className = "agm-settings-table-toolbar";
  toolbar.appendChild(
    button(t("settings.tableAddItem"), {
      kind: "secondary",
      iconName: "plus",
      onClick: () => onOpenSheet({ group: fullGroup, mode: "list-add" }),
    })
  );
  wrap.appendChild(toolbar);

  if (!group.listItems || group.listItems.length === 0) {
    wrap.appendChild(
      empty(t("settings.listEmptyTitle"), t("settings.listEmptyBody"), null, {
        iconName: "settings",
      })
    );
    return wrap;
  }

  const schemaCols = (group.itemSchema || []).slice(0, 5).map((spec) => ({
    key: spec.name,
    label: settingFieldLabel(group.table, spec.name),
    mono: spec.type !== SETTING_TYPES.STRING || spec.name === "id" || spec.name === "name",
    wrap: true,
    render: (row) => formatSettingValue(row[spec.name], spec.type, spec.name),
  }));

  const columns = [
    ...schemaCols,
    {
      key: "_actions",
      label: t("settings.colActions"),
      render: (row) => {
        const index = fullGroup.listItems.indexOf(row);
        const actions = document.createElement("div");
        actions.className = "agm-row-actions";
        actions.appendChild(
          button(t("settings.edit"), {
            kind: "ghost",
            iconName: "edit",
            onClick: () =>
              onOpenSheet({
                group: fullGroup,
                mode: "list-edit",
                itemIndex: index,
                initialValue: row,
              }),
          })
        );
        actions.appendChild(
          button(t("settings.tableRemoveItem"), {
            kind: "danger",
            iconName: "trash",
            onClick: () => {
              if (index < 0) {
                return;
              }
              const nextItems = fullGroup.listItems.filter((_, idx) => idx !== index);
              onSaveTable(fullGroup.table, nextItems);
            },
          })
        );
        return actions;
      },
    },
  ];

  wrap.appendChild(
    table(columns, group.listItems, {
      ariaLabel: groupHeadingLabel(group),
      caption: groupHeadingLabel(group),
      showCount: false,
      stickyHeader: false,
    })
  );

  return wrap;
}

function renderMapGroupBody(group, fullGroup, { onOpenSheet, onSaveTable }) {
  const wrap = document.createElement("div");
  wrap.className = "agm-section";

  const toolbar = document.createElement("div");
  toolbar.className = "agm-settings-table-toolbar";
  toolbar.appendChild(
    button(t("settings.tableAddEntry"), {
      kind: "secondary",
      iconName: "plus",
      onClick: () => onOpenSheet({ group: fullGroup, mode: "map-add" }),
    })
  );
  wrap.appendChild(toolbar);

  const entryPairs = Object.entries(group.entries || {});
  if (entryPairs.length === 0) {
    wrap.appendChild(
      empty(t("settings.mapEmptyTitle"), t("settings.mapEmptyBody"), null, {
        iconName: "settings",
      })
    );
    return wrap;
  }

  const grid = document.createElement("div");
  grid.className = "agm-settings-map-grid";

  for (const [entryKey, entryValue] of entryPairs) {
    const cardForm = document.createElement("form");
    cardForm.className = "agm-settings-map-card-form";
    cardForm.noValidate = true;

    const cardHead = document.createElement("div");
    cardHead.className = "agm-settings-map-card-head";
    const keyTitle = document.createElement("h4");
    keyTitle.className = "agm-mono agm-settings-map-key";
    keyTitle.textContent = `[${group.table}.${entryKey}]`;
    cardHead.appendChild(keyTitle);

    const removeBtn = button(t("settings.tableRemoveEntry"), {
      kind: "danger",
      iconName: "trash",
      onClick: () => {
        const nextEntries = { ...(fullGroup.entries || {}) };
        delete nextEntries[entryKey];
        onSaveTable(fullGroup.table, nextEntries);
      },
    });
    cardHead.appendChild(removeBtn);
    cardForm.appendChild(cardHead);

    const safePrefix = `agm-map-${group.table}-${entryKey}`.replace(/[^a-zA-Z0-9_-]/g, "-");
    const schemaForm = renderSchemaForm(fullGroup.entrySchema, entryValue, {
      idPrefix: safePrefix,
      table: fullGroup.table,
    });
    cardForm.appendChild(schemaForm.element);

    const cardActions = document.createElement("div");
    cardActions.className = "agm-setting-editor-actions";
    cardActions.appendChild(
      button(t("settings.save"), {
        kind: "primary",
        type: "submit",
        iconName: "lock",
      })
    );
    cardForm.appendChild(cardActions);

    cardForm.addEventListener("submit", (event) => {
      event.preventDefault();
      const collected = schemaForm.collect();
      if (!collected.ok) {
        if (collected.firstInvalidFocus) {
          collected.firstInvalidFocus.focus();
        }
        return;
      }
      const nextEntries = {
        ...(fullGroup.entries || {}),
        [entryKey]: collected.value,
      };
      onSaveTable(fullGroup.table, nextEntries);
    });

    grid.appendChild(card(cardForm, { className: "agm-settings-map-card", tag: "article" }));
  }

  wrap.appendChild(grid);
  return wrap;
}

/**
 * The label of one embedding choice (ADR 0016 §4, ADR 0021 §1).
 *
 * `remote` names the provider the owner configured, so the select says which one it is instead of a bare "Remote".
 */
function embeddingChoiceLabel(choice) {
  const name = String(choice || "").toLowerCase();
  if (name === "local") {
    return t("settings.embeddingsProviderLocal");
  }
  if (name === "remote") {
    return t("settings.embeddingsProviderRemote");
  }
  return t("settings.embeddingsProviderDeterministic");
}

function renderIntegrationsSection({
  mcpModel,
  embeddingsModel,
  onMcpRegister,
  onMcpRevoke,
  onEmbeddingsSet,
  onEmbeddingsProviderSet,
  onEmbeddingsProviderRemove,
}) {
  const section = document.createElement("section");
  section.className = "agm-section agm-integrations-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("settings.integrationsHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const grid = document.createElement("div");
  grid.className = "agm-integrations-grid";

  // --- MCP clients card ---
  const mcpBody = document.createElement("div");
  mcpBody.className = "agm-integrations-card-body";

  const mcpTitle = document.createElement("h3");
  mcpTitle.className = "agm-integrations-card-title";
  mcpTitle.textContent = t("settings.mcpClientsHeading");
  mcpBody.appendChild(mcpTitle);

  const mcpDesc = document.createElement("p");
  mcpDesc.className = "agm-section-meta";
  mcpDesc.textContent = t("settings.mcpClientsDesc");
  mcpBody.appendChild(mcpDesc);

  const clients = mcpModel && Array.isArray(mcpModel.clients) ? mcpModel.clients : [];
  if (clients.length > 0) {
    const columns = [
      { key: "name", label: t("settings.mcpColName"), mono: true, sortable: true },
      { key: "kind", label: t("settings.mcpColClient"), mono: true, sortable: true },
      {
        key: "active",
        label: t("projectDetail.colStatus"),
        sortable: true,
        sortValue: (row) => (row.active ? 0 : 1),
        render: (row) =>
          row.active
            ? badge(t("settings.mcpStatusActive"), { tone: "success", icon: "check" })
            : badge(t("settings.mcpStatusRevoked"), { tone: "neutral", icon: "x" }),
      },
      {
        key: "createdAt",
        label: t("settings.mcpColCreated"),
        render: (row) => (row.createdAt ? formatDateTime(row.createdAt) : "—"),
      },
      {
        key: "lastUsedAt",
        label: t("settings.mcpColLastUsed"),
        render: (row) => (row.lastUsedAt ? formatDateTime(row.lastUsedAt) : "—"),
      },
      {
        key: "expiresAt",
        label: t("settings.mcpColExpires"),
        render: (row) =>
          row.expiresAt ? formatDateTime(row.expiresAt) : t("settings.mcpExpiresNever"),
      },
      {
        key: "actions",
        label: t("settings.colActions"),
        render: (row) => {
          if (!row.active || !row.name) {
            return "—";
          }
          return button(t("settings.mcpRevoke"), {
            kind: "danger",
            iconName: "trash",
            onClick: () => {
              if (typeof onMcpRevoke === "function") {
                onMcpRevoke(row.name);
              }
            },
          });
        },
      },
    ];
    mcpBody.appendChild(
      table(columns, clients, {
        ariaLabel: t("settings.mcpClientsHeading"),
        caption: t("settings.mcpClientsHeading"),
        stickyHeader: false,
      })
    );
  } else {
    mcpBody.appendChild(
      empty(t("settings.mcpEmptyTitle"), t("settings.mcpEmptyBody"), null, { iconName: "globe" })
    );
  }

  const registerForm = document.createElement("form");
  registerForm.className = "agm-mcp-register-form";
  registerForm.noValidate = true;

  const registerHeading = document.createElement("h4");
  registerHeading.className = "agm-integrations-subhead";
  registerHeading.textContent = t("settings.mcpRegisterHeading");
  registerForm.appendChild(registerHeading);

  const registerFields = document.createElement("div");
  registerFields.className = "agm-integrations-form-row";

  const clientSelect = document.createElement("select");
  clientSelect.className = "agm-input agm-mono";
  const supportedClients =
    mcpModel && Array.isArray(mcpModel.supportedClients) && mcpModel.supportedClients.length > 0
      ? mcpModel.supportedClients
      : SUPPORTED_MCP_CLIENTS;
  for (const clientKind of supportedClients) {
    const opt = document.createElement("option");
    opt.value = clientKind;
    opt.textContent = clientKind;
    clientSelect.appendChild(opt);
  }
  const clientField = field(t("settings.mcpClientSelectLabel"), clientSelect, {
    id: "agm-mcp-register-client",
    help: t("settings.mcpClientSelectHelp"),
  });
  registerFields.appendChild(clientField);

  const nameInput = document.createElement("input");
  nameInput.type = "text";
  nameInput.className = "agm-input agm-mono";
  nameInput.autocomplete = "off";
  nameInput.spellcheck = false;
  nameInput.placeholder = t("settings.mcpNamePlaceholder");
  const nameField = field(t("settings.mcpNameLabel"), nameInput, {
    id: "agm-mcp-register-name",
    help: t("settings.mcpNameHelp"),
  });
  registerFields.appendChild(nameField);

  registerForm.appendChild(registerFields);

  const registerActions = document.createElement("div");
  registerActions.className = "agm-setting-editor-actions";
  registerActions.appendChild(
    button(t("settings.mcpRegisterButton"), {
      kind: "secondary",
      type: "submit",
      iconName: "plus",
    })
  );
  registerForm.appendChild(registerActions);

  registerForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const chosenClient = (clientSelect.value || "").trim();
    if (!chosenClient) {
      clientField.setError(t("settings.errorInvalidChoice"));
      clientSelect.focus();
      return;
    }
    clientField.clearError();
    const optionalName = (nameInput.value || "").trim();
    if (typeof onMcpRegister === "function") {
      onMcpRegister(chosenClient, optionalName || null);
    }
  });

  mcpBody.appendChild(registerForm);
  grid.appendChild(card(mcpBody, { className: "agm-integrations-card", tag: "article" }));

  // --- Embedding provider card (ADR 0016 §4, ADR 0021 §2) ---
  const embBody = document.createElement("div");
  embBody.className = "agm-integrations-card-body";

  const embTitle = document.createElement("h3");
  embTitle.className = "agm-integrations-card-title";
  embTitle.textContent = t("settings.embeddingsHeading");
  embBody.appendChild(embTitle);

  const embDesc = document.createElement("p");
  embDesc.className = "agm-section-meta";
  embDesc.textContent = t("settings.embeddingsDesc");
  embBody.appendChild(embDesc);

  const embState = embeddingsModel || mapEmbeddingsDocument(null);
  const embRemote = embState.remote || mapEmbeddingsRemote(null);
  const embStatusRow = document.createElement("div");
  embStatusRow.className = "agm-inline-badges";
  embStatusRow.appendChild(
    badge(embeddingChoiceLabel(embState.choice), {
      tone: embState.choice === "deterministic" ? "neutral" : "accent",
      icon: "cpu",
    })
  );
  if (embState.model) {
    // The name alone: the digest after the "@" is 64 characters nobody reads, and it stays in the tooltip.
    const modelBadge = badge(String(embState.model).split("@")[0], { tone: "info" });
    modelBadge.title = String(embState.model);
    embStatusRow.appendChild(modelBadge);
  }
  if (embRemote.configured) {
    embStatusRow.appendChild(
      badge(t("settings.embeddingsRemoteBadge", { name: embRemote.name }), { tone: "info" })
    );
    if (embRemote.interchangeable) {
      embStatusRow.appendChild(
        badge(t("settings.embeddingsRemoteInterchangeable"), { tone: "success" })
      );
    }
    if (embRemote.limitReached) {
      embStatusRow.appendChild(badge(t("settings.embeddingsRemoteLimitReached"), { tone: "warning" }));
    }
  }
  embBody.appendChild(embStatusRow);

  if (embState.reason || embState.notice) {
    const noticeLine = document.createElement("p");
    noticeLine.className = "agm-api-detail";
    noticeLine.textContent = embState.reason || embState.notice;
    embBody.appendChild(noticeLine);
  }

  if (embRemote.configured) {
    const remoteMeta = document.createElement("p");
    remoteMeta.className = "agm-api-detail";
    remoteMeta.textContent = t("settings.embeddingsRemoteMeta", {
      preset: embRemote.preset,
      model: embRemote.model,
      host: embRemote.host,
      requests: formatNumber(embRemote.requestsToday),
      limit: formatNumber(embRemote.dailyLimit),
    });
    embBody.appendChild(remoteMeta);
    if (!embRemote.keyPresent) {
      const keyMissing = document.createElement("p");
      keyMissing.className = "agm-api-detail";
      keyMissing.textContent = t("settings.embeddingsRemoteKeyMissing");
      embBody.appendChild(keyMissing);
    }
  }

  const embForm = document.createElement("form");
  embForm.className = "agm-embeddings-form";
  embForm.noValidate = true;

  const providerSelect = document.createElement("select");
  providerSelect.className = "agm-input";
  for (const prov of EMBEDDING_PROVIDERS) {
    // `remote` is offered only when the owner configured a provider: the program never selects it itself.
    if (prov === "remote" && !embRemote.configured) {
      continue;
    }
    const opt = document.createElement("option");
    opt.value = prov;
    opt.textContent = embeddingChoiceLabel(prov);
    providerSelect.appendChild(opt);
  }
  providerSelect.value = embState.choice;

  const providerField = field(t("settings.embeddingsProviderLabel"), providerSelect, {
    id: "agm-embeddings-provider",
    help: t("settings.embeddingsProviderHelp"),
  });
  embForm.appendChild(providerField);

  const modelInput = document.createElement("input");
  modelInput.type = "text";
  modelInput.className = "agm-input agm-mono";
  modelInput.autocomplete = "off";
  modelInput.spellcheck = false;
  modelInput.placeholder = t("settings.embeddingsModelPlaceholder");
  modelInput.value = embState.choice === "local" && embState.model ? embState.model : "";
  const modelField = field(t("settings.embeddingsModelLabel"), modelInput, {
    id: "agm-embeddings-model",
    help: t("settings.embeddingsModelHelp"),
  });
  embForm.appendChild(modelField);

  const localDownloadNote = document.createElement("div");
  localDownloadNote.className = "agm-setting-path-url-note agm-embeddings-download-note";
  localDownloadNote.appendChild(icon("download", { size: 14 }));
  const localNoteText = document.createElement("span");
  localNoteText.textContent = t("settings.embeddingsLocalDownloadNote");
  localDownloadNote.appendChild(localNoteText);
  embForm.appendChild(localDownloadNote);

  const remoteNote = document.createElement("div");
  remoteNote.className = "agm-banner agm-banner--warning agm-embeddings-remote-note";
  remoteNote.setAttribute("role", "note");
  remoteNote.appendChild(icon("alert-triangle", { size: 16 }));
  const remoteNoteText = document.createElement("div");
  remoteNoteText.className = "agm-banner-content";
  remoteNoteText.textContent = t("settings.embeddingsRemoteWarning");
  remoteNote.appendChild(remoteNoteText);
  embForm.appendChild(remoteNote);

  function syncEmbeddingsFormVisibility() {
    const isLocal = providerSelect.value === "local";
    const isRemote = providerSelect.value === "remote";
    modelField.classList.toggle("agm-hidden", !isLocal);
    localDownloadNote.classList.toggle("agm-hidden", !isLocal);
    remoteNote.classList.toggle("agm-hidden", !isRemote);
  }
  syncEmbeddingsFormVisibility();
  providerSelect.addEventListener("change", syncEmbeddingsFormVisibility);

  const embActions = document.createElement("div");
  embActions.className = "agm-setting-editor-actions";
  embActions.appendChild(
    button(t("settings.embeddingsSaveButton"), {
      kind: "secondary",
      type: "submit",
      iconName: "lock",
    })
  );
  embForm.appendChild(embActions);

  embForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const chosenProvider = (providerSelect.value || "").trim().toLowerCase();
    const chosenModel = chosenProvider === "local" ? (modelInput.value || "").trim() : "";
    if (typeof onEmbeddingsSet === "function") {
      onEmbeddingsSet(chosenProvider, chosenModel || null);
    }
  });

  embBody.appendChild(embForm);

  // --- Add a provider (ADR 0021 §2) ---
  const addForm = document.createElement("form");
  addForm.className = "agm-embeddings-provider-form";
  addForm.noValidate = true;

  const addHeading = document.createElement("h4");
  addHeading.className = "agm-integrations-card-title";
  addHeading.textContent = t("settings.embeddingsAddHeading");
  addForm.appendChild(addHeading);

  const addDesc = document.createElement("p");
  addDesc.className = "agm-section-meta";
  addDesc.textContent = t("settings.embeddingsAddDesc");
  addForm.appendChild(addDesc);

  const providerNameInput = document.createElement("input");
  providerNameInput.type = "text";
  providerNameInput.className = "agm-input agm-mono";
  providerNameInput.autocomplete = "off";
  providerNameInput.spellcheck = false;
  providerNameInput.placeholder = t("settings.embeddingsAddNamePlaceholder");
  const providerNameField = field(t("settings.embeddingsAddNameLabel"), providerNameInput, {
    id: "agm-embeddings-add-name",
    help: t("settings.embeddingsAddNameHelp"),
  });
  addForm.appendChild(providerNameField);

  const presetSelect = document.createElement("select");
  presetSelect.className = "agm-input";
  for (const preset of EMBEDDING_PRESETS) {
    const opt = document.createElement("option");
    opt.value = preset;
    opt.textContent = t(`settings.embeddingsPreset.${preset}`);
    presetSelect.appendChild(opt);
  }
  const presetField = field(t("settings.embeddingsAddPresetLabel"), presetSelect, {
    id: "agm-embeddings-add-preset",
    help: t("settings.embeddingsAddPresetHelp"),
  });
  addForm.appendChild(presetField);

  const accountInput = document.createElement("input");
  accountInput.type = "text";
  accountInput.className = "agm-input agm-mono";
  accountInput.autocomplete = "off";
  accountInput.spellcheck = false;
  accountInput.placeholder = t("settings.embeddingsAddAccountPlaceholder");
  const accountField = field(t("settings.embeddingsAddAccountLabel"), accountInput, {
    id: "agm-embeddings-add-account",
    help: t("settings.embeddingsAddAccountHelp"),
  });
  addForm.appendChild(accountField);

  const addressInput = document.createElement("input");
  addressInput.type = "text";
  addressInput.className = "agm-input agm-mono";
  addressInput.autocomplete = "off";
  addressInput.spellcheck = false;
  addressInput.placeholder = t("settings.embeddingsAddAddressPlaceholder");
  const addressField = field(t("settings.embeddingsAddAddressLabel"), addressInput, {
    id: "agm-embeddings-add-address",
    help: t("settings.embeddingsAddAddressHelp"),
  });
  addForm.appendChild(addressField);

  const addModelInput = document.createElement("input");
  addModelInput.type = "text";
  addModelInput.className = "agm-input agm-mono";
  addModelInput.autocomplete = "off";
  addModelInput.spellcheck = false;
  addModelInput.placeholder = t("settings.embeddingsAddModelPlaceholder");
  const addModelField = field(t("settings.embeddingsAddModelLabel"), addModelInput, {
    id: "agm-embeddings-add-model",
    help: t("settings.embeddingsAddModelHelp"),
  });
  addForm.appendChild(addModelField);

  const keyInput = document.createElement("input");
  keyInput.type = "password";
  keyInput.className = "agm-input agm-mono";
  keyInput.autocomplete = "new-password";
  keyInput.spellcheck = false;
  keyInput.placeholder = t("settings.embeddingsAddKeyPlaceholder");
  const keyField = field(t("settings.embeddingsAddKeyLabel"), keyInput, {
    id: "agm-embeddings-add-key",
    help: t("settings.embeddingsAddKeyHelp"),
  });
  addForm.appendChild(keyField);

  const limitInput = document.createElement("input");
  limitInput.type = "number";
  limitInput.className = "agm-input";
  limitInput.min = String(EMBEDDING_DAILY_LIMIT_MIN);
  limitInput.max = String(EMBEDDING_DAILY_LIMIT_MAX);
  limitInput.step = "1";
  limitInput.placeholder = t("settings.embeddingsAddLimitPlaceholder");
  const limitField = field(t("settings.embeddingsAddLimitLabel"), limitInput, {
    id: "agm-embeddings-add-limit",
    help: t("settings.embeddingsAddLimitHelp"),
  });
  addForm.appendChild(limitField);

  const probeNote = document.createElement("p");
  probeNote.className = "agm-api-detail";
  probeNote.textContent = t("settings.embeddingsAddProbeNote");
  addForm.appendChild(probeNote);

  function syncProviderFormVisibility() {
    const preset = presetSelect.value;
    accountField.classList.toggle("agm-hidden", preset !== EMBEDDING_PRESET_ACCOUNT);
    addressField.classList.toggle("agm-hidden", preset !== EMBEDDING_PRESET_CUSTOM);
    addModelField.classList.toggle("agm-hidden", preset !== EMBEDDING_PRESET_CUSTOM);
  }
  syncProviderFormVisibility();
  presetSelect.addEventListener("change", syncProviderFormVisibility);

  const addActions = document.createElement("div");
  addActions.className = "agm-setting-editor-actions";
  addActions.appendChild(
    button(t("settings.embeddingsAddButton"), {
      kind: "secondary",
      type: "submit",
      iconName: "lock",
    })
  );
  if (embRemote.configured) {
    addActions.appendChild(
      button(t("settings.embeddingsRemoveButton"), {
        kind: "danger",
        type: "button",
        iconName: "trash",
        onClick: () => {
          if (typeof onEmbeddingsProviderRemove === "function") {
            onEmbeddingsProviderRemove();
          }
        },
      })
    );
  }
  addForm.appendChild(addActions);

  addForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const chosenPreset = (presetSelect.value || "").trim().toLowerCase();
    const chosenName = (providerNameInput.value || "").trim().toLowerCase();
    const chosenKey = keyInput.value || "";
    if (!chosenName) {
      providerNameField.setError(t("settings.embeddingsAddNameRequired"));
      providerNameInput.focus();
      return;
    }
    if (!chosenKey.trim()) {
      keyField.setError(t("settings.embeddingsAddKeyRequired"));
      keyInput.focus();
      return;
    }
    providerNameField.clearError();
    keyField.clearError();
    limitField.clearError();
    const limitText = (limitInput.value || "").trim();
    const limit = limitText ? Number.parseInt(limitText, 10) : null;
    // A limit the owner typed is sent as it is or refused here: dropping it would silently fall back to the preset's
    // own limit instead of saying that the number is not one the program accepts (ADR 0021 §2).
    if (limitText && (!Number.isInteger(limit) || limit < EMBEDDING_DAILY_LIMIT_MIN
        || limit > EMBEDDING_DAILY_LIMIT_MAX)) {
      limitField.setError(t("settings.embeddingsAddLimitInvalid"));
      limitInput.focus();
      return;
    }
    // The key is read once and cleared before the preview opens: nothing here keeps, logs or echoes it.
    keyInput.value = "";
    if (typeof onEmbeddingsProviderSet === "function") {
      onEmbeddingsProviderSet({
        name: chosenName,
        preset: chosenPreset,
        model: chosenPreset === EMBEDDING_PRESET_CUSTOM ? (addModelInput.value || "").trim() : null,
        baseUrl: chosenPreset === EMBEDDING_PRESET_CUSTOM ? (addressInput.value || "").trim() : null,
        account: chosenPreset === EMBEDDING_PRESET_ACCOUNT ? (accountInput.value || "").trim() : null,
        dailyLimit: Number.isInteger(limit) ? limit : null,
        key: chosenKey,
      });
    }
  });

  embBody.appendChild(addForm);
  grid.appendChild(card(embBody, { className: "agm-integrations-card", tag: "article" }));

  section.appendChild(grid);
  return section;
}

/**
 * The webhook form: the address in a password field, and the format the terminal's `--format` sets.
 *
 * The address is not stored anywhere: the field is read once, cleared before the preview opens, and handed to the
 * caller as the request's payload. Nothing here logs, echoes or keeps it (ADR 0019 §2.4). The format selector offers
 * `generic`, `ntfy` and `discord` with the webhook's current one preselected, so updating an `ntfy` or `discord`
 * webhook keeps its format instead of resetting it to `generic`. An address that carries a user name or a password is
 * refused here, before the request: the server refuses it too, and no title, dialog, error or toast may render any
 * part of it.
 */
function openWebhookSetDialog({ onSet, onClose, currentFormat } = {}) {
  const form = document.createElement("form");
  form.className = "agm-decision-form agm-webhook-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("settings.webhookFormIntro");
  form.appendChild(intro);

  const urlInput = document.createElement("input");
  urlInput.type = "password";
  urlInput.className = "agm-input agm-mono";
  urlInput.autocomplete = "off";
  urlInput.spellcheck = false;
  urlInput.inputMode = "url";
  urlInput.placeholder = t("settings.webhookUrlPlaceholder");
  const urlField = field(t("settings.webhookUrlLabel"), urlInput, {
    id: "agm-webhook-url",
    help: t("settings.webhookUrlHelp"),
  });
  form.appendChild(urlField);

  const formatSelect = document.createElement("select");
  formatSelect.className = "agm-input";
  const chosenFormat = String(currentFormat || "").trim().toLowerCase();
  for (const format of WEBHOOK_FORMATS) {
    const option = document.createElement("option");
    option.value = format;
    option.textContent = t(`settings.webhookFormat.${format}`);
    formatSelect.appendChild(option);
  }
  formatSelect.value = WEBHOOK_FORMATS.includes(chosenFormat) ? chosenFormat : DEFAULT_WEBHOOK_FORMAT;
  const formatField = field(t("settings.webhookFormatLabel"), formatSelect, {
    id: "agm-webhook-format",
    help: t("settings.webhookFormatHelp"),
  });
  form.appendChild(formatField);

  const note = document.createElement("div");
  note.className = "agm-setting-path-url-note agm-webhook-note";
  note.appendChild(icon("lock", { size: 14 }));
  const noteText = document.createElement("span");
  noteText.textContent = t("settings.webhookFormNote");
  note.appendChild(noteText);
  form.appendChild(note);

  function clearInputs() {
    urlInput.value = "";
  }

  function submit() {
    urlField.clearError();
    const url = urlInput.value || "";
    const origin = webhookOrigin(url);
    const scheme = origin ? origin.split("://")[0] : "";
    if (!origin || scheme !== "https" || webhookHasUserinfo(url)) {
      urlField.setError(t("settings.webhookUrlInvalid"));
      urlInput.focus();
      return;
    }
    const format = WEBHOOK_FORMATS.includes(formatSelect.value)
      ? formatSelect.value
      : DEFAULT_WEBHOOK_FORMAT;
    // The address lives only in this request: the field is cleared before the preview opens.
    clearInputs();
    dlg.close();
    if (typeof onSet === "function") {
      onSet(url, format);
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    submit();
  });

  const dlg = dialog(
    t("settings.webhookFormTitle"),
    form,
    [
      button(t("common.cancel"), {
        kind: "secondary",
        onClick: () => dlg.close(),
      }),
      button(t("settings.webhookSetButton"), {
        kind: "primary",
        iconName: "lock",
        onClick: () => submit(),
      }),
    ],
    {
      onClose: () => {
        clearInputs();
        if (typeof onClose === "function") {
          onClose();
        }
      },
    }
  );
  dlg.open();
  window.queueMicrotask(() => {
    urlInput.focus();
  });
  return dlg;
}

/**
 * Settings -> Notifications: the webhook named by its scheme and host only, with set and remove.
 *
 * The address's path and query are never part of the model, so they cannot be rendered here (ADR 0019 §2.4).
 */
function renderNotificationsSection({ notificationsModel, onWebhookSet, onWebhookRemove }) {
  const section = document.createElement("section");
  section.className = "agm-section agm-notifications-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("settings.notificationsHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const body = document.createElement("div");
  body.className = "agm-notifications-card-body";

  const title = document.createElement("h3");
  title.className = "agm-integrations-card-title";
  title.textContent = t("settings.webhookHeading");
  body.appendChild(title);

  const desc = document.createElement("p");
  desc.className = "agm-section-meta";
  desc.textContent = t("settings.webhookDesc");
  body.appendChild(desc);

  const model = notificationsModel || mapNotificationsDocument(null);
  const statusRow = document.createElement("div");
  statusRow.className = "agm-inline-badges";
  if (model.configured) {
    statusRow.appendChild(badge(t("settings.webhookConfigured"), { tone: "success", icon: "check" }));
    if (model.format) {
      statusRow.appendChild(badge(model.format, { tone: "neutral" }));
    }
  } else {
    statusRow.appendChild(badge(t("settings.webhookNone"), { tone: "neutral", icon: "x" }));
  }
  body.appendChild(statusRow);

  if (model.configured && model.origin) {
    const hostRow = document.createElement("div");
    hostRow.className = "agm-webhook-host";
    const hostLabel = document.createElement("span");
    hostLabel.className = "agm-webhook-host-label";
    hostLabel.textContent = `${t("settings.webhookHostLabel")}: `;
    const hostValue = document.createElement("span");
    hostValue.className = "agm-webhook-host-value agm-mono";
    hostValue.textContent = model.origin;
    hostRow.appendChild(hostLabel);
    hostRow.appendChild(hostValue);
    body.appendChild(hostRow);
  }

  const note = document.createElement("div");
  note.className = "agm-setting-path-url-note agm-webhook-note";
  note.appendChild(icon("lock", { size: 14 }));
  const noteText = document.createElement("span");
  noteText.textContent = t("settings.webhookHostNote");
  note.appendChild(noteText);
  body.appendChild(note);

  const actions = document.createElement("div");
  actions.className = "agm-setting-editor-actions";
  actions.appendChild(
    button(t("settings.webhookSetButton"), {
      kind: "secondary",
      iconName: "lock",
      onClick: () => {
        if (typeof onWebhookSet === "function") {
          onWebhookSet();
        }
      },
    })
  );
  if (model.configured) {
    actions.appendChild(
      button(t("settings.webhookRemoveButton"), {
        kind: "danger",
        iconName: "trash",
        onClick: () => {
          if (typeof onWebhookRemove === "function") {
            onWebhookRemove();
          }
        },
      })
    );
  }
  body.appendChild(actions);

  section.appendChild(card(body, { className: "agm-notifications-card", tag: "article" }));
  return section;
}

/**
 * Mount the Settings screen.
 *
 * @param {{
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   onAdvisorPreferenceChange?: (mode: "auto"|"open"|"collapsed") => void,
 *   onAdvisorChanged?: () => void,
 *   eventBus?: any,
 * }} context
 */
export function renderSettings(context) {
  const container = document.createElement("div");
  container.className = "agm-section";

  const updatedLabel = document.createElement("span");
  updatedLabel.className = "agm-section-meta";
  const refreshBtn = button(t("common.refresh"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => load({ userTriggered: true }),
  });
  context.setHeaderActions([updatedLabel, refreshBtn]);

  const noteBanner = document.createElement("div");
  noteBanner.className = "agm-banner agm-banner--info";
  noteBanner.appendChild(icon("lock", { size: 16 }));
  const noteContent = document.createElement("div");
  noteContent.className = "agm-banner-content";
  const noteTitle = document.createElement("div");
  noteTitle.className = "agm-banner-title";
  noteTitle.textContent = t("settings.criticalNoticeTitle");
  const noteBody = document.createElement("div");
  noteBody.textContent = t("settings.criticalNoticeBody");
  noteContent.appendChild(noteTitle);
  noteContent.appendChild(noteBody);
  noteBanner.appendChild(noteContent);

  const prefsSection = renderPreferencesSection(context);
  const advisorSlot = document.createElement("div");
  advisorSlot.className = "agm-section";
  const applyPolicySlot = document.createElement("div");
  applyPolicySlot.className = "agm-section";
  const integrationsSlot = document.createElement("div");
  integrationsSlot.className = "agm-section";
  const notificationsSlot = document.createElement("div");
  notificationsSlot.className = "agm-section";
  const configSlot = document.createElement("div");
  configSlot.className = "agm-section";

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let state = null;
  let rawSettingsDoc = null;
  let agentsModel = null;
  let modelsModel = null;
  let advisorState = null;
  let globalApplyPolicy = null;
  let mcpClientsModel = null;
  let embeddingsModel = null;
  let notificationsModel = null;
  let editingKey = null;
  let searchQuery = "";
  const collapsedGroups = new Set();
  let activeDecisionDialog = null;
  let activeElevateDialog = null;
  let activeWebhookDialog = null;
  let activeSideSheet = null;

  // A background read does not rebuild these while the owner works in one: typed text, an unsaved list and the answer
  // of an open folder window would be lost. A manual refresh and a committed decision redraw them.
  const formSlots = [advisorSlot, applyPolicySlot, integrationsSlot, notificationsSlot];
  let slotsDirty = false;
  let redrawSlots = false;
  for (const slot of formSlots) {
    for (const type of ["input", "change"]) {
      slot.addEventListener(type, () => {
        slotsDirty = true;
      });
    }
  }

  function folderWindowOpen() {
    return formSlots.some((slot) => slot.querySelector("[data-pick-pending]") !== null);
  }

  function slotsBusy() {
    return slotsDirty || folderWindowOpen() || formSlots.some((slot) => slot.contains(document.activeElement));
  }

  // Persistent config search/header DOM so typing never loses focus.
  const configSection = document.createElement("section");
  configSection.className = "agm-section";

  const configHead = document.createElement("div");
  configHead.className = "agm-section-head";
  const configHeading = document.createElement("h2");
  configHeading.textContent = t("settings.configHeading");
  const configMeta = document.createElement("span");
  configMeta.className = "agm-section-meta";
  configHead.appendChild(configHeading);
  configHead.appendChild(configMeta);
  configSection.appendChild(configHead);

  const searchBar = document.createElement("div");
  searchBar.className = "agm-settings-search-bar";
  const searchInput = document.createElement("input");
  searchInput.id = "agm-settings-search-input";
  searchInput.type = "search";
  searchInput.className = "agm-input agm-settings-search";
  searchInput.placeholder = t("settings.searchPlaceholder");
  searchInput.setAttribute("aria-label", t("settings.searchLabel"));
  searchInput.addEventListener("input", () => {
    searchQuery = searchInput.value;
    clearSearchBtn.classList.toggle("agm-hidden", !searchQuery.trim());
    renderConfigGroups();
  });

  const clearSearchBtn = button(t("findings.clearFilters"), {
    kind: "ghost",
    iconName: "x",
    className: "agm-hidden",
    onClick: () => {
      searchQuery = "";
      searchInput.value = "";
      clearSearchBtn.classList.add("agm-hidden");
      renderConfigGroups();
      searchInput.focus();
    },
  });

  const expandAllBtn = button(t("settings.expandAll"), {
    kind: "ghost",
    onClick: () => {
      collapsedGroups.clear();
      renderConfigGroups();
    },
  });

  const collapseAllBtn = button(t("settings.collapseAll"), {
    kind: "ghost",
    onClick: () => {
      if (state && state.groups) {
        for (const g of state.groups) {
          collapsedGroups.add(g.table);
        }
        renderConfigGroups();
      }
    },
  });

  const searchActions = document.createElement("div");
  searchActions.className = "agm-inline-badges";
  searchActions.appendChild(clearSearchBtn);
  searchActions.appendChild(expandAllBtn);
  searchActions.appendChild(collapseAllBtn);

  searchBar.appendChild(searchInput);
  searchBar.appendChild(searchActions);
  configSection.appendChild(searchBar);

  const configLayout = document.createElement("div");
  configLayout.className = "agm-settings-layout";
  const indexNav = document.createElement("nav");
  indexNav.className = "agm-settings-index";
  indexNav.setAttribute("aria-label", t("settings.groupIndexLabel"));
  const groupsContainer = document.createElement("div");
  groupsContainer.className = "agm-settings-groups";
  configLayout.appendChild(indexNav);
  configLayout.appendChild(groupsContainer);

  // The tables' cards are forms that are always open, so the rule of `formSlots` holds for them too.
  let configDirty = false;
  let redrawConfig = false;
  for (const type of ["input", "change"]) {
    groupsContainer.addEventListener(type, () => {
      configDirty = true;
    });
  }

  function configBusy() {
    return configDirty || groupsContainer.contains(document.activeElement);
  }
  configSection.appendChild(configLayout);

  function openLogoutAllDialog() {
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.GUI_LOGOUT_ALL,
      payload: buildGuiLogoutAllPayload(),
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function handleOpenElevate() {
    if (activeElevateDialog) {
      activeElevateDialog.close();
      activeElevateDialog = null;
    }
    activeElevateDialog = openElevateDialog({
      onClose: () => {
        activeElevateDialog = null;
      },
    });
  }

  const sessionSection = renderSessionSection({
    onElevate: handleOpenElevate,
    onLogoutAll: openLogoutAllDialog,
  });

  const unsubElevation = onElevationChange((iso) => {
    if (!destroyed) {
      sessionSection.updateElevation(iso);
    }
  });

  container.appendChild(noteBanner);
  container.appendChild(prefsSection);
  container.appendChild(sessionSection.element);
  container.appendChild(advisorSlot);
  container.appendChild(applyPolicySlot);
  container.appendChild(integrationsSlot);
  container.appendChild(notificationsSlot);
  container.appendChild(configSlot);

  function openConfigDecision(family, payload, { notifyAdvisor = false, then = null } = {}) {
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family,
      payload,
      onCommitted: () => {
        if (!destroyed) {
          editingKey = null;
          slotsDirty = false;
          redrawConfig = true;
          redrawSlots = true;
          if (activeSideSheet) {
            activeSideSheet.close();
            activeSideSheet = null;
          }
          if (notifyAdvisor && typeof context.onAdvisorChanged === "function") {
            context.onAdvisorChanged();
          }
          load({ userTriggered: false });
          // A write that needs a second one to be complete (the advisor's workspace, then its mode) opens the second
          // confirmation at once: the owner stays in the same card, and the elevation window the first commit opened
          // means the second one does not ask for the password again (ADR 0019 §2.2, §3.2).
          if (typeof then === "function") {
            then();
          }
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openTableSideSheet({ group, mode, itemIndex = -1, initialValue = {} }) {
    if (activeSideSheet) {
      activeSideSheet.close();
      activeSideSheet = null;
    }
    const isList = mode === "list-add" || mode === "list-edit";
    const schema = isList ? group.itemSchema : group.entrySchema;
    const title =
      mode === "list-edit"
        ? t("settings.sheetEditItemTitle", { group: groupHeadingLabel(group) })
        : mode === "list-add"
          ? t("settings.sheetAddItemTitle", { group: groupHeadingLabel(group) })
          : t("settings.sheetAddEntryTitle", { group: groupHeadingLabel(group) });

    const form = document.createElement("form");
    form.className = "agm-decision-form";
    form.noValidate = true;

    let entryNameInput = null;
    let entryNameField = null;
    if (mode === "map-add") {
      entryNameInput = document.createElement("input");
      entryNameInput.type = "text";
      entryNameInput.className = "agm-input agm-mono";
      entryNameInput.autocomplete = "off";
      entryNameInput.spellcheck = false;
      entryNameInput.placeholder = t("settings.mapEntryNamePlaceholder");
      entryNameField = field(t("settings.mapEntryNameLabel"), entryNameInput, {
        id: "agm-sheet-map-entry-name",
        help: t("settings.mapEntryNameHelp"),
      });
      form.appendChild(entryNameField);
    }

    const schemaForm = renderSchemaForm(schema, initialValue, {
      idPrefix: `agm-sheet-${group.table.replace(/[^a-zA-Z0-9_-]/g, "-")}`,
      table: group.table,
    });
    form.appendChild(schemaForm.element);

    function handleSubmit() {
      let entryName = "";
      if (mode === "map-add" && entryNameInput && entryNameField) {
        entryNameField.clearError();
        entryName = (entryNameInput.value || "").trim();
        if (!entryName) {
          entryNameField.setError(t("settings.errorRequiredField"));
          entryNameInput.focus();
          return;
        }
        if (group.entries && Object.prototype.hasOwnProperty.call(group.entries, entryName)) {
          entryNameField.setError(t("settings.errorDuplicateEntry", { name: entryName }));
          entryNameInput.focus();
          return;
        }
      }
      const collected = schemaForm.collect();
      if (!collected.ok) {
        if (collected.firstInvalidFocus) {
          collected.firstInvalidFocus.focus();
        }
        return;
      }

      if (mode === "list-add") {
        const nextItems = [...(group.listItems || []), collected.value];
        openConfigDecision(
          DECISION_FAMILIES.CONFIG_SET_TABLE,
          buildConfigSetTablePayload(group.table, nextItems)
        );
      } else if (mode === "list-edit" && itemIndex >= 0) {
        const nextItems = (group.listItems || []).map((item, idx) =>
          idx === itemIndex ? collected.value : item
        );
        openConfigDecision(
          DECISION_FAMILIES.CONFIG_SET_TABLE,
          buildConfigSetTablePayload(group.table, nextItems)
        );
      } else if (mode === "map-add") {
        const nextEntries = {
          ...(group.entries || {}),
          [entryName]: collected.value,
        };
        openConfigDecision(
          DECISION_FAMILIES.CONFIG_SET_TABLE,
          buildConfigSetTablePayload(group.table, nextEntries)
        );
      }
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      handleSubmit();
    });

    const sheet = sideSheet(
      title,
      form,
      [
        button(t("common.cancel"), {
          kind: "secondary",
          onClick: () => sheet.close(),
        }),
        button(t("settings.save"), {
          kind: "primary",
          iconName: "lock",
          onClick: () => handleSubmit(),
        }),
      ],
      {
        subtitle: group.table,
        subtitleMono: true,
        onClose: () => {
          if (activeSideSheet === sheet) {
            activeSideSheet = null;
          }
        },
      }
    );
    activeSideSheet = sheet;
    sheet.open();
    window.queueMicrotask(() => {
      if (entryNameInput && entryNameInput.isConnected) {
        entryNameInput.focus();
      } else {
        schemaForm.focusFirst();
      }
    });
  }

  function renderAdvisorAndPolicy() {
    advisorSlot.replaceChildren(
      renderAdvisorSection({
        agentsModel,
        modelsModel,
        advisorState,
        settingsRaw: rawSettingsDoc,
        onSave: (payload) => {
          openConfigDecision(DECISION_FAMILIES.ADVISOR_SET, payload, { notifyAdvisor: true });
        },
        onConfigSet: (key, value, options) => {
          openConfigDecision(
            DECISION_FAMILIES.CONFIG_SET,
            buildConfigSetPayload(key, value),
            { notifyAdvisor: true, then: options && options.then ? options.then : null }
          );
        },
      })
    );

    applyPolicySlot.replaceChildren(
      renderApplyPolicyCard({
        projectKey: null,
        policyModel: globalApplyPolicy,
        idPrefix: "agm-global-apply-policy",
        onSave: (payload) => {
          openConfigDecision(DECISION_FAMILIES.APPLY_POLICY_SET, payload);
        },
        onRemove: (payload) => {
          openConfigDecision(DECISION_FAMILIES.APPLY_POLICY_REMOVE, payload);
        },
      })
    );

    notificationsSlot.replaceChildren(
      renderNotificationsSection({
        notificationsModel,
        onWebhookSet: () => {
          if (activeWebhookDialog) {
            activeWebhookDialog.close();
            activeWebhookDialog = null;
          }
          activeWebhookDialog = openWebhookSetDialog({
            currentFormat: notificationsModel ? notificationsModel.format : "",
            onSet: (url, format) => {
              openConfigDecision(
                DECISION_FAMILIES.NOTIFY_WEBHOOK_SET,
                buildNotifyWebhookSetPayload(url, format)
              );
            },
            onClose: () => {
              activeWebhookDialog = null;
            },
          });
        },
        onWebhookRemove: () => {
          openConfigDecision(
            DECISION_FAMILIES.NOTIFY_WEBHOOK_REMOVE,
            buildNotifyWebhookRemovePayload()
          );
        },
      })
    );

    integrationsSlot.replaceChildren(
      renderIntegrationsSection({
        mcpModel: mcpClientsModel,
        embeddingsModel,
        onMcpRegister: (client, name) => {
          openConfigDecision(
            DECISION_FAMILIES.MCP_REGISTER,
            buildMcpRegisterPayload(client, name)
          );
        },
        onMcpRevoke: (name) => {
          openConfigDecision(DECISION_FAMILIES.MCP_REVOKE, buildMcpRevokePayload(name));
        },
        onEmbeddingsSet: (provider, model) => {
          openConfigDecision(
            DECISION_FAMILIES.EMBEDDINGS_SET,
            buildEmbeddingsSetPayload(provider, model)
          );
        },
        onEmbeddingsProviderSet: (form) => {
          openConfigDecision(
            DECISION_FAMILIES.EMBEDDINGS_PROVIDER_SET,
            buildEmbeddingsProviderSetPayload(form)
          );
        },
        onEmbeddingsProviderRemove: () => {
          openConfigDecision(
            DECISION_FAMILIES.EMBEDDINGS_PROVIDER_REMOVE,
            buildEmbeddingsProviderRemovePayload()
          );
        },
      })
    );
  }

  function renderConfigGroups() {
    if (!state) {
      return;
    }
    configDirty = false; // every way out of here replaces the forms

    configMeta.textContent =
      state.modifiedCount > 0
        ? t("settings.modifiedSummary", {
            modified: formatNumber(state.modifiedCount),
            total: formatNumber(state.count),
          })
        : t("settings.allDefaultsSummary", { total: formatNumber(state.count) });

    if (!state.groups || state.groups.length === 0) {
      indexNav.replaceChildren();
      groupsContainer.replaceChildren(
        empty(t("settings.emptyTitle"), t("settings.emptyBody"), null, { iconName: "settings" })
      );
      return;
    }

    const filteredGroups = filterSettingsGroups(state.groups, searchQuery, (group, dottedKey) => {
      if (dottedKey) {
        return settingHumanLabel(dottedKey);
      }
      return group ? groupHeadingLabel(group) : "";
    });

    const fullGroupByTable = new Map(state.groups.map((g) => [g.table, g]));

    // Render sticky left group index.
    const indexList = document.createElement("ul");
    indexList.className = "agm-settings-index-list";
    for (const group of filteredGroups) {
      const li = document.createElement("li");
      const linkBtn = document.createElement("button");
      linkBtn.type = "button";
      linkBtn.className = "agm-settings-index-btn";

      const nameSpan = document.createElement("span");
      nameSpan.className = "agm-settings-index-name agm-truncate";
      nameSpan.textContent = groupHeadingLabel(group);
      linkBtn.appendChild(nameSpan);

      const countVal =
        group.kind === SETTING_GROUP_KINDS.LIST
          ? group.listItems.length
          : group.kind === SETTING_GROUP_KINDS.MAP
            ? Object.keys(group.entries || {}).length
            : group.items.length;
      const countSpan = document.createElement("span");
      countSpan.className = "agm-settings-index-count agm-tabular";
      countSpan.textContent = formatNumber(countVal);
      linkBtn.appendChild(countSpan);

      linkBtn.addEventListener("click", () => {
        if (collapsedGroups.has(group.table)) {
          collapsedGroups.delete(group.table);
          renderConfigGroups();
        }
        const targetEl = document.getElementById(
          `agm-settings-group-${group.table.replace(/[^a-zA-Z0-9_-]/g, "-")}`
        );
        if (targetEl && typeof targetEl.scrollIntoView === "function") {
          targetEl.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });

      li.appendChild(linkBtn);
      indexList.appendChild(li);
    }
    indexNav.replaceChildren(indexList);

    if (filteredGroups.length === 0) {
      groupsContainer.replaceChildren(
        empty(
          t("settings.searchNoMatchesTitle"),
          t("settings.searchNoMatchesBody"),
          button(t("findings.clearFilters"), {
            kind: "secondary",
            onClick: () => {
              searchQuery = "";
              searchInput.value = "";
              clearSearchBtn.classList.add("agm-hidden");
              renderConfigGroups();
            },
          }),
          { iconName: "settings" }
        )
      );
      return;
    }

    const fragment = document.createDocumentFragment();
    const isSearching = Boolean(searchQuery.trim());

    for (const group of filteredGroups) {
      const fullGroup = fullGroupByTable.get(group.table) || group;
      const isCollapsed = !isSearching && collapsedGroups.has(group.table);
      const groupDomId = `agm-settings-group-${group.table.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
      const bodyDomId = `${groupDomId}-body`;

      const groupWrap = document.createElement("section");
      groupWrap.id = groupDomId;
      groupWrap.className = isCollapsed
        ? "agm-settings-group agm-settings-group--collapsed"
        : "agm-settings-group";

      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "agm-settings-group-toggle";
      toggleBtn.setAttribute("aria-expanded", isCollapsed ? "false" : "true");
      toggleBtn.setAttribute("aria-controls", bodyDomId);
      toggleBtn.addEventListener("click", () => {
        if (collapsedGroups.has(group.table)) {
          collapsedGroups.delete(group.table);
        } else {
          collapsedGroups.add(group.table);
        }
        renderConfigGroups();
      });

      const chev = document.createElement("span");
      chev.className = "agm-settings-group-chevron";
      chev.setAttribute("aria-hidden", "true");
      chev.appendChild(icon(isCollapsed ? "chevron-right" : "chevron-down", { size: 16 }));
      toggleBtn.appendChild(chev);

      const titleText = document.createElement("h3");
      titleText.className = "agm-settings-group-title";
      titleText.textContent = groupHeadingLabel(group);
      toggleBtn.appendChild(titleText);

      const tableTag = document.createElement("span");
      tableTag.className = "agm-list-meta agm-mono";
      tableTag.textContent =
        group.kind === SETTING_GROUP_KINDS.LIST ? `[[${group.table}]]` : `[${group.table}]`;
      toggleBtn.appendChild(tableTag);

      const groupBadges = document.createElement("span");
      groupBadges.className = "agm-settings-group-badges";
      if (group.kind === SETTING_GROUP_KINDS.KEYS && group.modifiedCount > 0) {
        groupBadges.appendChild(
          badge(t("settings.groupModifiedBadge", { count: formatNumber(group.modifiedCount) }), {
            tone: "warning",
            icon: "alert-circle",
          })
        );
      }
      const itemCount =
        group.kind === SETTING_GROUP_KINDS.LIST
          ? group.listItems.length
          : group.kind === SETTING_GROUP_KINDS.MAP
            ? Object.keys(group.entries || {}).length
            : group.items.length;
      groupBadges.appendChild(
        badge(formatNumber(itemCount), { tone: "neutral" })
      );
      toggleBtn.appendChild(groupBadges);

      groupWrap.appendChild(toggleBtn);

      if (!isCollapsed) {
        const bodyEl = document.createElement("div");
        bodyEl.id = bodyDomId;
        bodyEl.className = "agm-settings-group-body";

        if (group.kind === SETTING_GROUP_KINDS.LIST) {
          bodyEl.appendChild(
            renderListGroupBody(group, fullGroup, {
              onOpenSheet: openTableSideSheet,
              onSaveTable: (tableName, nextValue) => {
                openConfigDecision(
                  DECISION_FAMILIES.CONFIG_SET_TABLE,
                  buildConfigSetTablePayload(tableName, nextValue)
                );
              },
            })
          );
        } else if (group.kind === SETTING_GROUP_KINDS.MAP) {
          bodyEl.appendChild(
            renderMapGroupBody(group, fullGroup, {
              onOpenSheet: openTableSideSheet,
              onSaveTable: (tableName, nextValue) => {
                openConfigDecision(
                  DECISION_FAMILIES.CONFIG_SET_TABLE,
                  buildConfigSetTablePayload(tableName, nextValue)
                );
              },
            })
          );
        } else {
          bodyEl.appendChild(
            renderKeysGroupBody(group, {
              editingKey,
              onToggleEdit: (key) => {
                editingKey = editingKey === key ? null : key;
                renderConfigGroups();
              },
              onCancelEdit: () => {
                editingKey = null;
                renderConfigGroups();
              },
              onSave: (row, nextValue) => {
                openConfigDecision(
                  DECISION_FAMILIES.CONFIG_SET,
                  buildConfigSetPayload(row.key, nextValue)
                );
              },
              onReset: (row) => {
                openConfigDecision(
                  DECISION_FAMILIES.CONFIG_RESET,
                  buildConfigResetPayload(row.key)
                );
              },
            })
          );
        }
        groupWrap.appendChild(bodyEl);
      }

      fragment.appendChild(groupWrap);
    }

    groupsContainer.replaceChildren(fragment);
  }

  function renderConfig() {
    if (!state) {
      return;
    }
    if (configSlot.firstElementChild !== configSection) {
      configSlot.replaceChildren(configSection);
    }
    renderConfigGroups();
  }

  let loadError = null;

  function clearLoadError() {
    if (loadError) {
      loadError.remove();
      loadError = null;
    }
  }

  function renderError(error) {
    clearLoadError();
    const detailText =
      error instanceof ApiError && error.status === 400 && error.message
        ? `${t("settings.loadErrorBody")} (${error.message})`
        : t("settings.loadErrorBody");
    const banner = errorBanner(t("settings.loadErrorTitle"), detailText, () =>
      load({ userTriggered: true })
    );
    loadError = banner;
    if (state) {
      // What is shown stays as it is: a form may hold text that is not saved.
      configSlot.prepend(banner);
    } else {
      configSlot.replaceChildren(banner);
    }
  }

  async function load({ userTriggered = false, reason = "" } = {}) {
    if (destroyed) {
      return;
    }
    if (reason && activeController) {
      // A periodic read never restarts the one that is running: on a slow computer none would ever end.
      eventDuringRead = eventDuringRead || reason !== "poll";
      return;
    }
    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;

    if (userTriggered) {
      refreshBtn.disabled = true;
      refreshBtn.setAttribute("aria-busy", "true");
    }

    try {
      const [settingsRaw, agentsRaw, modelsRaw, advisorStateRaw, policyRaw, statusRaw, mcpRaw, webhookRaw] =
        await Promise.all([
          getSettings({ signal: controller.signal }),
          getAgents({ signal: controller.signal }).catch(() => null),
          getModels({ signal: controller.signal }).catch(() => null),
          getAdvisorState({ signal: controller.signal }).catch(() => null),
          getApplyPolicy({}, { signal: controller.signal }).catch(() => null),
          getStatus({ signal: controller.signal }).catch(() => null),
          getMcpClients({ signal: controller.signal }).catch(() => null),
          getNotificationsWebhook({ signal: controller.signal }).catch(() => null),
        ]);
      if (destroyed || activeController !== controller) {
        return;
      }
      rawSettingsDoc = settingsRaw;
      state = mapSettingsDocument(settingsRaw);
      agentsModel = agentsRaw ? mapAgentsDocument(agentsRaw) : null;
      modelsModel = modelsRaw ? mapModelsDocument(modelsRaw) : null;
      advisorState = advisorStateRaw ? mapAdvisorState(advisorStateRaw) : null;
      globalApplyPolicy = mapApplyPolicyDocument(
        policyRaw || (settingsRaw && settingsRaw.apply_policy ? settingsRaw.apply_policy : null),
        null
      );
      mcpClientsModel = mapMcpClientsDocument(
        mcpRaw ||
          (statusRaw && (statusRaw.mcp_clients || statusRaw.mcp)) ||
          (settingsRaw && (settingsRaw.mcp_clients || settingsRaw.mcp)) ||
          null
      );
      embeddingsModel = mapEmbeddingsDocument(
        statusRaw && statusRaw.embeddings ? statusRaw.embeddings : null
      );
      // The webhook, identified by its scheme and host only (ADR 0019 §2.4).
      notificationsModel = mapNotificationsDocument(webhookRaw);

      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(new Date()) });
      clearLoadError();
      // Not even a manual refresh takes a form away from the folder window that will answer it.
      const redrawNow = userTriggered || redrawSlots;
      redrawSlots = false; // asked for once: a later background read must not undo what the folder window brought
      if ((redrawNow && !folderWindowOpen()) || !slotsBusy()) {
        slotsDirty = false;
        renderAdvisorAndPolicy();
      }
      if (userTriggered || redrawConfig || (editingKey === null && !configBusy())) {
        if (userTriggered) {
          editingKey = null;
        }
        redrawConfig = false;
        renderConfig();
      }
      if (userTriggered) {
        toast(t("toast.refreshed"), { tone: "info", duration: 2500 });
      }
    } catch (error) {
      if (destroyed || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      renderError(error);
    } finally {
      if (activeController === controller) {
        activeController = null;
        if (eventDuringRead && !destroyed) {
          eventDuringRead = false;
          load({ reason: "event" }); // what happened meanwhile may not be in the answer that just came
        }
      }
      if (userTriggered && !destroyed) {
        refreshBtn.disabled = false;
        refreshBtn.removeAttribute("aria-busy");
      }
    }
  }

  configSlot.replaceChildren(skeleton({ rows: 8, label: t("settings.loading") }));
  load({ userTriggered: false });

  const live = createLiveRefresh((reason) => load({ reason }), {
    eventBus: context.eventBus,
    eventTypes: ["job"],
  });

  return {
    element: container,
    wide: true,
    refresh() {
      return load({ userTriggered: false });
    },
    destroy() {
      destroyed = true;
      live.destroy();
      unsubElevation();
      closePathInputs(container);
      if (activeDecisionDialog) {
        activeDecisionDialog.close();
        activeDecisionDialog = null;
      }
      if (activeElevateDialog) {
        activeElevateDialog.close();
        activeElevateDialog = null;
      }
      if (activeWebhookDialog) {
        activeWebhookDialog.close();
        activeWebhookDialog = null;
      }
      if (activeSideSheet) {
        activeSideSheet.close();
        activeSideSheet = null;
      }
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
    },
  };
}
