/**
 * APPLY auto-approval policy card component (ADR 0019 §2.1, docs/gui-design.md).
 *
 * Rendered on both:
 * - Project detail -> Settings tab (scoped to one project_key)
 * - Settings screen (global default policy for all projects, '*')
 *
 * Supports all `agimaestro apply-policy set` fields, renders a live summary of
 * what the policy would auto-approve plus an on-demand server preview via
 * POST /ui/api/ops/preview, and routes Save (`apply_policy.set`) and Remove
 * (`apply_policy.remove`) through the critical decision dialog.
 */

import { ApiError, previewOperation } from "../api.js";
import { formatDateTime, formatNumber, t } from "../i18n.js";
import {
  APPLY_POLICY_EVIDENCE_CLASSES,
  APPLY_POLICY_GLOBAL_KEY,
  APPLY_POLICY_INT_MAX,
  APPLY_POLICY_INT_MIN,
  APPLY_POLICY_SEVERITIES,
  createApplyPolicyDraft,
  validateApplyPolicyDraft,
} from "../models/apply-policy.js";
import {
  DECISION_FAMILIES,
  buildApplyPolicyRemovePayload,
  buildApplyPolicySetPayload,
  mapDecisionPreview,
} from "../models/decisions.js";
import { badge } from "./badge.js";
import { button } from "./button.js";
import { card } from "./card.js";
import { chipsInput } from "./chips-input.js";
import { field } from "./field.js";
import { icon } from "./icon.js";

function policySourceBadge(source, projectKey) {
  if (!source || source === "default") {
    return badge(t("applyPolicy.sourceDefault"), { tone: "neutral", icon: "info-circle" });
  }
  if (source === APPLY_POLICY_GLOBAL_KEY) {
    return badge(t("applyPolicy.sourceGlobal"), { tone: "accent", icon: "settings" });
  }
  if (projectKey && source === projectKey) {
    return badge(t("applyPolicy.sourceProject"), { tone: "info", icon: "folder" });
  }
  return badge(source, { tone: "warning", icon: "alert-triangle" });
}

function buildSwitchField(id, labelText, helpText, checked, onChange) {
  const wrap = document.createElement("div");
  wrap.className = "agm-toggle-field agm-toggle-field--inline";

  const info = document.createElement("div");
  info.className = "agm-toggle-info";
  const label = document.createElement("label");
  label.className = "agm-field-label";
  label.htmlFor = id;
  label.textContent = labelText;
  info.appendChild(label);
  if (helpText) {
    const help = document.createElement("div");
    help.className = "agm-field-help";
    help.textContent = helpText;
    info.appendChild(help);
  }

  const control = document.createElement("label");
  control.className = "agm-toggle";
  control.htmlFor = id;

  const input = document.createElement("input");
  input.id = id;
  input.type = "checkbox";
  input.className = "agm-toggle-input";
  input.setAttribute("role", "switch");
  input.checked = Boolean(checked);

  const track = document.createElement("span");
  track.className = "agm-toggle-track";
  track.setAttribute("aria-hidden", "true");
  const thumb = document.createElement("span");
  thumb.className = "agm-toggle-thumb";
  track.appendChild(thumb);

  const stateText = document.createElement("span");
  stateText.className = "agm-toggle-state";
  stateText.textContent = input.checked ? t("common.yes") : t("common.no");

  input.addEventListener("change", () => {
    stateText.textContent = input.checked ? t("common.yes") : t("common.no");
    onChange(input.checked);
  });

  control.appendChild(input);
  control.appendChild(track);
  control.appendChild(stateText);
  wrap.appendChild(info);
  wrap.appendChild(control);
  return wrap;
}

function buildCheckboxGroup(labelText, choices, selectedValues, idPrefix, helpText, onChange) {
  const fieldset = document.createElement("fieldset");
  fieldset.className = "agm-policy-fieldset";

  const legend = document.createElement("legend");
  legend.className = "agm-field-label";
  legend.textContent = labelText;
  fieldset.appendChild(legend);

  const row = document.createElement("div");
  row.className = "agm-policy-checks";
  const selected = new Set(selectedValues || []);

  for (const choice of choices) {
    const itemId = `${idPrefix}-${choice.toLowerCase()}`;
    const lbl = document.createElement("label");
    lbl.className = "agm-policy-check-pill";
    lbl.htmlFor = itemId;

    const cb = document.createElement("input");
    cb.id = itemId;
    cb.type = "checkbox";
    cb.className = "agm-checkbox";
    cb.checked = selected.has(choice);
    cb.addEventListener("change", () => {
      if (cb.checked) {
        selected.add(choice);
      } else {
        selected.delete(choice);
      }
      onChange(choices.filter((c) => selected.has(c)));
    });

    const span = document.createElement("span");
    span.className = "agm-mono";
    span.textContent = choice;

    lbl.appendChild(cb);
    lbl.appendChild(span);
    row.appendChild(lbl);
  }

  fieldset.appendChild(row);
  if (helpText) {
    const help = document.createElement("div");
    help.className = "agm-field-help";
    help.textContent = helpText;
    fieldset.appendChild(help);
  }
  return fieldset;
}

function renderSummaryLines(wire) {
  const ul = document.createElement("ul");
  ul.className = "agm-policy-preview-list";
  const lines = [];

  if (!wire.enabled) {
    lines.push(t("applyPolicy.summaryDisabled"));
  } else {
    lines.push(
      t("applyPolicy.summaryScope", {
        maxFindings: formatNumber(wire.max_findings),
        maxFiles: formatNumber(wire.max_changed_files),
        maxPerDay: formatNumber(wire.max_per_day),
      })
    );
    lines.push(
      t("applyPolicy.summarySeverities", {
        severities: wire.severities.length > 0 ? wire.severities.join(", ") : t("common.none"),
        evidence: wire.evidence_classes.length > 0 ? wire.evidence_classes.join(", ") : t("common.none"),
      })
    );
    if (wire.allow_single_model_verification) {
      lines.push(t("applyPolicy.summarySingleModelAllowed"));
    } else if (wire.require_family_independence) {
      lines.push(t("applyPolicy.summaryFamilyIndependence"));
    } else {
      lines.push(t("applyPolicy.summaryCrossModelRequired"));
    }
    if (wire.paths_allow.length > 0) {
      lines.push(t("applyPolicy.summaryPathsAllow", { paths: wire.paths_allow.join(", ") }));
    }
    if (wire.paths_deny.length > 0) {
      lines.push(t("applyPolicy.summaryPathsDeny", { paths: wire.paths_deny.join(", ") }));
    }
    if (wire.expires_at) {
      lines.push(t("applyPolicy.summaryExpiresAt", { time: formatDateTime(wire.expires_at) }));
    }
  }

  for (const text of lines) {
    const li = document.createElement("li");
    li.textContent = text;
    ul.appendChild(li);
  }
  return ul;
}

/**
 * Render an APPLY auto-approval policy card.
 *
 * @param {{
 *   projectKey?: string|null,
 *   policyModel: any,
 *   idPrefix?: string,
 *   onSave: (payload: Record<string, any>) => void,
 *   onRemove?: (payload: Record<string, any>) => void,
 * }} options
 * @returns {HTMLElement}
 */
export function renderApplyPolicyCard(options) {
  const projectKey = options && options.projectKey ? String(options.projectKey).trim() : null;
  const policyModel = options.policyModel;
  const idPrefix = options.idPrefix || (projectKey ? `agm-policy-${projectKey}` : "agm-policy-global");
  const draft = createApplyPolicyDraft(policyModel);

  const head = document.createElement("div");
  head.className = "agm-rules-card-head";

  const titleWrap = document.createElement("div");
  titleWrap.className = "agm-cell-stack";
  const heading = document.createElement("h3");
  heading.textContent = projectKey
    ? t("applyPolicy.projectHeading")
    : t("applyPolicy.globalHeading");
  const sub = document.createElement("span");
  sub.className = "agm-section-meta";
  sub.textContent = projectKey
    ? t("applyPolicy.projectSubtitle", { project: projectKey })
    : t("applyPolicy.globalSubtitle");
  titleWrap.appendChild(heading);
  titleWrap.appendChild(sub);
  head.appendChild(titleWrap);

  const badges = document.createElement("div");
  badges.className = "agm-inline-badges";
  badges.appendChild(
    policyModel && policyModel.policy && policyModel.policy.enabled
      ? badge(t("status.enabled"), { tone: "success", icon: "check" })
      : badge(t("status.disabled"), { tone: "neutral", icon: "info-circle" })
  );
  badges.appendChild(policySourceBadge(policyModel ? policyModel.source : "default", projectKey));
  head.appendChild(badges);

  const form = document.createElement("form");
  form.className = "agm-apply-policy-form";
  form.noValidate = true;

  // Preview panel showing what the policy would auto-approve + server preview output.
  const previewBox = document.createElement("div");
  previewBox.className = "agm-apply-policy-preview";
  previewBox.setAttribute("aria-live", "polite");

  const previewHead = document.createElement("div");
  previewHead.className = "agm-apply-policy-preview-head";
  const previewTitle = document.createElement("span");
  previewTitle.className = "agm-apply-policy-preview-title";
  previewTitle.textContent = t("applyPolicy.previewHeading");
  previewHead.appendChild(previewTitle);

  const serverPreviewBtn = button(t("applyPolicy.previewButton"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => runServerPreview(),
  });
  previewHead.appendChild(serverPreviewBtn);
  previewBox.appendChild(previewHead);

  const summarySlot = document.createElement("div");
  const serverPreviewSlot = document.createElement("div");
  serverPreviewSlot.className = "agm-apply-policy-server-preview";
  previewBox.appendChild(summarySlot);
  previewBox.appendChild(serverPreviewSlot);

  function syncSummary() {
    const result = validateApplyPolicyDraft(draft);
    summarySlot.replaceChildren(renderSummaryLines(result.wire));
  }

  let previewController = null;
  async function runServerPreview() {
    const validated = validateApplyPolicyDraft(draft);
    applyFieldErrors(validated.errors);
    if (!validated.ok) {
      return;
    }
    if (previewController) {
      previewController.abort();
    }
    const controller = new AbortController();
    previewController = controller;
    serverPreviewBtn.disabled = true;
    serverPreviewBtn.setAttribute("aria-busy", "true");
    serverPreviewSlot.replaceChildren();
    const loadingEl = document.createElement("div");
    loadingEl.className = "agm-section-meta";
    loadingEl.textContent = t("applyPolicy.previewLoading");
    serverPreviewSlot.appendChild(loadingEl);

    try {
      const payload = buildApplyPolicySetPayload(projectKey, validated.wire);
      const raw = await previewOperation(DECISION_FAMILIES.APPLY_POLICY_SET, payload, {
        signal: controller.signal,
      });
      if (previewController !== controller) {
        return;
      }
      const mapped = mapDecisionPreview(raw);
      serverPreviewSlot.replaceChildren();
      if (mapped && mapped.warnings && mapped.warnings.length > 0) {
        const warn = document.createElement("div");
        warn.className = "agm-banner agm-banner--warning";
        warn.appendChild(icon("alert-triangle", { size: 16 }));
        const warnContent = document.createElement("div");
        warnContent.className = "agm-banner-content";
        for (const text of mapped.warnings) {
          const line = document.createElement("div");
          line.textContent = text;
          warnContent.appendChild(line);
        }
        warn.appendChild(warnContent);
        serverPreviewSlot.appendChild(warn);
      }
      if (mapped && mapped.items && mapped.items.length > 0) {
        const ul = document.createElement("ul");
        ul.className = "agm-decision-items agm-decision-items--compact";
        for (const item of mapped.items) {
          const li = document.createElement("li");
          li.className = "agm-decision-item";
          const main = document.createElement("div");
          main.className = "agm-decision-item-main";
          const lbl = document.createElement("div");
          lbl.className = "agm-decision-item-label";
          lbl.textContent = item.label || item.id || t("common.unknown");
          main.appendChild(lbl);
          if (item.detail) {
            const det = document.createElement("div");
            det.className = "agm-decision-item-detail agm-mono";
            det.textContent = item.detail;
            main.appendChild(det);
          }
          li.appendChild(main);
          if (item.before !== null || item.after !== null) {
            const diff = document.createElement("div");
            diff.className = "agm-decision-diff";
            if (item.before !== null) {
              const b = document.createElement("span");
              b.className = "agm-decision-diff-before";
              b.textContent = item.before;
              diff.appendChild(b);
            }
            if (item.after !== null) {
              const arrow = document.createElement("span");
              arrow.className = "agm-decision-diff-arrow";
              arrow.setAttribute("aria-hidden", "true");
              arrow.textContent = "→";
              diff.appendChild(arrow);
              const a = document.createElement("span");
              a.className = "agm-decision-diff-after";
              a.textContent = item.after;
              diff.appendChild(a);
            }
            li.appendChild(diff);
          }
          ul.appendChild(li);
        }
        serverPreviewSlot.appendChild(ul);
      }
    } catch (error) {
      if (error && error.name === "AbortError") {
        return;
      }
      serverPreviewSlot.replaceChildren();
      const errBanner = document.createElement("div");
      errBanner.className = "agm-banner agm-banner--danger";
      errBanner.appendChild(icon("alert-triangle", { size: 16 }));
      const errContent = document.createElement("div");
      errContent.className = "agm-banner-content";
      const detail =
        error instanceof ApiError && error.data && typeof error.data.message === "string"
          ? error.data.message
          : t("applyPolicy.previewError");
      errContent.textContent = detail;
      errBanner.appendChild(errContent);
      serverPreviewSlot.appendChild(errBanner);
    } finally {
      if (previewController === controller) {
        previewController = null;
      }
      serverPreviewBtn.disabled = false;
      serverPreviewBtn.removeAttribute("aria-busy");
    }
  }

  // Enabled toggle
  form.appendChild(
    buildSwitchField(
      `${idPrefix}-enabled`,
      t("applyPolicy.fieldEnabled"),
      t("applyPolicy.fieldEnabledHelp"),
      draft.enabled,
      (val) => {
        draft.enabled = val;
        syncSummary();
      }
    )
  );

  // Bounded integer limits
  const maxFindingsInput = document.createElement("input");
  maxFindingsInput.type = "number";
  maxFindingsInput.className = "agm-input agm-mono";
  maxFindingsInput.min = String(APPLY_POLICY_INT_MIN);
  maxFindingsInput.max = String(APPLY_POLICY_INT_MAX);
  maxFindingsInput.step = "1";
  maxFindingsInput.value = draft.maxFindingsText;
  const maxFindingsField = field(t("applyPolicy.fieldMaxFindings"), maxFindingsInput, {
    id: `${idPrefix}-max-findings`,
  });

  const maxFilesInput = document.createElement("input");
  maxFilesInput.type = "number";
  maxFilesInput.className = "agm-input agm-mono";
  maxFilesInput.min = String(APPLY_POLICY_INT_MIN);
  maxFilesInput.max = String(APPLY_POLICY_INT_MAX);
  maxFilesInput.step = "1";
  maxFilesInput.value = draft.maxChangedFilesText;
  const maxFilesField = field(t("applyPolicy.fieldMaxChangedFiles"), maxFilesInput, {
    id: `${idPrefix}-max-files`,
  });

  const maxPerDayInput = document.createElement("input");
  maxPerDayInput.type = "number";
  maxPerDayInput.className = "agm-input agm-mono";
  maxPerDayInput.min = String(APPLY_POLICY_INT_MIN);
  maxPerDayInput.max = String(APPLY_POLICY_INT_MAX);
  maxPerDayInput.step = "1";
  maxPerDayInput.value = draft.maxPerDayText;
  const maxPerDayField = field(t("applyPolicy.fieldMaxPerDay"), maxPerDayInput, {
    id: `${idPrefix}-max-per-day`,
  });

  maxFindingsInput.addEventListener("input", () => {
    draft.maxFindingsText = maxFindingsInput.value;
    maxFindingsField.clearError();
    syncSummary();
  });
  maxFilesInput.addEventListener("input", () => {
    draft.maxChangedFilesText = maxFilesInput.value;
    maxFilesField.clearError();
    syncSummary();
  });
  maxPerDayInput.addEventListener("input", () => {
    draft.maxPerDayText = maxPerDayInput.value;
    maxPerDayField.clearError();
    syncSummary();
  });

  const limitsGrid = document.createElement("div");
  limitsGrid.className = "agm-form-grid";
  limitsGrid.appendChild(maxFindingsField);
  limitsGrid.appendChild(maxFilesField);
  limitsGrid.appendChild(maxPerDayField);
  form.appendChild(limitsGrid);

  // Severities & Evidence classes
  form.appendChild(
    buildCheckboxGroup(
      t("applyPolicy.fieldSeverities"),
      APPLY_POLICY_SEVERITIES,
      draft.severities,
      `${idPrefix}-sev`,
      t("applyPolicy.fieldSeveritiesHelp"),
      (next) => {
        draft.severities = next;
        syncSummary();
      }
    )
  );
  form.appendChild(
    buildCheckboxGroup(
      t("applyPolicy.fieldEvidenceClasses"),
      APPLY_POLICY_EVIDENCE_CLASSES,
      draft.evidenceClasses,
      `${idPrefix}-ev`,
      t("applyPolicy.fieldEvidenceClassesHelp"),
      (next) => {
        draft.evidenceClasses = next;
        syncSummary();
      }
    )
  );

  // Chips fields for allow/deny categories, checks, paths
  const chipsGrid = document.createElement("div");
  chipsGrid.className = "agm-form-grid";

  const catAllow = chipsInput({
    id: `${idPrefix}-cat-allow`,
    values: draft.categoriesAllow,
    placeholder: "BUG, MAINTAINABILITY",
    mono: true,
    onChange: (next) => {
      draft.categoriesAllow = next;
      syncSummary();
    },
  });
  chipsGrid.appendChild(field(t("applyPolicy.fieldCategoriesAllow"), catAllow));

  const catDeny = chipsInput({
    id: `${idPrefix}-cat-deny`,
    values: draft.categoriesDeny,
    placeholder: "SECURITY",
    mono: true,
    onChange: (next) => {
      draft.categoriesDeny = next;
      syncSummary();
    },
  });
  chipsGrid.appendChild(field(t("applyPolicy.fieldCategoriesDeny"), catDeny));

  const checksAllow = chipsInput({
    id: `${idPrefix}-checks-allow`,
    values: draft.checksAllow,
    placeholder: "BUG-LOGIC",
    mono: true,
    onChange: (next) => {
      draft.checksAllow = next;
      syncSummary();
    },
  });
  chipsGrid.appendChild(field(t("applyPolicy.fieldChecksAllow"), checksAllow));

  const checksDeny = chipsInput({
    id: `${idPrefix}-checks-deny`,
    values: draft.checksDeny,
    placeholder: "SEC-AUTH",
    mono: true,
    onChange: (next) => {
      draft.checksDeny = next;
      syncSummary();
    },
  });
  chipsGrid.appendChild(field(t("applyPolicy.fieldChecksDeny"), checksDeny));

  const pathsAllow = chipsInput({
    id: `${idPrefix}-paths-allow`,
    values: draft.pathsAllow,
    placeholder: "src/**",
    mono: true,
    onChange: (next) => {
      draft.pathsAllow = next;
      syncSummary();
    },
  });
  chipsGrid.appendChild(field(t("applyPolicy.fieldPathsAllow"), pathsAllow));

  const pathsDeny = chipsInput({
    id: `${idPrefix}-paths-deny`,
    values: draft.pathsDeny,
    placeholder: ".github/**",
    mono: true,
    onChange: (next) => {
      draft.pathsDeny = next;
      syncSummary();
    },
  });
  chipsGrid.appendChild(field(t("applyPolicy.fieldPathsDeny"), pathsDeny));

  form.appendChild(chipsGrid);

  // Expiry ISO timestamp
  const expiresInput = document.createElement("input");
  expiresInput.type = "text";
  expiresInput.className = "agm-input agm-mono";
  expiresInput.autocomplete = "off";
  expiresInput.spellcheck = false;
  expiresInput.placeholder = t("applyPolicy.fieldExpiresPlaceholder");
  expiresInput.value = draft.expiresAtText;
  const expiresField = field(t("applyPolicy.fieldExpiresAt"), expiresInput, {
    id: `${idPrefix}-expires`,
    help: t("applyPolicy.fieldExpiresHelp"),
  });
  expiresInput.addEventListener("input", () => {
    draft.expiresAtText = expiresInput.value;
    expiresField.clearError();
    syncSummary();
  });
  form.appendChild(expiresField);

  // Independence toggles
  form.appendChild(
    buildSwitchField(
      `${idPrefix}-single-model`,
      t("applyPolicy.fieldAllowSingleModel"),
      t("applyPolicy.fieldAllowSingleModelHelp"),
      draft.allowSingleModelVerification,
      (val) => {
        draft.allowSingleModelVerification = val;
        syncSummary();
      }
    )
  );
  form.appendChild(
    buildSwitchField(
      `${idPrefix}-family-indep`,
      t("applyPolicy.fieldRequireFamily"),
      t("applyPolicy.fieldRequireFamilyHelp"),
      draft.requireFamilyIndependence,
      (val) => {
        draft.requireFamilyIndependence = val;
        syncSummary();
      }
    )
  );

  // Preview box
  form.appendChild(previewBox);

  // Actions
  const actionsRow = document.createElement("div");
  actionsRow.className = "agm-settings-form-actions";

  const saveBtn = button(t("applyPolicy.saveButton"), {
    kind: "primary",
    type: "submit",
    iconName: "lock",
  });
  actionsRow.appendChild(saveBtn);

  const canRemove = Boolean(policyModel && policyModel.hasStoredForScope);
  if (canRemove && typeof options.onRemove === "function") {
    actionsRow.appendChild(
      button(t("applyPolicy.removeButton"), {
        kind: "danger",
        iconName: "trash",
        onClick: () => {
          options.onRemove(buildApplyPolicyRemovePayload(projectKey));
        },
      })
    );
  }
  form.appendChild(actionsRow);

  function applyFieldErrors(errors) {
    const rangeMsg = t("applyPolicy.errorBoundedInt", {
      min: formatNumber(APPLY_POLICY_INT_MIN),
      max: formatNumber(APPLY_POLICY_INT_MAX),
    });
    if (errors.max_findings) {
      maxFindingsField.setError(rangeMsg);
    } else {
      maxFindingsField.clearError();
    }
    if (errors.max_changed_files) {
      maxFilesField.setError(rangeMsg);
    } else {
      maxFilesField.clearError();
    }
    if (errors.max_per_day) {
      maxPerDayField.setError(rangeMsg);
    } else {
      maxPerDayField.clearError();
    }
    if (errors.expires_at) {
      expiresField.setError(t("applyPolicy.errorExpiresInvalid"));
    } else {
      expiresField.clearError();
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    // Flush any pending typed text in chips inputs before saving.
    draft.categoriesAllow = catAllow.getValues();
    draft.categoriesDeny = catDeny.getValues();
    draft.checksAllow = checksAllow.getValues();
    draft.checksDeny = checksDeny.getValues();
    draft.pathsAllow = pathsAllow.getValues();
    draft.pathsDeny = pathsDeny.getValues();

    const validated = validateApplyPolicyDraft(draft);
    applyFieldErrors(validated.errors);
    if (!validated.ok) {
      return;
    }
    if (typeof options.onSave === "function") {
      options.onSave(buildApplyPolicySetPayload(projectKey, validated.wire));
    }
  });

  syncSummary();

  return card([head, form], {
    className: "agm-engine-card agm-apply-policy-card",
    tag: "section",
  });
}
