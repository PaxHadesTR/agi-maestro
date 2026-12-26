/**
 * Decision & operation confirmation dialog component (ADR 0018 §3, ADR 0019 §2, docs/gui-design.md).
 *
 * Previews an operation via POST /ui/api/ops/preview, adapts its confirmation
 * to preview.class (routine, critical, or offmachine), shows the client-built
 * localized title, every item (label, detail, before -> after), warnings, an
 * off-machine summary box when class === "offmachine", and for critical or
 * off-machine operations a password field (type="password",
 * autocomplete="current-password", never echoed or stored). Commits via
 * POST /ui/api/ops/commit with the preview_token (and optional proposal_id)
 * and handles state_changed, wrong_password, locked, password_required, and
 * invalid responses.
 *
 * The off-machine sends (`report.upload`, `advisories.export`, `notify.webhook_set`,
 * `notify.webhook_remove`, `engine.rotate_token`) render the send box instead of the
 * download list: what leaves the machine, to whom, and which credential is used, by
 * name only. `advisories.export` first shows a checklist of the run's advisories, the
 * already exported ones disabled.
 */

import {
  ApiError,
  commitOperation as commitDecision,
  previewOperation as previewDecision,
  refreshElevationState,
  setElevatedUntil,
} from "../api.js";
import {
  formatCountdown,
  formatDateTime,
  formatNumber,
  formatTime,
  hasTranslation,
  parseTimestamp,
  t,
} from "../i18n.js";
import {
  DECISION_FAMILIES,
  DISMISS_NOTE_MAX_LENGTH,
  DISMISS_NOTE_MIN_LENGTH,
  DISPATCH_INTENTS,
  DISPATCH_INTENT_DEFAULT,
  DISPATCH_PROMPT_MAX_LENGTH,
  DISPATCH_SEVERITIES,
  DISPATCH_SEVERITY_DEFAULT,
  DISPATCH_TASK_TYPES,
  DISPATCH_TIMEOUT_DEFAULT,
  DISPATCH_TIMEOUT_MAX,
  DISPATCH_TIMEOUT_MIN,
  OPERATION_CLASSES,
  PROPOSAL_PREVIEW_LIMIT,
  REJECT_NOTE_MAX_LENGTH,
  RUNTIME_EXPOSURE_LABEL_KEYS,
  buildAdvisoriesExportPayload,
  buildAuditStartPayload,
  buildModelsDispatchPayload,
  buildModelsMeasurePayload,
  buildModelsProbePayload,
  buildModelsResearchPayload,
  buildModelsSyncPayload,
  buildScheduleDisablePayload,
  buildScheduleSetPayload,
  decisionFamilyTitleKey,
  extractDecisionNextStep,
  extractOffmachineDownloadsSummary,
  extractQuotaPreviewSummary,
  extractSendPreviewSummary,
  isHashPreviewItem,
  isHostCommandPreviewItem,
  isConfirmationPreviewItem,
  isQuotaSpendingOperation,
  isRefusedPreviewItem,
  isRepoTextPreviewItem,
  isSendPreviewFamily,
  mapDecisionInvalidItems,
  mapDecisionPreview,
  normalizeOperationClass,
  operationClassLabelKey,
  webhookHostLabel,
} from "../models/decisions.js";
import { selectDefaultUnmeasuredModels } from "../models/models.js";
import { PROJECT_AUDIT_PROFILES_FALLBACK, hasWaitingReport } from "../models/projects.js";
import { describeSchedule, parseCron, scheduleDisplayName } from "../models/schedule.js";
import { badge } from "./badge.js";
import { button } from "./button.js";
import { dialog } from "./dialog.js";
import { field } from "./field.js";
import { icon } from "./icon.js";
import { schedulePicker } from "./schedule-picker.js";
import { toast } from "./toast.js";

function apiDetailLine(text) {
  const p = document.createElement("p");
  p.className = "agm-api-detail";
  const label = document.createElement("span");
  label.className = "agm-api-detail-label";
  label.textContent = `${t("common.detail")}: `;
  p.appendChild(label);
  p.appendChild(document.createTextNode(text));
  return p;
}

function extractServerMessage(error) {
  if (!error || !error.data || typeof error.data !== "object") {
    return "";
  }
  if (typeof error.data.message === "string" && error.data.message.trim()) {
    return error.data.message.trim();
  }
  if (typeof error.data.detail === "string" && error.data.detail.trim()) {
    return error.data.detail.trim();
  }
  return "";
}

function localizedFamilyTitle(family) {
  const key = decisionFamilyTitleKey(family);
  if (key && hasTranslation(key)) {
    return t(key);
  }
  return family || t("decisions.defaultTitle");
}

function resolveDialogSubtitle(payload, explicitRunId = null) {
  if (payload && typeof payload.run_id === "string" && payload.run_id.trim()) {
    return payload.run_id.trim();
  }
  if (payload && typeof payload.exec_id === "string" && payload.exec_id.trim()) {
    return payload.exec_id.trim();
  }
  if (payload && typeof payload.job_id === "string" && payload.job_id.trim()) {
    return payload.job_id.trim();
  }
  if (payload && typeof payload.action_id === "string" && payload.action_id.trim()) {
    return payload.action_id.trim();
  }
  if (payload && typeof payload.schedule_id === "string" && payload.schedule_id.trim()) {
    return payload.schedule_id.trim();
  }
  if (payload && typeof payload.version_id === "string" && payload.version_id.trim()) {
    return payload.version_id.trim();
  }
  if (payload && typeof payload.table === "string" && payload.table.trim()) {
    return payload.table.trim();
  }
  if (payload && typeof payload.project_key === "string" && payload.project_key.trim()) {
    return payload.project_key.trim();
  }
  if (payload && typeof payload.project === "string" && payload.project.trim()) {
    return payload.project.trim();
  }
  if (payload && typeof payload.key === "string" && payload.key.trim()) {
    return payload.key.trim();
  }
  if (payload && typeof payload.backend === "string" && payload.backend.trim()) {
    const model = typeof payload.model === "string" && payload.model.trim() ? payload.model.trim() : "";
    return model ? `${payload.backend.trim()}:${model}` : payload.backend.trim();
  }
  if (payload && typeof payload.client === "string" && payload.client.trim()) {
    const name = typeof payload.name === "string" && payload.name.trim() ? payload.name.trim() : "";
    return name ? `${payload.client.trim()} · ${name}` : payload.client.trim();
  }
  if (payload && typeof payload.name === "string" && payload.name.trim()) {
    return payload.name.trim();
  }
  if (payload && typeof payload.provider === "string" && payload.provider.trim()) {
    const model = typeof payload.model === "string" && payload.model.trim() ? payload.model.trim() : "";
    return model ? `${payload.provider.trim()}:${model}` : payload.provider.trim();
  }
  if (payload && Array.isArray(payload.tools) && payload.tools.length > 0) {
    return payload.tools.map((v) => String(v || "").trim()).filter(Boolean).join(", ");
  }
  if (typeof explicitRunId === "string" && explicitRunId.trim()) {
    return explicitRunId.trim();
  }
  return "";
}

/**
 * Build a localized client-side title for a decision dialog or proposal card
 * from the decision family and item count (never using the server's title).
 */
export function formatDecisionTitle(family, payload = null, preview = null) {
  if (family === DECISION_FAMILIES.FINDINGS_DECIDE) {
    const decisions =
      payload && Array.isArray(payload.decisions) ? payload.decisions : [];
    const previewItems =
      preview && Array.isArray(preview.items) ? preview.items : [];
    const count = previewItems.length || decisions.length;
    const payloadKinds = decisions
      .map((item) => String(item && item.decision ? item.decision : "").toUpperCase())
      .filter(Boolean);
    const kinds =
      payloadKinds.length > 0
        ? payloadKinds
        : previewItems
            .map((item) => String(item && item.after ? item.after : "").toUpperCase())
            .filter(Boolean);
    const uniqueKinds = new Set(kinds);
    const countStr = formatNumber(count);
    if (count > 0 && uniqueKinds.size === 1) {
      const only = Array.from(uniqueKinds)[0];
      if (only === "APPLY") {
        return count === 1
          ? t("decisions.titleApplyOne")
          : t("decisions.titleApply", { count: countStr });
      }
      if (only === "DEFER") {
        return count === 1
          ? t("decisions.titleDeferOne")
          : t("decisions.titleDefer", { count: countStr });
      }
      if (only === "DISMISS") {
        return count === 1
          ? t("decisions.titleDismissOne")
          : t("decisions.titleDismiss", { count: countStr });
      }
      if (only === "SKIP") {
        return count === 1
          ? t("decisions.titleSkipOne")
          : t("decisions.titleSkip", { count: countStr });
      }
    }
    if (count > 0) {
      return count === 1
        ? t("decisions.titleDecideOne")
        : t("decisions.titleDecide", { count: countStr });
    }
  }
  if (family === DECISION_FAMILIES.EXECUTION_AUTHORIZE) {
    const previewItems =
      preview && Array.isArray(preview.items) ? preview.items : [];
    const count = previewItems.length;
    if (count > 0) {
      return count === 1
        ? t("decisions.titleExecutionAuthorizeOne")
        : t("decisions.titleExecutionAuthorize", { count: formatNumber(count) });
    }
  }
  if (family === DECISION_FAMILIES.EXECUTION_RESUME) {
    return localizedFamilyTitle(family);
  }
  if (family === DECISION_FAMILIES.DELIVERY_START) {
    return localizedFamilyTitle(family);
  }
  if (family === DECISION_FAMILIES.PROJECT_SETTINGS) {
    const previewItems =
      preview && Array.isArray(preview.items) ? preview.items : [];
    const changesObj =
      payload && payload.changes && typeof payload.changes === "object" && !Array.isArray(payload.changes)
        ? payload.changes
        : null;
    const count = previewItems.length || (changesObj ? Object.keys(changesObj).length : 0);
    if (count > 0) {
      return count === 1
        ? t("decisions.titleProjectSettingsOne")
        : t("decisions.titleProjectSettings", { count: formatNumber(count) });
    }
    return localizedFamilyTitle(family);
  }
  if (
    family === DECISION_FAMILIES.CONFIG_SET ||
    family === DECISION_FAMILIES.CONFIG_RESET ||
    family === DECISION_FAMILIES.CONFIG_SET_TABLE
  ) {
    return localizedFamilyTitle(family);
  }
  if (family === DECISION_FAMILIES.ROUTING_AUTO_APPROVE) {
    const rawState = payload ? payload.state : null;
    const normState =
      rawState === true
        ? "on"
        : rawState === false
          ? "off"
          : String(rawState || "").trim().toLowerCase();
    if (normState === "on") {
      return t("decisions.titleRoutingAutoApproveOn");
    }
    if (normState === "off") {
      return t("decisions.titleRoutingAutoApproveOff");
    }
  }
  if (family === DECISION_FAMILIES.MAINTENANCE_PRUNE) {
    if (payload && payload.dry_run === true) {
      return t("decisions.titleMaintenancePruneDryRun");
    }
    if (payload && payload.dry_run === false) {
      return t("decisions.titleMaintenancePruneApply");
    }
    return localizedFamilyTitle(family);
  }
  if (family === DECISION_FAMILIES.VERIFICATION_RECOVER) {
    const action = payload && typeof payload.action === "string" ? payload.action.trim().toLowerCase() : "";
    if (action === "requeue") {
      return t("decisions.titleVerificationRequeue");
    }
    return localizedFamilyTitle(family);
  }
  if (family === DECISION_FAMILIES.NOTIFY_WEBHOOK_SET) {
    // The title names the host only: the address's path and query never reach the page (ADR 0019 §2.4).
    const origin = webhookHostLabel(payload ? payload.url : "");
    if (origin) {
      return t("decisions.titleWebhookSet", { origin });
    }
    return localizedFamilyTitle(family);
  }
  return localizedFamilyTitle(family);
}

function resolveActionLabel(family, payload, preview, explicitLabel) {
  if (typeof explicitLabel === "string" && explicitLabel.trim()) {
    return explicitLabel.trim();
  }
  if (family === DECISION_FAMILIES.FINDINGS_DECIDE) {
    const decisions =
      payload && Array.isArray(payload.decisions) ? payload.decisions : [];
    const count = decisions.length || (preview && Array.isArray(preview.items) ? preview.items.length : 0);
    const uniqueKinds = new Set(
      decisions.map((item) => String(item && item.decision ? item.decision : "").toUpperCase()).filter(Boolean)
    );
    const countStr = formatNumber(count);
    if (uniqueKinds.size === 1) {
      const only = Array.from(uniqueKinds)[0];
      if (only === "APPLY") {
        return count === 1
          ? t("decisions.actionApplyOne")
          : t("decisions.actionApply", { count: countStr });
      }
      if (only === "DEFER") {
        return count === 1
          ? t("decisions.actionDeferOne")
          : t("decisions.actionDefer", { count: countStr });
      }
      if (only === "DISMISS") {
        return count === 1
          ? t("decisions.actionDismissOne")
          : t("decisions.actionDismiss", { count: countStr });
      }
      if (only === "SKIP") {
        return count === 1
          ? t("decisions.actionSkipOne")
          : t("decisions.actionSkip", { count: countStr });
      }
    }
    if (count > 0) {
      return count === 1
        ? t("decisions.actionDecideOne")
        : t("decisions.actionDecide", { count: countStr });
    }
  }
  if (family === DECISION_FAMILIES.FINDINGS_UNMERGE) {
    return t("decisions.actionUnmerge");
  }
  if (family === DECISION_FAMILIES.LEARNING_UNDO) {
    return t("decisions.actionLearningUndo");
  }
  if (family === DECISION_FAMILIES.EXECUTION_AUTHORIZE) {
    const count = preview && Array.isArray(preview.items) ? preview.items.length : 0;
    if (count === 1) {
      return t("decisions.actionExecutionAuthorizeOne");
    }
    if (count > 1) {
      return t("decisions.actionExecutionAuthorize", { count: formatNumber(count) });
    }
    return t("decisions.actionExecutionAuthorizeGeneric");
  }
  if (family === DECISION_FAMILIES.EXECUTION_RESUME) {
    return t("decisions.actionExecutionResume");
  }
  if (family === DECISION_FAMILIES.DELIVERY_START) {
    return t("decisions.actionDeliveryStart");
  }
  if (family === DECISION_FAMILIES.PROJECT_SETTINGS) {
    return t("decisions.actionProjectSettings");
  }
  if (family === DECISION_FAMILIES.CONFIG_SET) {
    return t("decisions.actionConfigSet");
  }
  if (family === DECISION_FAMILIES.CONFIG_RESET) {
    return t("decisions.actionConfigReset");
  }
  if (family === DECISION_FAMILIES.CONFIG_SET_TABLE) {
    return t("decisions.actionConfigSetTable");
  }
  if (family === DECISION_FAMILIES.SCHEDULE_SET) {
    return t("decisions.actionScheduleSet");
  }
  if (family === DECISION_FAMILIES.SCHEDULE_ENABLE) {
    return t("decisions.actionScheduleEnable");
  }
  if (family === DECISION_FAMILIES.SCHEDULE_DISABLE) {
    return t("decisions.actionScheduleDisable");
  }
  if (family === DECISION_FAMILIES.PROJECT_REGISTER) {
    return t("decisions.actionProjectRegister");
  }
  if (family === DECISION_FAMILIES.PROJECT_REMOVE) {
    return t("decisions.actionProjectRemove");
  }
  if (family === DECISION_FAMILIES.APPLY_POLICY_SET) {
    return t("decisions.actionApplyPolicySet");
  }
  if (family === DECISION_FAMILIES.APPLY_POLICY_REMOVE) {
    return t("decisions.actionApplyPolicyRemove");
  }
  if (family === DECISION_FAMILIES.ADVISOR_SET) {
    return t("decisions.actionAdvisorSet");
  }
  if (family === DECISION_FAMILIES.ROUTING_PROPOSAL_APPROVE) {
    return t("decisions.actionRoutingProposalApprove");
  }
  if (family === DECISION_FAMILIES.ROUTING_PROPOSAL_REJECT) {
    return t("decisions.actionRoutingProposalReject");
  }
  if (family === DECISION_FAMILIES.ROUTING_RESTORE) {
    return t("decisions.actionRoutingRestore");
  }
  if (family === DECISION_FAMILIES.ROUTING_DEACTIVATE) {
    return t("decisions.actionRoutingDeactivate");
  }
  if (family === DECISION_FAMILIES.ROUTING_AUTO_APPROVE) {
    const rawState = payload ? payload.state : null;
    const normState =
      rawState === true
        ? "on"
        : rawState === false
          ? "off"
          : String(rawState || "").trim().toLowerCase();
    if (normState === "on") {
      return t("decisions.actionRoutingAutoApproveOn");
    }
    if (normState === "off") {
      return t("decisions.actionRoutingAutoApproveOff");
    }
    return t("decisions.actionRoutingAutoApprove");
  }
  if (family === DECISION_FAMILIES.RUBRICS_APPROVE) {
    return t("decisions.actionRubricsApprove");
  }
  if (family === DECISION_FAMILIES.RUBRICS_REVOKE) {
    return t("decisions.actionRubricsRevoke");
  }
  if (family === DECISION_FAMILIES.SUPPRESSIONS_APPROVE) {
    return t("decisions.actionSuppressionsApprove");
  }
  if (family === DECISION_FAMILIES.SUPPRESSIONS_REVOKE) {
    return t("decisions.actionSuppressionsRevoke");
  }
  if (family === DECISION_FAMILIES.LEARNING_DISABLE) {
    return t("decisions.actionLearningDisable");
  }
  if (family === DECISION_FAMILIES.LEARNING_ENABLE) {
    return t("decisions.actionLearningEnable");
  }
  if (family === DECISION_FAMILIES.AUDIT_START) {
    return t("decisions.actionAuditStart");
  }
  if (family === DECISION_FAMILIES.SCHEDULE_RUN_NOW) {
    return t("decisions.actionScheduleRunNow");
  }
  if (family === DECISION_FAMILIES.JOBS_CANCEL) {
    return t("decisions.actionJobsCancel");
  }
  if (family === DECISION_FAMILIES.JOBS_RESUME) {
    return t("decisions.actionJobsResume");
  }
  if (family === DECISION_FAMILIES.VERIFICATION_RECOVER) {
    const action = payload && typeof payload.action === "string" ? payload.action.trim().toLowerCase() : "";
    if (action === "requeue") {
      return t("decisions.actionVerificationRequeue");
    }
    return t("decisions.actionVerificationRecover");
  }
  if (family === DECISION_FAMILIES.MAINTENANCE_BACKUP) {
    return t("decisions.actionMaintenanceBackup");
  }
  if (family === DECISION_FAMILIES.MAINTENANCE_INTEGRITY_CHECK) {
    return t("decisions.actionMaintenanceIntegrityCheck");
  }
  if (family === DECISION_FAMILIES.MAINTENANCE_PRUNE) {
    if (payload && payload.dry_run === true) {
      return t("decisions.actionMaintenancePruneDryRun");
    }
    return t("decisions.actionMaintenancePruneApply");
  }
  if (family === DECISION_FAMILIES.NOTIFY_TEST) {
    return t("decisions.actionNotifyTest");
  }
  if (family === DECISION_FAMILIES.GUI_LOGOUT_ALL) {
    return t("decisions.actionGuiLogoutAll");
  }
  if (family === DECISION_FAMILIES.MODELS_SYNC) {
    return t("decisions.actionModelsSync");
  }
  if (family === DECISION_FAMILIES.MODELS_MEASURE) {
    return t("decisions.actionModelsMeasure");
  }
  if (family === DECISION_FAMILIES.MODELS_PROBE) {
    return t("decisions.actionModelsProbe");
  }
  if (family === DECISION_FAMILIES.MODELS_RESEARCH) {
    return t("decisions.actionModelsResearch");
  }
  if (family === DECISION_FAMILIES.MODELS_EVIDENCE) {
    return t("decisions.actionModelsEvidence");
  }
  if (family === DECISION_FAMILIES.MODELS_SETUP) {
    return t("decisions.actionModelsSetup");
  }
  if (family === DECISION_FAMILIES.MODELS_PROPOSE) {
    return t("decisions.actionModelsPropose");
  }
  if (family === DECISION_FAMILIES.MODELS_DISPATCH) {
    return t("decisions.actionModelsDispatch");
  }
  if (family === DECISION_FAMILIES.REMEDIATIONS_REPLAN) {
    return t("decisions.actionRemediationsReplan");
  }
  if (family === DECISION_FAMILIES.EXECUTION_START) {
    return t("decisions.actionExecutionStart");
  }
  if (family === DECISION_FAMILIES.ENGINE_RESTART) {
    return t("decisions.actionEngineRestart");
  }
  if (family === DECISION_FAMILIES.ENGINE_STOP) {
    return t("decisions.actionEngineStop");
  }
  if (family === DECISION_FAMILIES.TOOLS_PULL) {
    return t("decisions.actionToolsPull");
  }
  if (family === DECISION_FAMILIES.EMBEDDINGS_SET) {
    return t("decisions.actionEmbeddingsSet");
  }
  if (family === DECISION_FAMILIES.ENGINE_INSTALL) {
    return t("decisions.actionEngineInstall");
  }
  if (family === DECISION_FAMILIES.ENGINE_UNINSTALL) {
    return t("decisions.actionEngineUninstall");
  }
  if (family === DECISION_FAMILIES.MCP_REGISTER) {
    return t("decisions.actionMcpRegister");
  }
  if (family === DECISION_FAMILIES.MCP_REVOKE) {
    return t("decisions.actionMcpRevoke");
  }
  if (family === DECISION_FAMILIES.CONTEXT_SET) {
    return t("decisions.actionContextSet");
  }
  if (family === DECISION_FAMILIES.CONTEXT_REMOVE) {
    return t("decisions.actionContextRemove");
  }
  if (family === DECISION_FAMILIES.CONTEXT_CHECK) {
    return t("decisions.actionContextCheck");
  }
  if (family === DECISION_FAMILIES.RUNTIME_ADD) {
    return t("decisions.actionRuntimeAdd");
  }
  if (family === DECISION_FAMILIES.RUNTIME_REMOVE) {
    return t("decisions.actionRuntimeRemove");
  }
  if (family === DECISION_FAMILIES.RUNTIME_EXPOSURE) {
    const rawExposure = payload ? String(payload.exposure || "").trim().toLowerCase() : "";
    const exposureLabelKey = RUNTIME_EXPOSURE_LABEL_KEYS[rawExposure];
    if (exposureLabelKey && hasTranslation(exposureLabelKey)) {
      return t("decisions.actionRuntimeExposureTo", { exposure: t(exposureLabelKey) });
    }
    return t("decisions.actionRuntimeExposure");
  }
  if (family === DECISION_FAMILIES.RUNTIME_PULL) {
    return t("decisions.actionRuntimePull");
  }
  if (family === DECISION_FAMILIES.BENCH_RUN) {
    return t("decisions.actionBenchRun");
  }
  if (family === DECISION_FAMILIES.SCHEDULE_RUN_ALL) {
    return t("decisions.actionScheduleRunAll");
  }
  if (family === DECISION_FAMILIES.MAINTENANCE_RECOVER) {
    return t("decisions.actionMaintenanceRecover");
  }
  if (family === DECISION_FAMILIES.MAINTENANCE_VERIFY_BACKUP) {
    return t("decisions.actionMaintenanceVerifyBackup");
  }
  if (family === DECISION_FAMILIES.REPORT_UPLOAD) {
    return t("decisions.actionReportUpload");
  }
  if (family === DECISION_FAMILIES.ADVISORIES_EXPORT) {
    return t("decisions.actionAdvisoriesExport");
  }
  if (family === DECISION_FAMILIES.NOTIFY_WEBHOOK_SET) {
    return t("decisions.actionNotifyWebhookSet");
  }
  if (family === DECISION_FAMILIES.NOTIFY_WEBHOOK_REMOVE) {
    return t("decisions.actionNotifyWebhookRemove");
  }
  if (family === DECISION_FAMILIES.ENGINE_ROTATE_TOKEN) {
    return t("decisions.actionEngineRotateToken");
  }
  return t("decisions.actionConfirm");
}

function formatApproxSizeMb(mb) {
  if (typeof mb !== "number" || !Number.isFinite(mb) || mb < 0) {
    return "";
  }
  if (mb >= 1024) {
    const gb = Math.round((mb / 1024) * 100) / 100;
    return `~${formatNumber(gb)} GB`;
  }
  if (mb < 1 && mb > 0) {
    const kb = Math.max(1, Math.round(mb * 1024));
    return `~${formatNumber(kb)} KB`;
  }
  const rounded = mb >= 10 ? Math.round(mb) : Math.round(mb * 10) / 10;
  return `~${formatNumber(rounded)} MB`;
}

function renderOffmachineDownloadMetaChip(labelText, valueText, mono = false) {
  const span = document.createElement("span");
  span.className = "agm-decision-download-meta-item";
  const lbl = document.createElement("span");
  lbl.className = "agm-decision-download-meta-label";
  lbl.textContent = `${labelText}: `;
  const val = document.createElement("span");
  val.className = mono ? "agm-mono" : "agm-tabular";
  val.textContent = valueText;
  span.appendChild(lbl);
  span.appendChild(val);
  return span;
}

function renderOffmachineBox(family, preview, regularItems, allWarnings) {
  const box = document.createElement("div");
  box.className = "agm-decision-offmachine-box";
  box.setAttribute("role", "region");
  box.setAttribute("aria-label", t("decisions.offmachineBoxTitle"));

  const head = document.createElement("div");
  head.className = "agm-decision-offmachine-head";
  head.appendChild(icon("globe", { size: 16 }));
  const heading = document.createElement("div");
  heading.className = "agm-decision-offmachine-title";
  heading.textContent = t("decisions.offmachineBoxTitle");
  head.appendChild(heading);
  box.appendChild(head);

  const intro = document.createElement("p");
  intro.className = "agm-decision-offmachine-intro";
  intro.textContent = t("decisions.offmachineBoxIntro");
  box.appendChild(intro);

  const summary = extractOffmachineDownloadsSummary(preview, regularItems);
  if (summary.hasDownloads) {
    const dlList = document.createElement("ul");
    dlList.className = "agm-decision-offmachine-downloads";
    for (const dl of summary.downloads) {
      const li = document.createElement("li");
      li.className = "agm-decision-download-row";

      const nameEl = document.createElement("div");
      nameEl.className = "agm-decision-download-name agm-mono";
      nameEl.textContent = dl.label || dl.id || t("common.unknown");
      li.appendChild(nameEl);

      const meta = document.createElement("div");
      meta.className = "agm-decision-download-meta";
      if (dl.source) {
        meta.appendChild(
          renderOffmachineDownloadMetaChip(t("decisions.offmachineSourceLabel"), dl.source, true)
        );
      }
      const sizeDisplay =
        dl.sizeText || (dl.sizeMb !== null ? formatApproxSizeMb(dl.sizeMb) : "");
      if (sizeDisplay) {
        meta.appendChild(
          renderOffmachineDownloadMetaChip(t("decisions.offmachineSizeLabel"), sizeDisplay, false)
        );
      }
      if (dl.digest) {
        meta.appendChild(
          renderOffmachineDownloadMetaChip(t("decisions.offmachineDigestLabel"), dl.digest, true)
        );
      }
      if (meta.childElementCount > 0) {
        li.appendChild(meta);
      }
      if (dl.detail && (!dl.source || !sizeDisplay || !dl.digest)) {
        const detailEl = document.createElement("div");
        detailEl.className = "agm-decision-download-detail agm-mono";
        detailEl.textContent = dl.detail;
        li.appendChild(detailEl);
      }

      dlList.appendChild(li);
    }
    box.appendChild(dlList);

    if (summary.totalSizeMb !== null) {
      const totalBar = document.createElement("div");
      totalBar.className = "agm-decision-offmachine-total";
      totalBar.textContent = t("decisions.offmachineTotalSize", {
        size: formatApproxSizeMb(summary.totalSizeMb),
      });
      box.appendChild(totalBar);
    }

    if (summary.skipped.length > 0) {
      const skippedWrap = document.createElement("div");
      skippedWrap.className = "agm-decision-offmachine-skipped";
      const skippedLabel = document.createElement("div");
      skippedLabel.className = "agm-decision-download-meta-label";
      skippedLabel.textContent = t("decisions.offmachineSkippedLabel");
      skippedWrap.appendChild(skippedLabel);

      const skippedUl = document.createElement("ul");
      skippedUl.className = "agm-decision-offmachine-list";
      for (const skippedItem of summary.skipped) {
        const li = document.createElement("li");
        li.textContent = [skippedItem.label || skippedItem.id, skippedItem.detail]
          .filter(Boolean)
          .join(" — ");
        skippedUl.appendChild(li);
      }
      skippedWrap.appendChild(skippedUl);
      box.appendChild(skippedWrap);
    }

    if (family === DECISION_FAMILIES.TOOLS_PULL) {
      const jobNote = document.createElement("p");
      jobNote.className = "agm-decision-offmachine-intro";
      jobNote.textContent = t("decisions.offmachineRunsAsJob");
      box.appendChild(jobNote);
    }

    const extraEntries = [];
    for (const item of summary.other) {
      const parts = [];
      if (item.label) {
        parts.push(item.label);
      } else if (item.id) {
        parts.push(item.id);
      }
      if (item.detail) {
        parts.push(item.detail);
      }
      if (item.before !== null && item.after !== null) {
        parts.push(`${item.before} → ${item.after}`);
      } else if (item.after !== null) {
        parts.push(item.after);
      }
      const line = parts.filter(Boolean).join(" — ");
      if (line) {
        extraEntries.push({ line, host: isHostCommandPreviewItem(item) });
      }
    }
    if (extraEntries.length > 0) {
      const extraUl = document.createElement("ul");
      extraUl.className = "agm-decision-offmachine-list";
      for (const entry of extraEntries) {
        const li = document.createElement("li");
        li.textContent = entry.line;
        if (entry.host) {
          li.className = "agm-decision-host-row";
          li.appendChild(renderHostCommandNote());
        }
        extraUl.appendChild(li);
      }
      box.appendChild(extraUl);
    }
    return box;
  }

  const entries = [];
  for (const item of regularItems || []) {
    const parts = [];
    if (item.label) {
      parts.push(item.label);
    } else if (item.id) {
      parts.push(item.id);
    }
    if (item.detail) {
      parts.push(item.detail);
    }
    if (item.before !== null && item.after !== null) {
      parts.push(`${item.before} → ${item.after}`);
    } else if (item.after !== null) {
      parts.push(item.after);
    }
    const line = parts.filter(Boolean).join(" — ");
    if (line) {
      entries.push({ line, host: isHostCommandPreviewItem(item) });
    }
  }
  for (const warningText of allWarnings || []) {
    if (warningText && !entries.some((entry) => entry.line === warningText)) {
      entries.push({ line: warningText, host: false });
    }
  }

  if (entries.length > 0) {
    const ul = document.createElement("ul");
    ul.className = "agm-decision-offmachine-list";
    for (const entry of entries) {
      const li = document.createElement("li");
      li.textContent = entry.line;
      if (entry.host) {
        li.className = "agm-decision-host-row";
        li.appendChild(renderHostCommandNote());
      }
      ul.appendChild(li);
    }
    box.appendChild(ul);
  } else {
    const fallback = document.createElement("p");
    fallback.className = "agm-decision-offmachine-intro";
    fallback.textContent = t("decisions.offmachineBoxFallback");
    box.appendChild(fallback);
  }

  return box;
}

function renderSendFactRow(labelText, valueText, mono = false) {
  const row = document.createElement("div");
  row.className = "agm-decision-send-fact";
  const label = document.createElement("span");
  label.className = "agm-decision-send-fact-label";
  label.textContent = labelText;
  const value = document.createElement("span");
  value.className = mono ? "agm-decision-send-fact-value agm-mono" : "agm-decision-send-fact-value";
  value.textContent = valueText;
  row.appendChild(label);
  row.appendChild(value);
  return row;
}

function renderSendListBlock(headingText, entries, { mono = false, className = "" } = {}) {
  const wrap = document.createElement("div");
  wrap.className = className ? `agm-decision-send-block ${className}` : "agm-decision-send-block";
  const heading = document.createElement("div");
  heading.className = "agm-decision-send-block-label";
  heading.textContent = headingText;
  wrap.appendChild(heading);
  const ul = document.createElement("ul");
  ul.className = "agm-decision-send-list";
  for (const entry of entries) {
    const li = document.createElement("li");
    if (mono) {
      li.className = "agm-mono";
    }
    li.textContent = entry;
    ul.appendChild(li);
  }
  wrap.appendChild(ul);
  return wrap;
}

/**
 * The confirmation of an off-machine send: what leaves the machine, to whom, and which credential is used.
 *
 * Every value here comes from the server's preview and is written with `textContent`. The webhook is named by its
 * scheme and host only, re-derived from whatever the preview carries, so a path or a query cannot reach the
 * page even if the server sent one (ADR 0019 §2.4). A token's value is never part of a preview, and the box says so.
 */
function renderSendBox(preview, regularItems) {
  const box = document.createElement("div");
  box.className = "agm-decision-offmachine-box agm-decision-send-box";
  box.setAttribute("role", "region");
  box.setAttribute("aria-label", t("decisions.sendBoxTitle"));

  const head = document.createElement("div");
  head.className = "agm-decision-offmachine-head";
  head.appendChild(icon("globe", { size: 16 }));
  const heading = document.createElement("div");
  heading.className = "agm-decision-offmachine-title";
  heading.textContent = t("decisions.sendBoxTitle");
  head.appendChild(heading);
  box.appendChild(head);

  const intro = document.createElement("p");
  intro.className = "agm-decision-offmachine-intro";
  intro.textContent = t("decisions.sendBoxIntro");
  box.appendChild(intro);

  const summary = extractSendPreviewSummary(preview, regularItems);

  for (const fact of summary.facts) {
    const mono = fact.kind === "commit" || fact.kind === "ref" || fact.kind === "destination";
    box.appendChild(renderSendFactRow(fact.label, fact.detail, mono));
  }

  if (summary.sarif) {
    const sarif = summary.sarif;
    const block = document.createElement("div");
    block.className = "agm-decision-send-block agm-decision-send-sarif";
    const label = document.createElement("div");
    label.className = "agm-decision-send-block-label";
    label.textContent = sarif.label || t("decisions.sendSarifLabel");
    block.appendChild(label);
    const counts = document.createElement("div");
    counts.className = "agm-decision-send-counts agm-tabular";
    counts.textContent = t("decisions.sendSarifCounts", {
      results: formatNumber(sarif.results || 0),
      rules: formatNumber(sarif.rules || 0),
      files: formatNumber(sarif.files || 0),
    });
    block.appendChild(counts);
    if (sarif.paths.length > 0) {
      block.appendChild(
        renderSendListBlock(
          t("decisions.sendSarifPathsLabel", { count: formatNumber(sarif.paths.length) }),
          sarif.paths,
          { mono: true, className: "agm-decision-send-paths" }
        )
      );
    }
    box.appendChild(block);
  }

  if (summary.issues.length > 0) {
    const block = document.createElement("div");
    block.className = "agm-decision-send-block agm-decision-send-issues";
    const label = document.createElement("div");
    label.className = "agm-decision-send-block-label";
    label.textContent = t("decisions.sendIssuesLabel", { count: formatNumber(summary.issues.length) });
    block.appendChild(label);
    const ul = document.createElement("ul");
    ul.className = "agm-decision-send-issue-list";
    for (const issue of summary.issues) {
      const li = document.createElement("li");
      li.className = issue.exported
        ? "agm-decision-send-issue agm-decision-send-issue--exported"
        : "agm-decision-send-issue";
      const title = document.createElement("div");
      title.className = "agm-decision-send-issue-title";
      title.textContent = issue.title;
      li.appendChild(title);
      const meta = document.createElement("div");
      meta.className = "agm-decision-send-issue-meta";
      if (issue.labels.length > 0) {
        const labels = document.createElement("span");
        labels.className = "agm-decision-send-issue-labels";
        labels.textContent = `${t("decisions.sendIssueLabelsLabel")}: ${issue.labels.join(", ")}`;
        meta.appendChild(labels);
      }
      if (issue.exported) {
        meta.appendChild(badge(t("decisions.sendIssueExported"), { tone: "neutral", icon: "check" }));
      }
      if (meta.childElementCount > 0) {
        li.appendChild(meta);
      }
      ul.appendChild(li);
    }
    block.appendChild(ul);
    box.appendChild(block);
  }

  if (summary.webhook) {
    const webhook = summary.webhook;
    const origin = webhookHostLabel(webhook.origin);
    const block = document.createElement("div");
    block.className = "agm-decision-send-block agm-decision-send-webhook";
    const label = document.createElement("div");
    label.className = "agm-decision-send-block-label";
    label.textContent = t("decisions.sendWebhookLabel");
    block.appendChild(label);
    if (origin) {
      block.appendChild(renderSendFactRow(t("decisions.sendWebhookHostLabel"), origin, true));
    }
    if (webhook.format) {
      block.appendChild(renderSendFactRow(t("decisions.sendWebhookFormatLabel"), webhook.format, true));
    }
    if (webhook.events.length > 0) {
      block.appendChild(
        renderSendListBlock(t("decisions.sendWebhookEventsLabel"), webhook.events, {
          mono: true,
          className: "agm-decision-send-events",
        })
      );
    }
    if (webhook.payloadFields.length > 0) {
      block.appendChild(
        renderSendListBlock(t("decisions.sendWebhookFieldsLabel"), webhook.payloadFields, {
          mono: true,
          className: "agm-decision-send-fields",
        })
      );
    }
    box.appendChild(block);
  }

  if (summary.token) {
    const token = summary.token;
    const block = document.createElement("div");
    block.className = "agm-decision-send-block agm-decision-send-token";
    const label = document.createElement("div");
    label.className = "agm-decision-send-block-label";
    label.textContent = token.label || t("decisions.sendTokenLabel");
    block.appendChild(label);
    if (token.path) {
      block.appendChild(renderSendFactRow(t("decisions.sendTokenPathLabel"), token.path, true));
    }
    if (token.clients.length > 0) {
      block.appendChild(
        renderSendListBlock(t("decisions.sendTokenClientsLabel"), token.clients, {
          className: "agm-decision-send-clients",
        })
      );
    }
    const neverShown = document.createElement("p");
    neverShown.className = "agm-decision-send-note";
    neverShown.textContent = t("decisions.sendTokenNeverShown");
    block.appendChild(neverShown);
    box.appendChild(block);
  }

  const otherLines = [];
  for (const item of summary.other) {
    const parts = [];
    if (item.label) {
      parts.push(item.label);
    } else if (item.id) {
      parts.push(item.id);
    }
    if (item.detail) {
      parts.push(item.detail);
    }
    const line = parts.filter(Boolean).join(" — ");
    if (line) {
      otherLines.push(line);
    }
  }
  if (otherLines.length > 0) {
    const ul = document.createElement("ul");
    ul.className = "agm-decision-offmachine-list";
    for (const line of otherLines) {
      const li = document.createElement("li");
      li.textContent = line;
      ul.appendChild(li);
    }
    box.appendChild(ul);
  }

  if (!summary.hasStructured && otherLines.length === 0) {
    const fallback = document.createElement("p");
    fallback.className = "agm-decision-offmachine-intro";
    fallback.textContent = t("decisions.offmachineBoxFallback");
    box.appendChild(fallback);
  }

  return box;
}

function formatQuotaSummaryLine(item) {
  const parts = [];
  if (item.label) {
    parts.push(item.label);
  } else if (item.id) {
    parts.push(item.id);
  }
  if (item.detail) {
    parts.push(item.detail);
  }
  if (item.after !== null && item.after !== undefined && item.after !== "") {
    if (item.before !== null && item.before !== undefined && item.before !== "") {
      parts.push(`${item.before} → ${item.after}`);
    } else {
      parts.push(item.after);
    }
  }
  return parts.filter(Boolean).join(" — ");
}

function renderQuotaSummaryGroup(headingText, items) {
  const group = document.createElement("div");
  group.className = "agm-decision-quota-group";

  const label = document.createElement("div");
  label.className = "agm-decision-quota-group-label";
  label.textContent = headingText;
  group.appendChild(label);

  const ul = document.createElement("ul");
  ul.className = "agm-decision-quota-list";
  for (const item of items) {
    const line = formatQuotaSummaryLine(item);
    if (!line) {
      continue;
    }
    const li = document.createElement("li");
    li.className = "agm-mono";
    li.textContent = line;
    ul.appendChild(li);
  }
  if (ul.childElementCount === 0) {
    return null;
  }
  group.appendChild(ul);
  return group;
}

function renderQuotaSpendBox(preview, regularItems) {
  const box = document.createElement("div");
  box.className = "agm-decision-quota-box";
  box.setAttribute("role", "region");
  box.setAttribute("aria-label", t("decisions.quotaBoxTitle"));

  const head = document.createElement("div");
  head.className = "agm-decision-quota-head";
  const headLeft = document.createElement("div");
  headLeft.className = "agm-decision-quota-head-left";
  headLeft.appendChild(icon("alert-triangle", { size: 16 }));
  const heading = document.createElement("div");
  heading.className = "agm-decision-quota-title";
  heading.textContent = t("decisions.quotaBoxTitle");
  headLeft.appendChild(heading);
  head.appendChild(headLeft);
  head.appendChild(badge(t("decisions.quotaSpendBadge"), { tone: "warning", icon: "cpu" }));
  box.appendChild(head);

  const intro = document.createElement("p");
  intro.className = "agm-decision-quota-intro";
  intro.textContent = t("decisions.quotaBoxIntro");
  box.appendChild(intro);

  const summary = extractQuotaPreviewSummary(preview, regularItems);
  if (summary.hasStructured) {
    const groupsWrap = document.createElement("div");
    groupsWrap.className = "agm-decision-quota-groups";
    if (summary.models.length > 0) {
      const node = renderQuotaSummaryGroup(t("decisions.quotaModelsLabel"), summary.models);
      if (node) {
        groupsWrap.appendChild(node);
      }
    }
    if (summary.calls.length > 0) {
      const node = renderQuotaSummaryGroup(t("decisions.quotaCallsLabel"), summary.calls);
      if (node) {
        groupsWrap.appendChild(node);
      }
    }
    if (summary.pools.length > 0) {
      const node = renderQuotaSummaryGroup(t("decisions.quotaPoolsLabel"), summary.pools);
      if (node) {
        groupsWrap.appendChild(node);
      }
    }
    if (groupsWrap.childElementCount > 0) {
      box.appendChild(groupsWrap);
    }
  } else if (summary.other.length > 0) {
    const ul = document.createElement("ul");
    ul.className = "agm-decision-quota-list";
    for (const item of summary.other) {
      const line = formatQuotaSummaryLine(item);
      if (line) {
        const li = document.createElement("li");
        li.textContent = line;
        ul.appendChild(li);
      }
    }
    if (ul.childElementCount > 0) {
      box.appendChild(ul);
    }
  }

  return box;
}

function renderInvalidItemsList(items) {
  const ul = document.createElement("ul");
  ul.className = "agm-decision-items agm-decision-items--invalid";
  for (const item of items) {
    const li = document.createElement("li");
    li.className = "agm-decision-item agm-decision-item--invalid";

    const main = document.createElement("div");
    main.className = "agm-decision-item-main";
    if (item.findingId) {
      const idEl = document.createElement("div");
      idEl.className = "agm-decision-item-label agm-mono";
      idEl.textContent = item.findingId;
      main.appendChild(idEl);
    }

    const msgEl = document.createElement("div");
    msgEl.className = "agm-decision-invalid-msg";
    msgEl.textContent = t("decisions.invalidItemMessage");
    main.appendChild(msgEl);

    if (item.reason) {
      main.appendChild(apiDetailLine(item.reason));
    }

    li.appendChild(main);
    ul.appendChild(li);
  }
  return ul;
}

function renderHashCallout(hashItems, rootHash) {
  const wrap = document.createElement("div");
  wrap.className = "agm-decision-hash";

  const entries = [];
  for (const item of hashItems) {
    entries.push({
      label: item.label || t("decisions.previewHashLabel"),
      value: item.detail || item.after || item.before || item.id || "",
      before: item.before,
      after: item.after,
    });
  }
  if (rootHash && !entries.some((entry) => entry.value === rootHash || entry.after === rootHash)) {
    entries.unshift({
      label: t("decisions.previewHashLabel"),
      value: rootHash,
      before: null,
      after: null,
    });
  }

  for (const entry of entries) {
    const row = document.createElement("div");
    row.className = "agm-decision-hash-row";

    const labelEl = document.createElement("span");
    labelEl.className = "agm-decision-hash-label";
    labelEl.textContent = entry.label;
    row.appendChild(labelEl);

    if (entry.before !== null && entry.after !== null) {
      const diff = document.createElement("span");
      diff.className = "agm-decision-diff";
      const beforeEl = document.createElement("code");
      beforeEl.className = "agm-decision-diff-before agm-mono";
      beforeEl.textContent = entry.before;
      diff.appendChild(beforeEl);
      const arrow = document.createElement("span");
      arrow.className = "agm-decision-diff-arrow";
      arrow.setAttribute("aria-hidden", "true");
      arrow.textContent = "→";
      diff.appendChild(arrow);
      const afterEl = document.createElement("code");
      afterEl.className = "agm-decision-diff-after agm-mono";
      afterEl.textContent = entry.after;
      diff.appendChild(afterEl);
      row.appendChild(diff);
    } else if (entry.value) {
      const code = document.createElement("code");
      code.className = "agm-decision-hash-value agm-mono";
      code.textContent = entry.value;
      row.appendChild(code);
    }

    wrap.appendChild(row);
  }
  return wrap;
}

/**
 * The distinct warning style of an item with `runs_on_host: true`: the program runs that command on this
 * computer, not inside the sandbox (ADR 0019 §2.1).
 */
function renderHostCommandNote() {
  const note = document.createElement("div");
  note.className = "agm-decision-host-note";
  note.appendChild(icon("alert-triangle", { size: 16 }));
  const text = document.createElement("span");
  text.textContent = t("decisions.hostCommandNote");
  note.appendChild(text);
  return note;
}

/** A cron line inside a preview text as words ("Every Monday · 04:00"); any other text stays as it is. */
function scheduleTextInWords(value) {
  if (typeof value !== "string") {
    return value;
  }
  if (value === "on" || value === "off") {
    return value === "on" ? t("status.enabled") : t("status.disabled");
  }
  const cron = (value.match(/(?:[\d*,/-]+\s+){4}[\w*,/-]+/) || [])[0];
  const spec = cron ? parseCron(cron) : null;
  return spec && spec.kind !== "custom" ? describeSchedule(spec, t) : value;
}

/** A schedule item the way a person reads it: its name and its days, not its id and its cron line. */
function scheduleItemInWords(item) {
  return {
    ...item,
    label: scheduleDisplayName({ scheduleId: item.id, projectKey: String(item.id || "").replace(/^audit:/, "") }, t),
    detail: "",
    before: scheduleTextInWords(item.before),
    after: scheduleTextInWords(item.after),
  };
}

/** What registering a project means: its folder, its name and when it is audited (ADR 0026 §5). */
function renderProjectRegisterSummary(items, payload) {
  const project = items.find((item) => item.kind === "project") || {};
  const schedule = items.find((item) => item.kind === "schedule") || {};
  const [name, folder] = String(project.after || "").split(" · ");
  const off = schedule.after === "off";
  const rows = [
    [t("projects.registerPathLabel"), folder || (payload && payload.path) || "", true],
    [t("projects.registerNameLabel"), name || "", false],
    [
      t("projects.registerCronLabel"),
      off ? t("schedule.descOff") : scheduleTextInWords(schedule.after) || "",
      false,
    ],
  ];
  const dl = document.createElement("dl");
  dl.className = "agm-kv-list";
  for (const [label, value, mono] of rows) {
    if (!value) {
      continue;
    }
    const row = document.createElement("div");
    row.className = "agm-kv-row";
    const dt = document.createElement("dt");
    dt.className = "agm-kv-key";
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.className = mono ? "agm-kv-val agm-mono" : "agm-kv-val";
    dd.textContent = value;
    row.appendChild(dt);
    row.appendChild(dd);
    dl.appendChild(row);
  }
  return dl;
}

function renderPreviewItemsListForFamily(items, family = "") {
  const ul = document.createElement("ul");
  ul.className = "agm-decision-items";
  for (const raw of items) {
    const item =
      raw.kind === "schedule" || raw.kind === "schedule_switch" ? scheduleItemInWords(raw) : raw;
    if (isRefusedPreviewItem(item) || isHashPreviewItem(item)) {
      continue;
    }
    const isRepoEntry = isRepoTextPreviewItem(family, item);
    const isHostCommand = isHostCommandPreviewItem(item);
    const li = document.createElement("li");
    if (isRepoEntry) {
      li.className = "agm-decision-item agm-decision-item--repo";
    } else if (isHostCommand) {
      li.className = "agm-decision-item agm-decision-item--host";
    } else {
      li.className = "agm-decision-item";
    }

    const main = document.createElement("div");
    main.className = "agm-decision-item-main";
    if (isRepoEntry) {
      if (item.detail) {
        const labelEl = document.createElement("div");
        labelEl.className = "agm-decision-item-label agm-mono";
        labelEl.textContent = item.label || item.id || t("common.unknown");
        main.appendChild(labelEl);

        const pre = document.createElement("pre");
        pre.className = "agm-decision-repo-block agm-mono";
        pre.textContent = item.detail;
        main.appendChild(pre);
      } else {
        if (item.id && item.label && item.id !== item.label) {
          const labelEl = document.createElement("div");
          labelEl.className = "agm-decision-item-label agm-mono";
          labelEl.textContent = item.id;
          main.appendChild(labelEl);
        }
        const pre = document.createElement("pre");
        pre.className = "agm-decision-repo-block agm-mono";
        pre.textContent = item.label || item.id || t("common.unknown");
        main.appendChild(pre);
      }
    } else {
      const labelEl = document.createElement("div");
      labelEl.className = "agm-decision-item-label";
      labelEl.textContent = item.label || item.id || t("common.unknown");
      main.appendChild(labelEl);

      if (item.detail) {
        const detailEl = document.createElement("div");
        detailEl.className = "agm-decision-item-detail agm-mono";
        detailEl.textContent = item.detail;
        main.appendChild(detailEl);
      }
    }
    if (isHostCommand) {
      main.appendChild(renderHostCommandNote());
    }
    li.appendChild(main);

    if (item.before !== null || item.after !== null) {
      const diff = document.createElement("div");
      diff.className = "agm-decision-diff";
      if (item.before !== null) {
        const beforeEl = document.createElement("span");
        beforeEl.className = "agm-decision-diff-before";
        beforeEl.textContent = item.before;
        diff.appendChild(beforeEl);
      }
      if (item.after !== null) {
        const arrow = document.createElement("span");
        arrow.className = "agm-decision-diff-arrow";
        arrow.setAttribute("aria-hidden", "true");
        arrow.textContent = "→";
        diff.appendChild(arrow);

        const afterEl = document.createElement("span");
        afterEl.className = "agm-decision-diff-after";
        afterEl.textContent = item.after;
        diff.appendChild(afterEl);
      }
      li.appendChild(diff);
    }

    ul.appendChild(li);
  }
  return ul;
}

/**
 * Open a confirmation dialog for a GUI decision.
 *
 * @param {{
 *   family: string,
 *   payload?: Record<string, any>|null,
 *   buildPayload?: (note: string) => Record<string, any>,
 *   requireNote?: boolean,
 *   optionalNote?: boolean,
 *   noteIntro?: string|null,
 *   noteLabel?: string|null,
 *   notePlaceholder?: string|null,
 *   noteHelp?: string|null,
 *   noteMaxLength?: number,
 *   noteSummaryItems?: Array<{label: string, detail?: string}>,
 *   proposalId?: string|null,
 *   runId?: string|null,
 *   actionLabel?: string|null,
 *   dialogTitle?: string|null,
 *   onCommitted?: (response: any, preview: any) => void|Promise<void>,
 *   onClose?: () => void,
 * }} options
 * @returns {{close: () => void}}
 */
export function openDecisionDialog(options) {
  const family = String(options.family || "").trim();
  const proposalId = options.proposalId || null;
  const requireNote = Boolean(options.requireNote && typeof options.buildPayload === "function");
  const optionalNote = Boolean(
    !requireNote && options.optionalNote && typeof options.buildPayload === "function"
  );
  const hasNoteStep = requireNote || optionalNote;
  const auditOptions =
    options.auditOptions && typeof options.auditOptions === "object" ? options.auditOptions : null;
  const hasAuditStep = Boolean(
    auditOptions && family === DECISION_FAMILIES.AUDIT_START && auditOptions.projectKey
  );
  const advisoryOptions =
    options.advisoryOptions && typeof options.advisoryOptions === "object" ? options.advisoryOptions : null;
  const hasAdvisoryStep = Boolean(
    advisoryOptions && family === DECISION_FAMILIES.ADVISORIES_EXPORT && advisoryOptions.runId
  );
  const advisoryRows = hasAdvisoryStep && Array.isArray(advisoryOptions.advisories)
    ? advisoryOptions.advisories
    : [];
  // Every advisory that was never exported starts ticked; an exported one is listed, disabled, and never sent.
  const advisorySelection = new Set(
    advisoryRows.filter((row) => row && !row.exported && row.findingId).map((row) => row.findingId)
  );
  const noteMaxLength =
    typeof options.noteMaxLength === "number" && Number.isFinite(options.noteMaxLength)
      ? options.noteMaxLength
      : requireNote
        ? DISMISS_NOTE_MAX_LENGTH
        : REJECT_NOTE_MAX_LENGTH;
  const noteSummaryItems = Array.isArray(options.noteSummaryItems) ? options.noteSummaryItems : [];

  let closed = false;
  let committing = false;
  let currentPayload = options.payload || null;
  let noteDraft = "";
  let auditProfileDraft = hasAuditStep ? String(auditOptions.defaultProfile || "") : "";
  let auditReplacePendingDraft = false;
  let preview = null;
  let stateChangedNotice = false;
  let forcePasswordField = false;
  let activeController = null;
  let lockTimer = null;
  let passwordInput = null;
  let passwordField = null;
  let commitErrorBanner = null;
  let commitErrorTitle = null;
  let commitErrorDetail = null;
  let submitBtn = null;
  let cancelBtn = null;
  let backBtn = null;
  let confirmationInputs = [];

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-decision-dialog-body";

  const initialTitle = options.dialogTitle || formatDecisionTitle(family, currentPayload, null);
  const initialSubtitle = resolveDialogSubtitle(currentPayload, options.runId);

  function clearPasswordElement() {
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

  function abortActiveRequest() {
    if (activeController) {
      try {
        activeController.abort();
      } catch {
        // Ignore already aborted controller.
      }
      activeController = null;
    }
  }

  const dlg = dialog(initialTitle, bodyEl, [], {
    subtitle: initialSubtitle,
    subtitleMono: true,
    onClose: () => {
      closed = true;
      clearPasswordElement();
      passwordInput = null;
      passwordField = null;
      clearLockTimer();
      abortActiveRequest();
      if (typeof options.onClose === "function") {
        options.onClose();
      }
    },
  });

  function syncDialogHeader(activePreview = null, explicitTitle = null) {
    dlg.setTitle(
      explicitTitle ||
        options.dialogTitle ||
        formatDecisionTitle(family, currentPayload, activePreview)
    );
    dlg.setSubtitle(resolveDialogSubtitle(currentPayload, options.runId), { mono: true });
  }

  function setCommitError(titleText, detailText = "") {
    if (!commitErrorBanner || !commitErrorTitle || !commitErrorDetail) {
      return;
    }
    if (!titleText) {
      commitErrorBanner.classList.add("agm-hidden");
      commitErrorTitle.textContent = "";
      commitErrorDetail.replaceChildren();
      return;
    }
    commitErrorTitle.textContent = titleText;
    commitErrorDetail.replaceChildren();
    if (detailText) {
      commitErrorDetail.appendChild(apiDetailLine(detailText));
    }
    commitErrorBanner.classList.remove("agm-hidden");
  }

  function setCommitBusy(nextBusy) {
    committing = Boolean(nextBusy);
    dlg.setBusy(committing);
    if (passwordInput) {
      passwordInput.disabled = committing;
    }
    if (cancelBtn) {
      cancelBtn.disabled = committing;
    }
    if (backBtn) {
      backBtn.disabled = committing;
    }
    if (submitBtn) {
      submitBtn.disabled = committing;
      if (committing) {
        submitBtn.setAttribute("aria-busy", "true");
      } else {
        submitBtn.removeAttribute("aria-busy");
      }
      const labelSpan = submitBtn.lastElementChild;
      if (labelSpan) {
        labelSpan.textContent = committing
          ? t("decisions.committing")
          : resolveActionLabel(family, currentPayload, preview, options.actionLabel);
      }
    }
  }

  function renderLockedState(lockedUntilIso) {
    clearPasswordElement();
    passwordInput = null;
    passwordField = null;
    clearLockTimer();
    dlg.setBusy(false);
    committing = false;
    dlg.setTitle(t("decisions.lockedTitle"));
    dlg.setSubtitle("");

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

    const closeBtn = button(t("common.close"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    });
    dlg.setActions([closeBtn]);
    dlg.focusFirst();
  }

  function renderNoteStep() {
    clearPasswordElement();
    passwordInput = null;
    passwordField = null;
    dlg.setBusy(false);
    const noteTitle =
      options.dialogTitle ||
      (requireNote
        ? noteSummaryItems.length > 0
          ? noteSummaryItems.length === 1
            ? t("decisions.titleDismissOne")
            : t("decisions.titleDismiss", { count: formatNumber(noteSummaryItems.length) })
          : t("decisions.dismissDialogTitle")
        : formatDecisionTitle(family, currentPayload, null));
    syncDialogHeader(null, noteTitle);
    bodyEl.replaceChildren();

    const form = document.createElement("form");
    form.className = "agm-decision-form";
    form.noValidate = true;

    if (requireNote && noteSummaryItems.length > 0) {
      const intro = document.createElement("p");
      intro.className = "agm-decision-intro";
      intro.textContent =
        noteSummaryItems.length === 1
          ? t("decisions.dismissIntroOne")
          : t("decisions.dismissIntro", { count: formatNumber(noteSummaryItems.length) });
      form.appendChild(intro);

      const shown = noteSummaryItems.slice(0, PROPOSAL_PREVIEW_LIMIT);
      const list = document.createElement("ul");
      list.className = "agm-decision-items agm-decision-items--compact";
      for (const item of shown) {
        const li = document.createElement("li");
        li.className = "agm-decision-item";
        const main = document.createElement("div");
        main.className = "agm-decision-item-main";
        const lbl = document.createElement("div");
        lbl.className = "agm-decision-item-label";
        lbl.textContent = item.label;
        main.appendChild(lbl);
        if (item.detail) {
          const det = document.createElement("div");
          det.className = "agm-decision-item-detail agm-mono";
          det.textContent = item.detail;
          main.appendChild(det);
        }
        li.appendChild(main);
        list.appendChild(li);
      }
      form.appendChild(list);

      if (noteSummaryItems.length > PROPOSAL_PREVIEW_LIMIT) {
        const more = document.createElement("p");
        more.className = "agm-section-meta";
        more.textContent = t("decisions.proposalMoreItems", {
          count: formatNumber(noteSummaryItems.length - PROPOSAL_PREVIEW_LIMIT),
        });
        form.appendChild(more);
      }
    } else if (!requireNote) {
      const intro = document.createElement("p");
      intro.className = "agm-decision-intro";
      intro.textContent = options.noteIntro || t("decisions.rejectNoteIntro");
      form.appendChild(intro);
    }

    const noteTextarea = document.createElement("textarea");
    noteTextarea.className = "agm-input agm-decision-textarea";
    noteTextarea.rows = 3;
    noteTextarea.maxLength = noteMaxLength;
    noteTextarea.placeholder =
      options.notePlaceholder ||
      (requireNote ? t("decisions.dismissNotePlaceholder") : t("decisions.rejectNotePlaceholder"));
    noteTextarea.value = noteDraft;

    const noteField = field(
      options.noteLabel ||
        (requireNote ? t("decisions.dismissNoteLabel") : t("decisions.rejectNoteLabel")),
      noteTextarea,
      {
        help:
          options.noteHelp ||
          (requireNote
            ? t("decisions.dismissNoteHelp", {
                min: formatNumber(DISMISS_NOTE_MIN_LENGTH),
                max: formatNumber(noteMaxLength),
              })
            : t("decisions.rejectNoteHelp", {
                max: formatNumber(noteMaxLength),
              })),
      }
    );

    const counter = document.createElement("div");
    counter.className = "agm-decision-note-counter agm-tabular";
    function syncCounter() {
      const len = (noteTextarea.value || "").trim().length;
      counter.textContent = t("decisions.noteCounter", {
        count: formatNumber(len),
        max: formatNumber(noteMaxLength),
      });
    }
    syncCounter();
    noteTextarea.addEventListener("input", () => {
      noteDraft = noteTextarea.value;
      syncCounter();
    });

    form.appendChild(noteField);
    form.appendChild(counter);

    function submitNote() {
      const trimmed = (noteTextarea.value || "").trim();
      noteDraft = noteTextarea.value;
      if (requireNote && trimmed.length < DISMISS_NOTE_MIN_LENGTH) {
        noteField.setError(
          t("decisions.dismissNoteTooShort", { min: formatNumber(DISMISS_NOTE_MIN_LENGTH) })
        );
        noteTextarea.focus();
        return;
      }
      if (trimmed.length > noteMaxLength) {
        noteField.setError(
          t("decisions.dismissNoteTooLong", { max: formatNumber(noteMaxLength) })
        );
        noteTextarea.focus();
        return;
      }
      noteField.clearError();
      currentPayload = options.buildPayload(trimmed);
      stateChangedNotice = false;
      loadPreview();
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      submitNote();
    });

    bodyEl.appendChild(form);

    const cancelNoteBtn = button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    });
    const nextBtn = button(t("decisions.continuePreview"), {
      kind: "primary",
      onClick: () => submitNote(),
    });
    dlg.setActions([cancelNoteBtn, nextBtn]);
    window.queueMicrotask(() => {
      if (!closed) {
        noteTextarea.focus();
      }
    });
  }

  function renderAuditOptionsStep() {
    clearPasswordElement();
    passwordInput = null;
    passwordField = null;
    dlg.setBusy(false);
    const projectKey = String(auditOptions.projectKey || "").trim();
    currentPayload = buildAuditStartPayload(projectKey, {
      profile: auditProfileDraft || null,
      replacePendingReport: auditReplacePendingDraft,
    });
    syncDialogHeader(null, options.dialogTitle || t("decisions.family.auditStart"));
    bodyEl.replaceChildren();

    const form = document.createElement("form");
    form.className = "agm-decision-form";
    form.noValidate = true;

    const intro = document.createElement("p");
    intro.className = "agm-decision-intro";
    intro.textContent = t("ops.auditStartIntro", {
      project: auditOptions.displayName || projectKey,
    });
    form.appendChild(intro);

    const profileSelect = document.createElement("select");
    profileSelect.className = "agm-input agm-select";
    const defaultOpt = document.createElement("option");
    defaultOpt.value = "";
    defaultOpt.textContent = t("ops.auditProfileDefault");
    profileSelect.appendChild(defaultOpt);

    const choices = [];
    const seen = new Set();
    const rawChoices =
      Array.isArray(auditOptions.profileChoices) && auditOptions.profileChoices.length > 0
        ? auditOptions.profileChoices
        : PROJECT_AUDIT_PROFILES_FALLBACK;
    for (const item of rawChoices) {
      const cleaned = String(item || "").trim();
      if (cleaned && !seen.has(cleaned)) {
        seen.add(cleaned);
        choices.push(cleaned);
      }
    }
    if (auditProfileDraft && !seen.has(auditProfileDraft)) {
      choices.push(auditProfileDraft);
    }
    for (const choice of choices) {
      const opt = document.createElement("option");
      opt.value = choice;
      opt.textContent = choice;
      profileSelect.appendChild(opt);
    }
    profileSelect.value = auditProfileDraft;
    profileSelect.addEventListener("change", () => {
      auditProfileDraft = profileSelect.value;
    });

    form.appendChild(
      field(t("ops.auditProfileLabel"), profileSelect, {
        id: "agm-audit-start-profile",
        help: t("ops.auditProfileHelp"),
      })
    );

    if (auditOptions.hasWaitingReport) {
      const replaceBox = document.createElement("div");
      replaceBox.className = "agm-audit-replace-box";

      const replaceLabel = document.createElement("label");
      replaceLabel.className = "agm-audit-replace-label";
      replaceLabel.htmlFor = "agm-audit-start-replace-pending";

      const replaceCheck = document.createElement("input");
      replaceCheck.id = "agm-audit-start-replace-pending";
      replaceCheck.type = "checkbox";
      replaceCheck.className = "agm-checkbox";
      replaceCheck.checked = auditReplacePendingDraft;
      replaceCheck.addEventListener("change", () => {
        auditReplacePendingDraft = replaceCheck.checked;
      });

      const replaceText = document.createElement("span");
      replaceText.textContent = t("ops.replaceWaitingReportLabel");

      replaceLabel.appendChild(replaceCheck);
      replaceLabel.appendChild(replaceText);
      replaceBox.appendChild(replaceLabel);

      const replaceHelp = document.createElement("p");
      replaceHelp.className = "agm-field-help";
      replaceHelp.textContent = auditOptions.waitingReportRunId
        ? t("ops.replaceWaitingReportHelpRun", { runId: auditOptions.waitingReportRunId })
        : t("ops.replaceWaitingReportHelp");
      replaceBox.appendChild(replaceHelp);

      form.appendChild(replaceBox);
    }

    function submitAuditOptions() {
      auditProfileDraft = profileSelect.value;
      currentPayload = buildAuditStartPayload(projectKey, {
        profile: auditProfileDraft || null,
        replacePendingReport: Boolean(auditOptions.hasWaitingReport && auditReplacePendingDraft),
      });
      stateChangedNotice = false;
      loadPreview();
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      submitAuditOptions();
    });

    bodyEl.appendChild(form);

    const cancelOptBtn = button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    });
    const nextBtn = button(t("decisions.continuePreview"), {
      kind: "primary",
      onClick: () => submitAuditOptions(),
    });
    dlg.setActions([cancelOptBtn, nextBtn]);
    window.queueMicrotask(() => {
      if (!closed) {
        profileSelect.focus();
      }
    });
  }

  function renderAdvisoryOptionsStep() {
    clearPasswordElement();
    passwordInput = null;
    passwordField = null;
    dlg.setBusy(false);
    const targetRunId = String(advisoryOptions.runId || "").trim();
    currentPayload = buildAdvisoriesExportPayload(targetRunId, Array.from(advisorySelection));
    syncDialogHeader(null, options.dialogTitle || t("decisions.family.advisoriesExport"));
    bodyEl.replaceChildren();

    const form = document.createElement("form");
    form.className = "agm-decision-form";
    form.noValidate = true;

    const intro = document.createElement("p");
    intro.className = "agm-decision-intro";
    intro.textContent = t("decisions.advisoriesStepIntro", {
      count: formatNumber(advisoryRows.length),
    });
    form.appendChild(intro);

    if (advisoryRows.length === 0) {
      const none = document.createElement("p");
      none.className = "agm-decision-intro";
      none.textContent = t("decisions.advisoriesStepEmpty");
      form.appendChild(none);
    } else {
      const list = document.createElement("ul");
      list.className = "agm-decision-items agm-decision-items--compact agm-advisory-checklist";
      for (const row of advisoryRows) {
        const li = document.createElement("li");
        li.className = row.exported
          ? "agm-decision-item agm-advisory-check agm-advisory-check--exported"
          : "agm-decision-item agm-advisory-check";

        const label = document.createElement("label");
        label.className = "agm-advisory-check-label";

        const input = document.createElement("input");
        input.type = "checkbox";
        input.className = "agm-checkbox";
        input.value = row.findingId;
        input.checked = !row.exported && advisorySelection.has(row.findingId);
        input.disabled = Boolean(row.exported);
        input.setAttribute(
          "aria-label",
          t("decisions.advisoryCheckLabel", { title: row.title || row.findingId })
        );
        input.addEventListener("change", () => {
          if (input.checked) {
            advisorySelection.add(row.findingId);
          } else {
            advisorySelection.delete(row.findingId);
          }
          syncSelectionNote();
        });
        label.appendChild(input);

        const main = document.createElement("span");
        main.className = "agm-advisory-check-main";
        const title = document.createElement("span");
        title.className = "agm-advisory-check-title";
        title.textContent = row.title || row.findingId;
        main.appendChild(title);
        const meta = document.createElement("span");
        meta.className = "agm-list-meta agm-mono";
        meta.textContent = [row.findingId, row.severity, row.location].filter(Boolean).join(" · ");
        main.appendChild(meta);
        label.appendChild(main);

        li.appendChild(label);
        if (row.exported) {
          li.appendChild(badge(t("decisions.sendIssueExported"), { tone: "neutral", icon: "check" }));
        }
        list.appendChild(li);
      }
      form.appendChild(list);
    }

    const note = document.createElement("p");
    note.className = "agm-decision-intro agm-advisory-check-note";
    form.appendChild(note);

    let nextBtn = null;

    function syncSelectionNote() {
      note.textContent = t("decisions.advisoriesSelectedCount", {
        count: formatNumber(advisorySelection.size),
      });
      // Nothing ticked is nothing to export: the server reads an empty list as every open advisory of the run, so
      // Continue stays disabled until the owner ticks at least one (ADR 0019 §2.1).
      if (nextBtn) {
        nextBtn.disabled = advisorySelection.size === 0;
      }
    }
    syncSelectionNote();

    function submitAdvisoryOptions() {
      if (advisorySelection.size === 0) {
        return;
      }
      currentPayload = buildAdvisoriesExportPayload(targetRunId, Array.from(advisorySelection));
      stateChangedNotice = false;
      loadPreview();
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      submitAdvisoryOptions();
    });

    bodyEl.appendChild(form);

    const cancelAdvisoryBtn = button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    });
    nextBtn = button(t("decisions.continuePreview"), {
      kind: "primary",
      onClick: () => submitAdvisoryOptions(),
    });
    nextBtn.disabled = advisorySelection.size === 0;
    dlg.setActions([cancelAdvisoryBtn, nextBtn]);
    window.queueMicrotask(() => {
      if (!closed) {
        dlg.focusFirst();
      }
    });
  }

  function renderLoadingState() {
    clearPasswordElement();
    passwordInput = null;
    passwordField = null;
    dlg.setBusy(false);
    syncDialogHeader(null);
    bodyEl.replaceChildren();

    const loading = document.createElement("p");
    loading.className = "agm-decision-loading";
    loading.textContent = t("decisions.previewLoading");
    bodyEl.appendChild(loading);

    const cancelLoadBtn = button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    });
    dlg.setActions([cancelLoadBtn]);
  }

  function renderInvalidItemsState(error, invalidItems) {
    clearPasswordElement();
    passwordInput = null;
    passwordField = null;
    preview = null;
    dlg.setBusy(false);
    committing = false;
    syncDialogHeader(null);
    bodyEl.replaceChildren();

    const serverMsg = extractServerMessage(error);
    const banner = document.createElement("div");
    banner.className = "agm-banner agm-banner--danger";
    banner.setAttribute("role", "alert");
    banner.appendChild(icon("alert-triangle", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("decisions.errorInvalid");
    content.appendChild(title);
    if (serverMsg) {
      content.appendChild(apiDetailLine(serverMsg));
    }
    banner.appendChild(content);
    bodyEl.appendChild(banner);

    bodyEl.appendChild(renderInvalidItemsList(invalidItems));

    const closeBtn = button(t("common.close"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    });
    dlg.setActions([closeBtn]);
    dlg.focusFirst();
  }

  function renderPreviewError(error) {
    clearPasswordElement();
    passwordInput = null;
    passwordField = null;
    dlg.setBusy(false);
    syncDialogHeader(null);
    bodyEl.replaceChildren();

    const isInvalid = error instanceof ApiError && (error.status === 400 || error.code === "invalid");
    const serverMsg = extractServerMessage(error);

    const banner = document.createElement("div");
    banner.className = "agm-banner agm-banner--danger";
    banner.setAttribute("role", "alert");
    banner.appendChild(icon("alert-triangle", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = isInvalid
      ? t("decisions.errorInvalid")
      : t("decisions.previewErrorTitle");
    content.appendChild(title);

    if (serverMsg) {
      content.appendChild(apiDetailLine(serverMsg));
    } else if (!isInvalid) {
      const desc = document.createElement("div");
      desc.textContent = t("decisions.previewErrorBody");
      content.appendChild(desc);
    }
    banner.appendChild(content);
    bodyEl.appendChild(banner);

    const actions = [];
    if (hasNoteStep) {
      actions.push(
        button(t("decisions.editNote"), {
          kind: "secondary",
          onClick: () => renderNoteStep(),
        })
      );
    } else if (hasAuditStep) {
      actions.push(
        button(t("ops.editAuditOptions"), {
          kind: "secondary",
          onClick: () => renderAuditOptionsStep(),
        })
      );
    } else if (hasAdvisoryStep) {
      actions.push(
        button(t("decisions.editAdvisorySelection"), {
          kind: "secondary",
          onClick: () => renderAdvisoryOptionsStep(),
        })
      );
    }
    if (!isInvalid) {
      actions.push(
        button(t("app.retry"), {
          kind: "secondary",
          iconName: "refresh",
          onClick: () => loadPreview(),
        })
      );
    }
    actions.push(
      button(t("common.close"), {
        kind: "secondary",
        onClick: () => dlg.close(),
      })
    );
    dlg.setActions(actions);
    dlg.focusFirst();
  }

  function renderPreviewItemsList(items) {
    // A new project reads as three facts. One that is already registered keeps the comparison of before and after.
    const project = items.find((item) => item.kind === "project");
    if (family === DECISION_FAMILIES.PROJECT_REGISTER && project && project.before === "(not registered)") {
      return renderProjectRegisterSummary(items, currentPayload);
    }
    return renderPreviewItemsListForFamily(items, family);
  }

  function renderPreviewStep({ passwordRequiredMessage = null } = {}) {
    clearPasswordElement();
    passwordInput = null;
    passwordField = null;
    dlg.setBusy(false);
    committing = false;

    const rawOperationClass = preview
      ? normalizeOperationClass(preview.operationClass, preview.critical)
      : OPERATION_CLASSES.ROUTINE;
    const effectiveClass =
      forcePasswordField && rawOperationClass === OPERATION_CLASSES.ROUTINE
        ? OPERATION_CLASSES.CRITICAL
        : rawOperationClass;
    const effectiveCritical = effectiveClass !== OPERATION_CLASSES.ROUTINE;
    const isOffmachine = effectiveClass === OPERATION_CLASSES.OFFMACHINE;
    syncDialogHeader(preview);
    bodyEl.replaceChildren();

    const form = document.createElement("form");
    form.className = "agm-decision-form";
    form.noValidate = true;

    if (stateChangedNotice) {
      const notice = document.createElement("div");
      notice.className = "agm-banner agm-banner--warning";
      notice.setAttribute("role", "status");
      notice.appendChild(icon("alert-triangle", { size: 16 }));
      const content = document.createElement("div");
      content.className = "agm-banner-content";
      const title = document.createElement("div");
      title.className = "agm-banner-title";
      title.textContent = t("decisions.stateChangedTitle");
      const desc = document.createElement("div");
      desc.textContent = t("decisions.stateChangedBody");
      content.appendChild(title);
      content.appendChild(desc);
      notice.appendChild(content);
      form.appendChild(notice);
    }

    const classMeta = document.createElement("div");
    classMeta.className = "agm-inline-badges";
    if (isOffmachine) {
      classMeta.appendChild(
        badge(t(operationClassLabelKey(OPERATION_CLASSES.OFFMACHINE)), {
          tone: "danger",
          icon: "globe",
        })
      );
    } else if (effectiveCritical) {
      classMeta.appendChild(
        badge(t(operationClassLabelKey(OPERATION_CLASSES.CRITICAL)), {
          tone: "danger",
          icon: "lock",
        })
      );
    } else {
      classMeta.appendChild(
        badge(t(operationClassLabelKey(OPERATION_CLASSES.ROUTINE)), {
          tone: "neutral",
          icon: "info-circle",
        })
      );
    }
    form.appendChild(classMeta);

    const allPreviewItems = preview && Array.isArray(preview.items) ? preview.items : [];
    const refusedWarnings = allPreviewItems
      .filter((item) => isRefusedPreviewItem(item))
      .map((item) => [item.label, item.detail].filter(Boolean).join(" — ") || item.id)
      .filter(Boolean);
    const hashItems = allPreviewItems.filter((item) => isHashPreviewItem(item));
    const confirmationItems = allPreviewItems.filter((item) => isConfirmationPreviewItem(item));
    const regularItems = allPreviewItems.filter(
      (item) =>
        !isRefusedPreviewItem(item) && !isHashPreviewItem(item) && !isConfirmationPreviewItem(item)
    );
    const allWarnings = [
      ...(preview && Array.isArray(preview.warnings) ? preview.warnings : []),
      ...refusedWarnings,
    ];

    const isSend = isSendPreviewFamily(family);
    if (isOffmachine) {
      if (isSend) {
        form.appendChild(renderSendBox(preview, regularItems));
      } else {
        form.appendChild(renderOffmachineBox(family, preview, regularItems, allWarnings));
      }
    }

    if (isQuotaSpendingOperation(family, currentPayload, preview)) {
      form.appendChild(renderQuotaSpendBox(preview, regularItems));
    }

    if (allWarnings.length > 0) {
      const warn = document.createElement("div");
      warn.className = "agm-banner agm-banner--warning agm-decision-warnings";
      warn.setAttribute("role", "alert");
      warn.appendChild(icon("alert-triangle", { size: 16 }));
      const content = document.createElement("div");
      content.className = "agm-banner-content";
      const warnTitle = document.createElement("div");
      warnTitle.className = "agm-banner-title";
      warnTitle.textContent =
        allWarnings.length === 1
          ? t("decisions.warningsHeadingOne")
          : t("decisions.warningsHeading", { count: formatNumber(allWarnings.length) });
      content.appendChild(warnTitle);
      if (allWarnings.length === 1) {
        const line = document.createElement("div");
        line.className = "agm-decision-warning-text";
        line.textContent = allWarnings[0];
        content.appendChild(line);
      } else {
        const warnList = document.createElement("ul");
        warnList.className = "agm-decision-warning-list";
        for (const warningText of allWarnings) {
          const li = document.createElement("li");
          li.textContent = warningText;
          warnList.appendChild(li);
        }
        content.appendChild(warnList);
      }
      warn.appendChild(content);
      form.appendChild(warn);
    }

    const rootHash = preview && preview.hash ? preview.hash : "";
    if (hashItems.length > 0 || rootHash) {
      form.appendChild(renderHashCallout(hashItems, rootHash));
    }

    // The second, explicit confirmation a preview can ask for (ADR 0020 §6): one checkbox per `confirmation` item,
    // and the field it names goes into the payload. The preview token covers the payload, so ticking it re-runs the
    // preview and the commit sends exactly the answer the owner gave.
    confirmationInputs = [];
    for (const item of confirmationItems) {
      const input = document.createElement("input");
      input.type = "checkbox";
      input.className = "agm-checkbox";
      input.id = `agm-confirm-${String(item.id).replace(/[^a-zA-Z0-9_-]/g, "-")}`;
      input.checked = Boolean(currentPayload && currentPayload[item.id]);
      input.addEventListener("change", () => {
        if (committing) {
          return;
        }
        currentPayload = { ...(currentPayload || {}), [item.id]: input.checked };
        setCommitError("");
        loadPreview();
      });
      const label = document.createElement("label");
      label.className = "agm-checkbox-row";
      label.htmlFor = input.id;
      label.appendChild(input);
      const text = document.createElement("span");
      text.textContent = t("decisions.confirmPublicLabel", { repository: item.detail || "" });
      label.appendChild(text);
      const wrap = document.createElement("div");
      wrap.className = "agm-decision-confirmation";
      wrap.appendChild(label);
      const help = document.createElement("p");
      help.className = "agm-field-help";
      help.textContent = t("decisions.confirmPublicHelp");
      wrap.appendChild(help);
      form.appendChild(wrap);
      confirmationInputs.push({ id: item.id, input });
    }

    if (regularItems.length > 0 && !isSend) {
      form.appendChild(renderPreviewItemsList(preview.items));
    }

    // Inline error banner for invalid or unexpected commit errors.
    commitErrorBanner = document.createElement("div");
    commitErrorBanner.className = "agm-banner agm-banner--danger agm-hidden";
    commitErrorBanner.setAttribute("role", "alert");
    commitErrorBanner.appendChild(icon("alert-triangle", { size: 16 }));
    const errContent = document.createElement("div");
    errContent.className = "agm-banner-content";
    commitErrorTitle = document.createElement("div");
    commitErrorTitle.className = "agm-banner-title";
    commitErrorDetail = document.createElement("div");
    errContent.appendChild(commitErrorTitle);
    errContent.appendChild(commitErrorDetail);
    commitErrorBanner.appendChild(errContent);
    form.appendChild(commitErrorBanner);

    if (effectiveCritical) {
      const critNote = document.createElement("div");
      critNote.className = "agm-decision-critical-note";
      critNote.appendChild(icon(isOffmachine ? "globe" : "lock", { size: 16 }));
      const critText = document.createElement("span");
      critText.textContent = isOffmachine
        ? t("decisions.offmachinePasswordNote")
        : t("decisions.criticalPasswordNote");
      critNote.appendChild(critText);
      form.appendChild(critNote);

      passwordInput = document.createElement("input");
      passwordInput.type = "password";
      passwordInput.name = "password";
      passwordInput.autocomplete = "current-password";
      passwordInput.placeholder = t("signin.passwordPlaceholder");
      passwordInput.addEventListener("input", () => {
        setCommitError("");
      });

      passwordField = field(t("decisions.passwordLabel"), passwordInput);
      if (passwordRequiredMessage) {
        passwordField.setError(passwordRequiredMessage);
      }
      form.appendChild(passwordField);
    }

    if (preview && preview.expiresAt) {
      const expiryTime = formatTime(preview.expiresAt);
      if (expiryTime) {
        const expiryEl = document.createElement("p");
        expiryEl.className = "agm-decision-expiry agm-tabular";
        expiryEl.textContent = t("decisions.previewExpiresAt", { time: expiryTime });
        form.appendChild(expiryEl);
      }
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      handleCommit();
    });

    bodyEl.appendChild(form);

    const actions = [];
    backBtn = null;
    if (hasNoteStep) {
      backBtn = button(t("decisions.editNote"), {
        kind: "secondary",
        onClick: () => {
          if (!committing) {
            renderNoteStep();
          }
        },
      });
      actions.push(backBtn);
    } else if (hasAuditStep) {
      backBtn = button(t("ops.editAuditOptions"), {
        kind: "secondary",
        onClick: () => {
          if (!committing) {
            renderAuditOptionsStep();
          }
        },
      });
      actions.push(backBtn);
    } else if (hasAdvisoryStep) {
      backBtn = button(t("decisions.editAdvisorySelection"), {
        kind: "secondary",
        onClick: () => {
          if (!committing) {
            renderAdvisoryOptionsStep();
          }
        },
      });
      actions.push(backBtn);
    }
    cancelBtn = button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => {
        if (!committing) {
          dlg.close();
        }
      },
    });
    const actionLabelText = resolveActionLabel(family, currentPayload, preview, options.actionLabel);
    const submitKind =
      family === DECISION_FAMILIES.ROUTING_DEACTIVATE ||
      family === DECISION_FAMILIES.PROJECT_REMOVE ||
      family === DECISION_FAMILIES.APPLY_POLICY_REMOVE ||
      family === DECISION_FAMILIES.NOTIFY_WEBHOOK_REMOVE ||
      family === DECISION_FAMILIES.ENGINE_STOP
        ? "danger"
        : "primary";
    submitBtn = button(actionLabelText, {
      kind: submitKind,
      iconName: effectiveCritical ? "lock" : "check",
      onClick: () => handleCommit(),
    });
    actions.push(cancelBtn, submitBtn);
    dlg.setActions(actions);

    window.queueMicrotask(() => {
      if (closed) {
        return;
      }
      if (passwordInput && !passwordInput.disabled) {
        passwordInput.focus();
      } else {
        dlg.focusFirst();
      }
    });
  }

  async function loadPreview({ afterStateChange = false } = {}) {
    if (closed) {
      return;
    }
    abortActiveRequest();
    const controller = new AbortController();
    activeController = controller;
    renderLoadingState();

    try {
      const raw = await previewDecision(family, currentPayload, { signal: controller.signal });
      if (closed || activeController !== controller) {
        return;
      }
      activeController = null;
      if (raw && raw.error === "invalid") {
        const invalidItems = mapDecisionInvalidItems(raw);
        if (invalidItems.length > 0) {
          renderInvalidItemsState(new ApiError(400, raw), invalidItems);
          return;
        }
      }
      const mapped = mapDecisionPreview(raw);
      if (!mapped || !mapped.previewToken) {
        throw new Error("Invalid decision preview document");
      }
      preview = mapped;
      stateChangedNotice = Boolean(afterStateChange);
      if (preview.critical) {
        forcePasswordField = true;
      }
      renderPreviewStep();
    } catch (error) {
      if (closed || (error && error.name === "AbortError")) {
        return;
      }
      if (activeController === controller) {
        activeController = null;
      }
      if (error instanceof ApiError) {
        if (error.status === 401 && error.code !== "password_required") {
          dlg.close();
          return;
        }
        if (error.status === 423 || error.code === "locked") {
          renderLockedState(error.data && error.data.locked_until ? error.data.locked_until : null);
          return;
        }
        if (error.status === 400 || error.code === "invalid") {
          const invalidItems = mapDecisionInvalidItems(error.data);
          if (invalidItems.length > 0) {
            renderInvalidItemsState(error, invalidItems);
            return;
          }
        }
      }
      renderPreviewError(error);
    }
  }

  async function handleCommit() {
    if (closed || committing || !preview) {
      return;
    }
    setCommitError("");
    if (passwordField) {
      passwordField.clearError();
    }
    const missingConfirmation = confirmationInputs.find((entry) => !entry.input.checked);
    if (missingConfirmation) {
      setCommitError(t("decisions.errorConfirmRequired"));
      missingConfirmation.input.focus();
      return;
    }

    const effectiveCritical = Boolean(preview.critical || forcePasswordField);
    let submittedPassword = null;
    if (effectiveCritical) {
      const value = passwordInput ? passwordInput.value : "";
      if (!value) {
        if (passwordField) {
          passwordField.setError(t("decisions.errorPasswordRequired"));
        }
        if (passwordInput) {
          passwordInput.focus();
        }
        return;
      }
      submittedPassword = value;
    }

    setCommitBusy(true);
    abortActiveRequest();
    const controller = new AbortController();
    activeController = controller;

    const usedPassword = submittedPassword !== null;
    try {
      const response = await commitDecision(
        {
          family,
          payload: currentPayload,
          previewToken: preview.previewToken,
          password: submittedPassword,
          proposalId,
        },
        { signal: controller.signal }
      );
      submittedPassword = null;
      clearPasswordElement();
      if (closed) {
        return;
      }
      activeController = null;
      const isEngineLifecycle =
        family === DECISION_FAMILIES.ENGINE_RESTART || family === DECISION_FAMILIES.ENGINE_STOP;
      if (isEngineLifecycle) {
        setElevatedUntil(null);
      } else if (response && typeof response.elevated_until === "string") {
        setElevatedUntil(response.elevated_until);
      } else if (usedPassword || family === DECISION_FAMILIES.GUI_LOGOUT_ALL) {
        refreshElevationState();
      }
      const committedPreview = preview;
      const nextStep = extractDecisionNextStep(response);
      dlg.setBusy(false);
      dlg.close();
      const defaultToast =
        family === DECISION_FAMILIES.DELIVERY_START
          ? t("decisions.deliveryStartedToast")
          : family === DECISION_FAMILIES.GUI_LOGOUT_ALL
            ? t("ops.logoutAllToast")
            : family === DECISION_FAMILIES.ENGINE_RESTART
              ? t("engine.restartingToast")
              : family === DECISION_FAMILIES.ENGINE_STOP
                ? t("engine.stoppedToast")
                : t("decisions.committedToast");
      // A webhook answer is never echoed: a server message may quote the address (ADR 0019 §2.4).
      const safeNextStep = family === DECISION_FAMILIES.NOTIFY_WEBHOOK_SET ? "" : nextStep;
      toast(safeNextStep || defaultToast, { tone: "success" });
      if (typeof options.onCommitted === "function") {
        await options.onCommitted(response, committedPreview);
      }
    } catch (error) {
      submittedPassword = null;
      clearPasswordElement();
      if (closed || (error && error.name === "AbortError")) {
        return;
      }
      if (activeController === controller) {
        activeController = null;
      }
      setCommitBusy(false);

      if (error instanceof ApiError) {
        if (error.status === 423 || error.code === "locked") {
          renderLockedState(error.data && error.data.locked_until ? error.data.locked_until : null);
          return;
        }
        if (error.status === 409 || error.code === "state_changed") {
          loadPreview({ afterStateChange: true });
          return;
        }
        if (error.status === 403 && error.code === "wrong_password") {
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
          } else {
            setCommitError(msg);
          }
          if (passwordInput) {
            passwordInput.focus();
          }
          return;
        }
        if (error.status === 401 && error.code === "password_required") {
          forcePasswordField = true;
          if (!passwordField) {
            renderPreviewStep({ passwordRequiredMessage: t("decisions.errorPasswordRequired") });
          } else {
            passwordField.setError(t("decisions.errorPasswordRequired"));
            if (passwordInput) {
              passwordInput.focus();
            }
          }
          return;
        }
        if (error.status === 401) {
          dlg.close();
          return;
        }
        if (error.status === 400 || error.code === "invalid") {
          const invalidItems = mapDecisionInvalidItems(error.data);
          if (invalidItems.length > 0) {
            renderInvalidItemsState(error, invalidItems);
            return;
          }
          setCommitError(t("decisions.errorInvalid"), extractServerMessage(error));
          return;
        }
      }
      setCommitError(t("decisions.commitErrorGeneric"), extractServerMessage(error));
    }
  }

  dlg.open();
  if (hasNoteStep) {
    renderNoteStep();
  } else if (hasAuditStep) {
    renderAuditOptionsStep();
  } else if (hasAdvisoryStep) {
    renderAdvisoryOptionsStep();
  } else {
    loadPreview();
  }

  return {
    close() {
      dlg.close();
    },
  };
}

/**
 * Open the audit.start operation dialog with a profile selector and, when a
 * report is waiting for review, the "replace the waiting report" checkbox.
 *
 * @param {{
 *   project: any,
 *   profileChoices?: string[],
 *   defaultProfile?: string|null,
 *   onCommitted?: (response: any, preview: any) => void|Promise<void>,
 *   onClose?: () => void,
 * }} options
 */
export function openAuditStartDialog(options) {
  const project = options && options.project ? options.project : null;
  if (!project || !project.projectKey) {
    return { close() {} };
  }
  const waiting = hasWaitingReport(project);
  return openDecisionDialog({
    family: DECISION_FAMILIES.AUDIT_START,
    payload: buildAuditStartPayload(project.projectKey, {
      profile: options.defaultProfile || null,
    }),
    auditOptions: {
      projectKey: project.projectKey,
      displayName: project.displayName || project.projectKey,
      profileChoices: options.profileChoices || [],
      defaultProfile: options.defaultProfile || "",
      hasWaitingReport: waiting,
      waitingReportRunId: waiting && project.latestRun ? project.latestRun.id || "" : "",
    },
    onCommitted: options.onCommitted,
    onClose: options.onClose,
  });
}

/**
 * Open the `advisories.export` dialog: a checklist of the run's advisories, then the confirmation.
 *
 * An advisory that already carries an issue was exported before: it is listed, disabled, and never sent again (the
 * terminal's `advisories export` skips it and says so). The confirmation names the repository, each issue's title and
 * labels, and that an issue is visible to everyone who can see that repository.
 *
 * @param {{
 *   runId: string,
 *   advisories?: Array<{findingId: string, title?: string, severity?: string, location?: string, exported?: boolean}>,
 *   onCommitted?: (response: any, preview: any) => void|Promise<void>,
 *   onClose?: () => void,
 * }} options
 */
export function openAdvisoriesExportDialog(options = {}) {
  const runId = String(options.runId || "").trim();
  if (!runId) {
    return { close() {} };
  }
  const advisories = Array.isArray(options.advisories) ? options.advisories : [];
  const exportable = advisories.filter((row) => row && !row.exported && row.findingId);
  return openDecisionDialog({
    family: DECISION_FAMILIES.ADVISORIES_EXPORT,
    payload: buildAdvisoriesExportPayload(
      runId,
      exportable.map((row) => row.findingId)
    ),
    advisoryOptions: { runId, advisories },
    onCommitted: options.onCommitted,
    onClose: options.onClose,
  });
}

function renderScheduleNextRuns(raw, mapped) {
  const wrap = document.createElement("div");
  wrap.className = "agm-cron-preview-content";

  const nextRuns = raw && Array.isArray(raw.next_runs) ? raw.next_runs : [];
  if (nextRuns.length > 0) {
    const heading = document.createElement("div");
    heading.className = "agm-cron-preview-heading";
    heading.textContent = t("jobs.cronPreviewNextRuns");
    wrap.appendChild(heading);

    const ul = document.createElement("ul");
    ul.className = "agm-cron-preview-list";
    for (const ts of nextRuns) {
      const li = document.createElement("li");
      li.className = "agm-mono";
      const parsed = parseTimestamp(ts);
      li.textContent = parsed ? formatDateTime(parsed) : String(ts);
      ul.appendChild(li);
    }
    wrap.appendChild(ul);
  }

  const items = mapped && Array.isArray(mapped.items) ? mapped.items : [];
  if (items.length > 0) {
    const list = renderPreviewItemsListForFamily(items, DECISION_FAMILIES.SCHEDULE_SET);
    wrap.appendChild(list);
  }

  if (nextRuns.length === 0 && items.length === 0) {
    const emptyNote = document.createElement("p");
    emptyNote.className = "agm-section-meta";
    emptyNote.textContent = t("jobs.cronPreviewEmpty");
    wrap.appendChild(emptyNote);
  }

  return wrap;
}

/**
 * Open a schedule editor dialog using the reusable schedule picker.
 *
 * When "Custom (cron)" is chosen, fetches a server-side preview of upcoming
 * runs from POST /ui/api/ops/preview (schedule.set). Saving hands off to
 * `schedule.disable` (when "Not automatically" is selected) or `schedule.set`
 * through the critical decision confirmation dialog.
 *
 * @param {{
 *   schedule: {scheduleId: string, cron: string, spec?: object, enabled?: boolean, kind?: string, projectKey?: string|null, description?: string},
 *   onCommitted?: (response: any, preview: any) => void|Promise<void>,
 *   onClose?: () => void,
 * }} options
 */
export function openScheduleCronDialog(options) {
  const schedule = options && options.schedule ? options.schedule : null;
  if (!schedule || !schedule.scheduleId) {
    return { close() {} };
  }

  let closed = false;
  let previewController = null;
  let debounceTimer = null;
  let childDecisionDialog = null;

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-decision-dialog-body";

  const form = document.createElement("form");
  form.className = "agm-decision-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("jobs.editCronIntro");
  form.appendChild(intro);

  const previewBox = document.createElement("div");
  previewBox.className = "agm-cron-preview";
  previewBox.setAttribute("aria-live", "polite");

  const previewHead = document.createElement("div");
  previewHead.className = "agm-cron-preview-head";
  const previewTitle = document.createElement("span");
  previewTitle.className = "agm-cron-preview-title";
  previewTitle.textContent = t("jobs.cronPreviewTitle");
  const previewBtn = button(t("jobs.cronPreviewButton"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => runPreview(),
  });
  previewHead.appendChild(previewTitle);
  previewHead.appendChild(previewBtn);
  previewBox.appendChild(previewHead);

  const previewSlot = document.createElement("div");
  previewBox.appendChild(previewSlot);

  const picker = schedulePicker({
    idPrefix: "agm-schedule-edit-picker",
    initialSpec: schedule.spec || null,
    initialCron: schedule.cron || "",
    initialEnabled: schedule.enabled !== false,
    allowOff: true,
    customPreviewNode: previewBox,
    onCustomCronInput: (rawCron) => {
      if (debounceTimer !== null) {
        window.clearTimeout(debounceTimer);
      }
      const trimmed = (rawCron || "").trim();
      if (trimmed.split(/\s+/).length === 5) {
        debounceTimer = window.setTimeout(() => {
          debounceTimer = null;
          runPreview();
        }, 350);
      }
    },
  });
  form.appendChild(picker);

  function cancelPendingPreview() {
    if (debounceTimer !== null) {
      window.clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (previewController) {
      try {
        previewController.abort();
      } catch {
        // Ignore already aborted controller.
      }
      previewController = null;
    }
  }

  async function runPreview() {
    if (closed) {
      return;
    }
    const current = picker.getValue();
    if (current.kind !== "custom") {
      return;
    }
    const nextCron = (current.cron || "").trim();
    if (!nextCron) {
      picker.setError(t("jobs.editCronRequired"));
      previewSlot.replaceChildren();
      return;
    }
    picker.clearError();
    cancelPendingPreview();
    const controller = new AbortController();
    previewController = controller;
    previewBtn.disabled = true;
    previewBtn.setAttribute("aria-busy", "true");
    const loadingEl = document.createElement("span");
    loadingEl.className = "agm-section-meta";
    loadingEl.textContent = t("jobs.cronPreviewLoading");
    previewSlot.replaceChildren(loadingEl);

    try {
      const payload = buildScheduleSetPayload(schedule.scheduleId, nextCron);
      const raw = await previewDecision(DECISION_FAMILIES.SCHEDULE_SET, payload, {
        signal: controller.signal,
      });
      if (closed || previewController !== controller) {
        return;
      }
      const mapped = mapDecisionPreview(raw);
      previewSlot.replaceChildren(renderScheduleNextRuns(raw, mapped));
    } catch (error) {
      if (closed || (error && error.name === "AbortError")) {
        return;
      }
      const msg = extractServerMessage(error) || t("jobs.cronPreviewError");
      if (error instanceof ApiError && (error.status === 400 || error.code === "invalid")) {
        picker.setError(msg);
      }
      const errEl = document.createElement("div");
      errEl.className = "agm-banner agm-banner--danger";
      errEl.appendChild(icon("alert-triangle", { size: 16 }));
      const errText = document.createElement("div");
      errText.className = "agm-banner-content";
      errText.textContent = msg;
      errEl.appendChild(errText);
      previewSlot.replaceChildren(errEl);
    } finally {
      if (previewController === controller) {
        previewController = null;
      }
      if (!closed) {
        previewBtn.disabled = false;
        previewBtn.removeAttribute("aria-busy");
      }
    }
  }

  function proceedToConfirm() {
    picker.clearError();
    const current = picker.getValue();
    if (!current.valid) {
      picker.setError(current.error || t("jobs.editCronRequired"));
      return;
    }
    const family =
      current.kind === "off"
        ? DECISION_FAMILIES.SCHEDULE_DISABLE
        : DECISION_FAMILIES.SCHEDULE_SET;
    const payload =
      current.kind === "off"
        ? buildScheduleDisablePayload(schedule.scheduleId)
        : buildScheduleSetPayload(schedule.scheduleId, current.cron, {
            enable: schedule.enabled === false,
          });

    dlg.close();
    childDecisionDialog = openDecisionDialog({
      family,
      payload,
      onCommitted: options.onCommitted,
      onClose: () => {
        childDecisionDialog = null;
        if (typeof options.onClose === "function") {
          options.onClose();
        }
      },
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    proceedToConfirm();
  });

  bodyEl.appendChild(form);

  const readableName = scheduleDisplayName(schedule, t);
  const dlg = dialog(t("jobs.editCronTitle"), bodyEl, [], {
    subtitle: readableName || schedule.scheduleId,
    subtitleMono: !readableName || readableName === schedule.scheduleId,
    onClose: () => {
      closed = true;
      cancelPendingPreview();
      if (!childDecisionDialog && typeof options.onClose === "function") {
        options.onClose();
      }
    },
  });

  dlg.setActions([
    button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
    button(t("jobs.editCronSave"), {
      kind: "primary",
      iconName: "lock",
      onClick: () => proceedToConfirm(),
    }),
  ]);

  dlg.open();
  if (picker.getValue().kind === "custom" && picker.getValue().cron) {
    runPreview();
  }
  window.queueMicrotask(() => {
    if (!closed) {
      picker.focusFirst();
    }
  });

  return {
    close() {
      if (childDecisionDialog) {
        childDecisionDialog.close();
        childDecisionDialog = null;
      }
      dlg.close();
    },
  };
}

/**
 * Open an options dialog for `models.sync` with optional `--probe` and
 * `--measure` flags before proceeding to preview and password confirmation.
 */
export function openModelSyncDialog(options = {}) {
  let childDecisionDialog = null;
  let probeChecked = Boolean(options.probe);
  let measureChecked = Boolean(options.measure);

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-decision-dialog-body";

  const form = document.createElement("form");
  form.className = "agm-decision-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("models.syncDialogIntro");
  form.appendChild(intro);

  const list = document.createElement("div");
  list.className = "agm-model-picker-list";

  function addFlagRow(id, labelText, helpText, initialChecked, onChange) {
    const row = document.createElement("label");
    row.className = "agm-model-picker-item";
    row.htmlFor = id;

    const cb = document.createElement("input");
    cb.id = id;
    cb.type = "checkbox";
    cb.className = "agm-checkbox";
    cb.checked = initialChecked;
    cb.addEventListener("change", () => onChange(cb.checked));

    const textCol = document.createElement("div");
    textCol.className = "agm-model-picker-main";
    const titleEl = document.createElement("span");
    titleEl.className = "agm-model-picker-name";
    titleEl.textContent = labelText;
    const helpEl = document.createElement("span");
    helpEl.className = "agm-model-picker-meta";
    helpEl.textContent = helpText;
    textCol.appendChild(titleEl);
    textCol.appendChild(helpEl);

    row.appendChild(cb);
    row.appendChild(textCol);
    list.appendChild(row);
    return cb;
  }

  const probeCb = addFlagRow(
    "agm-models-sync-probe",
    t("models.syncOptionProbe"),
    t("models.syncOptionProbeHelp"),
    probeChecked,
    (checked) => {
      probeChecked = checked;
    }
  );
  addFlagRow(
    "agm-models-sync-measure",
    t("models.syncOptionMeasure"),
    t("models.syncOptionMeasureHelp"),
    measureChecked,
    (checked) => {
      measureChecked = checked;
    }
  );
  form.appendChild(list);

  function proceed() {
    dlg.close();
    childDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.MODELS_SYNC,
      payload: buildModelsSyncPayload({ probe: probeChecked, measure: measureChecked }),
      onCommitted: options.onCommitted,
      onClose: () => {
        childDecisionDialog = null;
        if (typeof options.onClose === "function") {
          options.onClose();
        }
      },
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    proceed();
  });

  bodyEl.appendChild(form);

  const dlg = dialog(t("decisions.family.modelsSync"), bodyEl, [], {
    onClose: () => {
      if (!childDecisionDialog && typeof options.onClose === "function") {
        options.onClose();
      }
    },
  });

  dlg.setActions([
    button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
    button(t("decisions.continuePreview"), {
      kind: "primary",
      onClick: () => proceed(),
    }),
  ]);

  dlg.open();
  window.queueMicrotask(() => {
    probeCb.focus();
  });

  return {
    close() {
      if (childDecisionDialog) {
        childDecisionDialog.close();
        childDecisionDialog = null;
      }
      dlg.close();
    },
  };
}

function openModelMultiSelectDialog({
  family,
  dialogTitle,
  introText,
  emptySelectionHelp,
  models,
  defaultSelectedRefs,
  defaultPresetLabel,
  mode,
  buildPayload,
  onCommitted,
  onClose,
}) {
  const entries = Array.isArray(models) ? models : [];
  const defaultRefs = Array.isArray(defaultSelectedRefs) ? defaultSelectedRefs : [];
  const selected = new Set(defaultRefs);
  const checkboxes = new Map();
  let childDecisionDialog = null;

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-decision-dialog-body";

  const form = document.createElement("form");
  form.className = "agm-decision-form";
  form.noValidate = true;

  const quotaBanner = document.createElement("div");
  quotaBanner.className = "agm-banner agm-banner--warning";
  quotaBanner.appendChild(icon("alert-triangle", { size: 16 }));
  const quotaContent = document.createElement("div");
  quotaContent.className = "agm-banner-content";
  const quotaTitle = document.createElement("div");
  quotaTitle.className = "agm-banner-title";
  quotaTitle.textContent = t("decisions.quotaBoxTitle");
  const quotaDesc = document.createElement("div");
  quotaDesc.textContent = introText;
  quotaContent.appendChild(quotaTitle);
  quotaContent.appendChild(quotaDesc);
  quotaBanner.appendChild(quotaContent);
  form.appendChild(quotaBanner);

  const countLabel = document.createElement("div");
  countLabel.className = "agm-model-picker-count";

  function syncSelectionDisplay() {
    for (const [ref, cb] of checkboxes.entries()) {
      cb.checked = selected.has(ref);
    }
    if (selected.size === 0) {
      countLabel.textContent = t("models.pickerSelectedDefault");
    } else if (selected.size === 1) {
      countLabel.textContent = t("models.pickerSelectedOne");
    } else {
      countLabel.textContent = t("models.pickerSelectedCount", {
        count: formatNumber(selected.size),
      });
    }
  }

  if (entries.length > 0) {
    const toolbar = document.createElement("div");
    toolbar.className = "agm-model-picker-toolbar";
    toolbar.appendChild(countLabel);

    const quickBtns = document.createElement("div");
    quickBtns.className = "agm-model-picker-quick";
    quickBtns.appendChild(
      button(defaultPresetLabel, {
        kind: "ghost",
        onClick: () => {
          selected.clear();
          for (const ref of defaultRefs) {
            selected.add(ref);
          }
          syncSelectionDisplay();
        },
      })
    );
    quickBtns.appendChild(
      button(t("models.pickerSelectAll"), {
        kind: "ghost",
        onClick: () => {
          selected.clear();
          for (const entry of entries) {
            selected.add(entry.ref);
          }
          syncSelectionDisplay();
        },
      })
    );
    quickBtns.appendChild(
      button(t("models.pickerClear"), {
        kind: "ghost",
        onClick: () => {
          selected.clear();
          syncSelectionDisplay();
        },
      })
    );
    toolbar.appendChild(quickBtns);
    form.appendChild(toolbar);

    const list = document.createElement("div");
    list.className = "agm-model-picker-list";
    list.setAttribute("role", "group");
    list.setAttribute("aria-label", dialogTitle);

    entries.forEach((entry, index) => {
      const id = `agm-model-pick-${mode}-${index}`;
      const row = document.createElement("label");
      row.className = "agm-model-picker-item";
      row.htmlFor = id;

      const cb = document.createElement("input");
      cb.id = id;
      cb.type = "checkbox";
      cb.className = "agm-checkbox";
      cb.checked = selected.has(entry.ref);
      cb.addEventListener("change", () => {
        if (cb.checked) {
          selected.add(entry.ref);
        } else {
          selected.delete(entry.ref);
        }
        syncSelectionDisplay();
      });
      checkboxes.set(entry.ref, cb);

      const mainCol = document.createElement("div");
      mainCol.className = "agm-model-picker-main";
      const nameEl = document.createElement("span");
      nameEl.className = "agm-model-picker-name";
      nameEl.textContent = entry.label || entry.ref;
      mainCol.appendChild(nameEl);

      const metaParts = [entry.ref];
      if (entry.family) {
        metaParts.push(entry.family);
      }
      if (entry.pool) {
        metaParts.push(entry.pool);
      }
      const metaEl = document.createElement("span");
      metaEl.className = "agm-model-picker-meta agm-mono";
      metaEl.textContent = metaParts.join(" · ");
      mainCol.appendChild(metaEl);

      const statusBadge =
        mode === "probe"
          ? entry.probed
            ? badge(t("models.pickerProbed"), { tone: "success", icon: "check" })
            : badge(t("models.pickerUnprobed"), { tone: "warning", icon: "alert-circle" })
          : entry.measured
            ? badge(t("projectDetail.routingMeasured"), { tone: "success", icon: "check" })
            : badge(t("projectDetail.routingUnmeasured"), { tone: "warning", icon: "alert-circle" });

      row.appendChild(cb);
      row.appendChild(mainCol);
      row.appendChild(statusBadge);
      list.appendChild(row);
    });

    form.appendChild(list);
    syncSelectionDisplay();
  } else {
    const emptyNote = document.createElement("p");
    emptyNote.className = "agm-section-meta";
    emptyNote.textContent = t("models.pickerEmptyCatalog");
    form.appendChild(emptyNote);
  }

  const helpEl = document.createElement("p");
  helpEl.className = "agm-field-help";
  helpEl.textContent = emptySelectionHelp;
  form.appendChild(helpEl);

  function proceed() {
    const chosen = Array.from(selected);
    dlg.close();
    childDecisionDialog = openDecisionDialog({
      family,
      payload: buildPayload(chosen.length > 0 ? chosen : null),
      onCommitted,
      onClose: () => {
        childDecisionDialog = null;
        if (typeof onClose === "function") {
          onClose();
        }
      },
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    proceed();
  });

  bodyEl.appendChild(form);

  const dlg = dialog(dialogTitle, bodyEl, [], {
    onClose: () => {
      if (!childDecisionDialog && typeof onClose === "function") {
        onClose();
      }
    },
  });

  dlg.setActions([
    button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
    button(t("decisions.continuePreview"), {
      kind: "primary",
      onClick: () => proceed(),
    }),
  ]);

  dlg.open();
  dlg.focusFirst();

  return {
    close() {
      if (childDecisionDialog) {
        childDecisionDialog.close();
        childDecisionDialog = null;
      }
      dlg.close();
    },
  };
}

/**
 * Open the `models.measure` multi-select dialog populated from the catalogue,
 * defaulting to the unmeasured models.
 */
export function openModelMeasureDialog(options = {}) {
  const entries = Array.isArray(options.models) ? options.models : [];
  const defaultRefs = Array.isArray(options.defaultSelected)
    ? options.defaultSelected
    : selectDefaultUnmeasuredModels(entries);
  return openModelMultiSelectDialog({
    family: DECISION_FAMILIES.MODELS_MEASURE,
    dialogTitle: t("decisions.family.modelsMeasure"),
    introText: t("models.measureDialogIntro"),
    emptySelectionHelp: t("models.measureEmptyDefaultHelp"),
    models: entries,
    defaultSelectedRefs: defaultRefs,
    defaultPresetLabel: t("models.pickerSelectUnmeasured"),
    mode: "measure",
    buildPayload: (refs) => buildModelsMeasurePayload(refs),
    onCommitted: options.onCommitted,
    onClose: options.onClose,
  });
}

/**
 * Open the `models.probe` multi-select dialog populated from the catalogue,
 * defaulting to unprobed policy-allowed models.
 */
export function openModelProbeDialog(options = {}) {
  const entries = Array.isArray(options.models) ? options.models : [];
  const defaultRefs = Array.isArray(options.defaultSelected)
    ? options.defaultSelected
    : entries.filter((entry) => entry && !entry.probed && entry.policyAllowed !== false).map((e) => e.ref);
  return openModelMultiSelectDialog({
    family: DECISION_FAMILIES.MODELS_PROBE,
    dialogTitle: t("decisions.family.modelsProbe"),
    introText: t("models.probeDialogIntro"),
    emptySelectionHelp: t("models.probeEmptyDefaultHelp"),
    models: entries,
    defaultSelectedRefs: defaultRefs,
    defaultPresetLabel: t("models.pickerSelectUnprobed"),
    mode: "probe",
    buildPayload: (refs) => buildModelsProbePayload(refs),
    onCommitted: options.onCommitted,
    onClose: options.onClose,
  });
}

/**
 * Open the `models.research` line-picker dialog before previewing.
 */
export function openModelResearchDialog(options = {}) {
  const lines = Array.isArray(options.lines) ? options.lines : [];
  const selected = new Set();
  const checkboxes = new Map();
  let childDecisionDialog = null;

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-decision-dialog-body";

  const form = document.createElement("form");
  form.className = "agm-decision-form";
  form.noValidate = true;

  const quotaBanner = document.createElement("div");
  quotaBanner.className = "agm-banner agm-banner--warning";
  quotaBanner.appendChild(icon("alert-triangle", { size: 16 }));
  const quotaContent = document.createElement("div");
  quotaContent.className = "agm-banner-content";
  const quotaTitle = document.createElement("div");
  quotaTitle.className = "agm-banner-title";
  quotaTitle.textContent = t("decisions.quotaBoxTitle");
  const quotaDesc = document.createElement("div");
  quotaDesc.textContent = t("models.researchDialogIntro");
  quotaContent.appendChild(quotaTitle);
  quotaContent.appendChild(quotaDesc);
  quotaBanner.appendChild(quotaContent);
  form.appendChild(quotaBanner);

  if (lines.length > 0) {
    const list = document.createElement("div");
    list.className = "agm-model-picker-list";
    list.setAttribute("role", "group");
    list.setAttribute("aria-label", t("models.researchLinesLabel"));

    lines.forEach((line, index) => {
      const id = `agm-model-research-line-${index}`;
      const row = document.createElement("label");
      row.className = "agm-model-picker-item";
      row.htmlFor = id;

      const cb = document.createElement("input");
      cb.id = id;
      cb.type = "checkbox";
      cb.className = "agm-checkbox";
      cb.checked = false;
      cb.addEventListener("change", () => {
        if (cb.checked) {
          selected.add(line);
        } else {
          selected.delete(line);
        }
      });
      checkboxes.set(line, cb);

      const mainCol = document.createElement("div");
      mainCol.className = "agm-model-picker-main";
      const nameEl = document.createElement("span");
      nameEl.className = "agm-model-picker-name agm-mono";
      nameEl.textContent = line;
      mainCol.appendChild(nameEl);

      row.appendChild(cb);
      row.appendChild(mainCol);
      list.appendChild(row);
    });
    form.appendChild(list);
  }

  const helpEl = document.createElement("p");
  helpEl.className = "agm-field-help";
  helpEl.textContent = t("models.researchEmptyDefaultHelp");
  form.appendChild(helpEl);

  function proceed() {
    const chosen = Array.from(selected);
    dlg.close();
    childDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.MODELS_RESEARCH,
      payload: buildModelsResearchPayload(chosen.length > 0 ? chosen : null),
      onCommitted: options.onCommitted,
      onClose: () => {
        childDecisionDialog = null;
        if (typeof options.onClose === "function") {
          options.onClose();
        }
      },
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    proceed();
  });

  bodyEl.appendChild(form);

  const dlg = dialog(t("decisions.family.modelsResearch"), bodyEl, [], {
    onClose: () => {
      if (!childDecisionDialog && typeof options.onClose === "function") {
        options.onClose();
      }
    },
  });

  dlg.setActions([
    button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
    button(t("decisions.continuePreview"), {
      kind: "primary",
      onClick: () => proceed(),
    }),
  ]);

  dlg.open();
  dlg.focusFirst();

  return {
    close() {
      if (childDecisionDialog) {
        childDecisionDialog.close();
        childDecisionDialog = null;
      }
      dlg.close();
    },
  };
}

/**
 * Open the `models.dispatch` form: the task type, the prompt, the severity, the intent, the escalation and its
 * reason, the timeout and the optional project (ADR 0019 §2.6).
 *
 * The form decides nothing: it builds the payload `agimaestro model-dispatch` takes and hands it to the ordinary
 * confirmation dialog, which previews the routing decision the program's own router makes and asks for the password.
 * The GUI names no working directory — a project makes the dispatch run in that project's registered path, and no
 * project makes it run in no repository, which is the dispatcher's own default.
 */
export function openModelDispatchDialog(options = {}) {
  const projects = Array.isArray(options.projects) ? options.projects : [];
  let childDecisionDialog = null;

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-decision-dialog-body";

  const form = document.createElement("form");
  form.className = "agm-decision-form";
  form.noValidate = true;

  const intro = document.createElement("p");
  intro.className = "agm-decision-intro";
  intro.textContent = t("models.dispatchDialogIntro");
  form.appendChild(intro);

  const taskSelect = document.createElement("select");
  taskSelect.className = "agm-input";
  taskSelect.id = "agm-dispatch-task-type";
  for (const taskType of DISPATCH_TASK_TYPES) {
    const option = document.createElement("option");
    option.value = taskType;
    option.textContent = taskType;
    taskSelect.appendChild(option);
  }
  taskSelect.value = "ROUTINE_VERIFICATION";
  const taskField = field(t("models.dispatchTaskTypeLabel"), taskSelect, {
    id: "agm-dispatch-task-type",
    help: t("models.dispatchTaskTypeHelp"),
  });

  const promptInput = document.createElement("textarea");
  promptInput.className = "agm-input agm-decision-textarea";
  promptInput.id = "agm-dispatch-prompt";
  promptInput.rows = 8;
  promptInput.maxLength = DISPATCH_PROMPT_MAX_LENGTH;
  promptInput.placeholder = t("models.dispatchPromptPlaceholder");
  const promptField = field(t("models.dispatchPromptLabel"), promptInput, {
    id: "agm-dispatch-prompt",
    help: t("models.dispatchPromptHelp", { count: formatNumber(DISPATCH_PROMPT_MAX_LENGTH) }),
  });

  const promptCount = document.createElement("div");
  promptCount.className = "agm-field-help agm-dispatch-count";
  promptCount.setAttribute("aria-live", "polite");
  function syncPromptCount() {
    promptCount.textContent = t("models.dispatchPromptCount", {
      count: formatNumber(promptInput.value.length),
      max: formatNumber(DISPATCH_PROMPT_MAX_LENGTH),
    });
  }
  promptInput.addEventListener("input", syncPromptCount);
  syncPromptCount();

  const severitySelect = document.createElement("select");
  severitySelect.className = "agm-input";
  severitySelect.id = "agm-dispatch-severity";
  for (const severity of DISPATCH_SEVERITIES) {
    const option = document.createElement("option");
    option.value = severity;
    option.textContent = severity;
    severitySelect.appendChild(option);
  }
  severitySelect.value = DISPATCH_SEVERITY_DEFAULT;
  const severityField = field(t("models.dispatchSeverityLabel"), severitySelect, {
    id: "agm-dispatch-severity",
    help: t("models.dispatchSeverityHelp"),
  });

  const intentSelect = document.createElement("select");
  intentSelect.className = "agm-input";
  intentSelect.id = "agm-dispatch-intent";
  for (const intent of DISPATCH_INTENTS) {
    const option = document.createElement("option");
    option.value = intent;
    option.textContent = intent;
    intentSelect.appendChild(option);
  }
  intentSelect.value = DISPATCH_INTENT_DEFAULT;
  const intentField = field(t("models.dispatchIntentLabel"), intentSelect, {
    id: "agm-dispatch-intent",
    help: t("models.dispatchIntentHelp"),
  });

  const timeoutInput = document.createElement("input");
  timeoutInput.type = "number";
  timeoutInput.className = "agm-input";
  timeoutInput.id = "agm-dispatch-timeout";
  timeoutInput.min = String(DISPATCH_TIMEOUT_MIN);
  timeoutInput.max = String(DISPATCH_TIMEOUT_MAX);
  timeoutInput.step = "1";
  timeoutInput.value = String(DISPATCH_TIMEOUT_DEFAULT);
  const timeoutField = field(t("models.dispatchTimeoutLabel"), timeoutInput, {
    id: "agm-dispatch-timeout",
    help: t("models.dispatchTimeoutHelp", {
      min: formatNumber(DISPATCH_TIMEOUT_MIN),
      max: formatNumber(DISPATCH_TIMEOUT_MAX),
    }),
  });

  const projectSelect = document.createElement("select");
  projectSelect.className = "agm-input";
  projectSelect.id = "agm-dispatch-project";
  const noProject = document.createElement("option");
  noProject.value = "";
  noProject.textContent = t("models.dispatchProjectNone");
  projectSelect.appendChild(noProject);
  for (const project of projects) {
    if (!project || !project.projectKey) {
      continue;
    }
    const option = document.createElement("option");
    option.value = project.projectKey;
    option.textContent = project.displayName
      ? `${project.displayName} (${project.projectKey})`
      : project.projectKey;
    projectSelect.appendChild(option);
  }
  const projectField = field(t("models.dispatchProjectLabel"), projectSelect, {
    id: "agm-dispatch-project",
    help: t("models.dispatchProjectHelp"),
  });

  const escalateRow = document.createElement("label");
  escalateRow.className = "agm-model-picker-item";
  escalateRow.htmlFor = "agm-dispatch-escalate";
  const escalateCb = document.createElement("input");
  escalateCb.id = "agm-dispatch-escalate";
  escalateCb.type = "checkbox";
  escalateCb.className = "agm-checkbox";
  const escalateText = document.createElement("div");
  escalateText.className = "agm-model-picker-main";
  const escalateTitle = document.createElement("span");
  escalateTitle.className = "agm-model-picker-name";
  escalateTitle.textContent = t("models.dispatchEscalateLabel");
  const escalateHelp = document.createElement("span");
  escalateHelp.className = "agm-model-picker-meta";
  escalateHelp.textContent = t("models.dispatchEscalateHelp");
  escalateText.appendChild(escalateTitle);
  escalateText.appendChild(escalateHelp);
  escalateRow.appendChild(escalateCb);
  escalateRow.appendChild(escalateText);

  const reasonInput = document.createElement("input");
  reasonInput.type = "text";
  reasonInput.className = "agm-input";
  reasonInput.id = "agm-dispatch-escalate-reason";
  reasonInput.autocomplete = "off";
  reasonInput.placeholder = t("models.dispatchEscalateReasonPlaceholder");
  reasonInput.disabled = true;
  const reasonField = field(t("models.dispatchEscalateReasonLabel"), reasonInput, {
    id: "agm-dispatch-escalate-reason",
    help: t("models.dispatchEscalateReasonHelp"),
  });
  escalateCb.addEventListener("change", () => {
    reasonInput.disabled = !escalateCb.checked;
    if (!escalateCb.checked) {
      reasonInput.value = "";
      reasonField.clearError();
    }
  });

  form.appendChild(taskField);
  form.appendChild(promptField);
  form.appendChild(promptCount);
  form.appendChild(severityField);
  form.appendChild(intentField);
  form.appendChild(timeoutField);
  form.appendChild(projectField);
  form.appendChild(escalateRow);
  form.appendChild(reasonField);

  function proceed() {
    taskField.clearError();
    promptField.clearError();
    timeoutField.clearError();
    reasonField.clearError();
    const prompt = promptInput.value || "";
    if (!prompt.trim()) {
      promptField.setError(t("models.dispatchPromptRequired"));
      promptInput.focus();
      return;
    }
    if (prompt.length > DISPATCH_PROMPT_MAX_LENGTH) {
      promptField.setError(
        t("models.dispatchPromptTooLong", { max: formatNumber(DISPATCH_PROMPT_MAX_LENGTH) })
      );
      promptInput.focus();
      return;
    }
    const timeout = Number(timeoutInput.value);
    if (
      !Number.isInteger(timeout) ||
      timeout < DISPATCH_TIMEOUT_MIN ||
      timeout > DISPATCH_TIMEOUT_MAX
    ) {
      timeoutField.setError(
        t("models.dispatchTimeoutRange", {
          min: formatNumber(DISPATCH_TIMEOUT_MIN),
          max: formatNumber(DISPATCH_TIMEOUT_MAX),
        })
      );
      timeoutInput.focus();
      return;
    }
    const escalate = Boolean(escalateCb.checked);
    const reason = (reasonInput.value || "").trim();
    if (escalate && !reason) {
      reasonField.setError(t("models.dispatchEscalateReasonRequired"));
      reasonInput.focus();
      return;
    }
    dlg.close();
    childDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.MODELS_DISPATCH,
      payload: buildModelsDispatchPayload({
        taskType: taskSelect.value,
        prompt,
        severity: severitySelect.value,
        intent: intentSelect.value,
        escalate,
        escalateReason: reason,
        timeoutSeconds: timeout,
        projectKey: projectSelect.value || null,
      }),
      onCommitted: options.onCommitted,
      onClose: () => {
        childDecisionDialog = null;
        if (typeof options.onClose === "function") {
          options.onClose();
        }
      },
    });
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    proceed();
  });

  bodyEl.appendChild(form);

  const dlg = dialog(t("decisions.family.modelsDispatch"), bodyEl, [], {
    onClose: () => {
      if (!childDecisionDialog && typeof options.onClose === "function") {
        options.onClose();
      }
    },
  });

  dlg.setActions([
    button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => dlg.close(),
    }),
    button(t("decisions.continuePreview"), {
      kind: "primary",
      onClick: () => proceed(),
    }),
  ]);

  dlg.open();
  window.queueMicrotask(() => {
    promptInput.focus();
  });

  return {
    close() {
      if (childDecisionDialog) {
        childDecisionDialog.close();
        childDecisionDialog = null;
      }
      dlg.close();
    },
  };
}
