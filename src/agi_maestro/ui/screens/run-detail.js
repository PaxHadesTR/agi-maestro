/**
 * Run and report screen (/ui/runs/<run_id>) (docs/gui-design.md, ADR 0018).
 *
 * Displays:
 * - Run header (GET /api/v1/runs/<id>)
 * - SARIF download button (GET /api/v1/reports/<id>/sarif fetched with session -> Blob link)
 * - Rendered Markdown report (GET /api/v1/reports/<id>) via text-only DOM renderer
 * - Paged findings table (GET /api/v1/findings?run_id=, next_offset) with severity,
 *   evidence class, check, status and learned rank
 * - "GitHub code scanning'e yükle" (`report.upload`) and "Advisory'leri GitHub issue
 *   olarak aç" (`advisories.export`, with a checklist of the run's advisories)
 *
 * Uses a CSS container query on .agm-main: below 1100px main width the findings
 * table renders first at full width with the rendered report below it; at 1100px
 * or wider it switches to a two-column layout.
 */

import { ApiError, getFindings, getJob, getJobs, getReport, getReportSarifBlob, getRun, previewOperation } from "../api.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { openAdvisoriesExportDialog, openDecisionDialog } from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { renderMarkdown } from "../components/markdown.js";
import { skeleton } from "../components/skeleton.js";
import {
  evidenceClassBadge,
  findingSeverityBadge,
  findingStatusBadge,
  runStatusBadge,
} from "../components/status-badges.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import { formatDateTime, formatNumber, formatPercent, formatTime, t } from "../i18n.js";
import {
  DECISION_FAMILIES,
  FINDINGS_DECIDE_MAX_ITEMS,
  buildAdvisoriesExportAllPayload,
  buildDeliveryStartPayload,
  buildExecutionAuthorizePayload,
  buildExecutionStartPayload,
  buildFindingsDecidePayload,
  buildRemediationsReplanPayload,
  buildReportUploadPayload,
  buildVerificationRecoverPayload,
  extractDecisionDeliveryJobId,
  extractDecisionJobId,
  extractDecisionNextStep,
} from "../models/decisions.js";
import {
  DELIVERY_JOB_KIND,
  EXECUTION_JOB_KIND,
  extractExecutionDelivery,
  extractExecutionId,
  extractExecutionProjectKey,
  extractExecutionRunId,
  isActiveExecutionJob,
  isDeliverableExecutionJob,
  mapJobDetailPage,
  matchesDeliveryJobForExecution,
} from "../models/job-detail.js";
import { mapJobsDocument } from "../models/jobs.js";
import {
  canStartRunExecution,
  collectRunAdvisories,
  countRunApplyFindings,
  findingAnchorId,
  hasRejectedRemediations,
  isVerificationRecoverableRun,
  mapFindingsDocument,
  mapRunDocument,
  normalizeFindingAnchor,
  runTriggerLabel,
  severityRank,
} from "../models/run.js";
import { bindRouteLink } from "../router.js";

const EXECUTION_LOOKUP_LIMIT = 20;
const EXECUTION_DETAIL_CHECK_LIMIT = 10;
// The export checklist reads every page of the run's findings, so an advisory on a later page is never missed.
const ADVISORY_PAGE_LIMIT = 20;

async function findExistingDeliveryJobId(projectKey, execId, signal) {
  if (!projectKey || !execId) {
    return "";
  }
  try {
    const listRaw = await getJobs(
      { kind: DELIVERY_JOB_KIND, project: projectKey, limit: EXECUTION_LOOKUP_LIMIT },
      { signal }
    );
    const mapped = mapJobsDocument(listRaw);
    const candidates = mapped.jobs.slice(0, EXECUTION_DETAIL_CHECK_LIMIT);
    for (const candidate of candidates) {
      if (!candidate.jobId) {
        continue;
      }
      try {
        const detailRaw = await getJob(candidate.jobId, { signal });
        const detail = mapJobDetailPage(detailRaw);
        if (matchesDeliveryJobForExecution(detail, execId)) {
          return detail.jobId;
        }
      } catch (err) {
        if (err && err.name === "AbortError") {
          throw err;
        }
      }
    }
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw err;
    }
  }
  return "";
}

async function loadExecutionStateForRun(projectKey, targetRunId, signal) {
  if (!projectKey || !targetRunId) {
    return { latestExecution: null, hasActiveExecutionJob: false };
  }
  try {
    const listRaw = await getJobs(
      { kind: EXECUTION_JOB_KIND, project: projectKey, limit: EXECUTION_LOOKUP_LIMIT },
      { signal }
    );
    const mapped = mapJobsDocument(listRaw);
    const hasActiveExecutionJob = mapped.jobs.some((job) => isActiveExecutionJob(job));
    const candidates = mapped.jobs.slice(0, EXECUTION_DETAIL_CHECK_LIMIT);
    let latestExecution = null;
    for (const candidate of candidates) {
      if (!candidate.jobId) {
        continue;
      }
      let detail = null;
      try {
        const detailRaw = await getJob(candidate.jobId, { signal });
        detail = mapJobDetailPage(detailRaw);
      } catch (err) {
        if (err && err.name === "AbortError") {
          throw err;
        }
        continue;
      }
      if (!detail || extractExecutionRunId(detail) !== targetRunId) {
        continue;
      }
      const execId = extractExecutionId(detail);
      const execProjectKey = extractExecutionProjectKey(detail) || projectKey;
      const resultDelivery = extractExecutionDelivery(detail);
      let deliveryJobId = resultDelivery ? resultDelivery.jobId : "";
      let deliverable = isDeliverableExecutionJob(detail);
      if (deliverable && !deliveryJobId && execId && execProjectKey) {
        deliveryJobId = await findExistingDeliveryJobId(execProjectKey, execId, signal);
        if (deliveryJobId) {
          deliverable = false;
        }
      }
      latestExecution = {
        jobId: detail.jobId,
        execId,
        projectKey: execProjectKey,
        deliverable,
        deliveryJobId,
      };
      break;
    }
    return { latestExecution, hasActiveExecutionJob };
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw err;
    }
  }
  return { latestExecution: null, hasActiveExecutionJob: false };
}

function factChip(labelText, valueNode, mono = false) {
  const span = document.createElement("span");
  span.className = "agm-engine-fact";
  const label = document.createElement("span");
  label.className = "agm-engine-fact-label";
  label.textContent = `${labelText}:`;
  const val = document.createElement("span");
  val.className = mono ? "agm-engine-fact-value agm-mono" : "agm-engine-fact-value";
  if (valueNode instanceof Node) {
    val.appendChild(valueNode);
  } else {
    val.textContent = String(valueNode);
  }
  span.appendChild(label);
  span.appendChild(val);
  return span;
}

function renderRunHeader(run, latestExecution = null) {
  const statusGroup = document.createElement("div");
  statusGroup.className = "agm-engine-status-group";
  statusGroup.appendChild(runStatusBadge(run.status));
  if (run.profile) {
    statusGroup.appendChild(badge(run.profile, { tone: "neutral", icon: "info-circle" }));
  }
  if (run.scope) {
    statusGroup.appendChild(badge(run.scope, { tone: "info", icon: "info-circle" }));
  }

  const facts = document.createElement("div");
  facts.className = "agm-engine-facts";

  if (run.projectKey) {
    const projLink = document.createElement("a");
    projLink.className = "agm-table-link agm-mono";
    projLink.textContent = run.projectKey;
    bindRouteLink(projLink, `/ui/projects/${encodeURIComponent(run.projectKey)}`);
    facts.appendChild(factChip(t("runDetail.project"), projLink));
  }
  if (run.primaryModel) {
    facts.appendChild(factChip(t("runDetail.model"), run.primaryModel, true));
  }
  if (run.baseCommit) {
    facts.appendChild(factChip(t("projectDetail.colCommit"), run.baseCommit.slice(0, 8), true));
  }
  if (run.triggerSource) {
    facts.appendChild(factChip(t("projectDetail.colTrigger"), runTriggerLabel(run.triggerSource, t)));
  }
  if (run.startedAt) {
    facts.appendChild(factChip(t("projectDetail.colStarted"), formatDateTime(run.startedAt)));
  }
  if (run.finishedAt) {
    facts.appendChild(factChip(t("runDetail.finishedAt"), formatDateTime(run.finishedAt)));
  }
  if (latestExecution && latestExecution.deliveryJobId) {
    const deliveryLink = document.createElement("a");
    deliveryLink.className = "agm-table-link agm-mono";
    deliveryLink.textContent = latestExecution.deliveryJobId;
    bindRouteLink(deliveryLink, `/ui/jobs/${encodeURIComponent(latestExecution.deliveryJobId)}`);
    facts.appendChild(factChip(t("jobDetail.deliveryJob"), deliveryLink));
  }

  const summaryBar = document.createElement("div");
  summaryBar.className = "agm-engine-summary";
  summaryBar.appendChild(statusGroup);
  summaryBar.appendChild(facts);

  const children = [summaryBar];
  if (run.error) {
    const err = document.createElement("div");
    err.className = "agm-banner agm-banner--danger";
    err.setAttribute("role", "alert");
    err.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    content.textContent = run.error;
    err.appendChild(content);
    children.push(err);
  }

  return card(children, { className: "agm-engine-card", tag: "section" });
}

/** One row of the publication card: the label and the value, monospaced for a branch, a path or a commit. */
function publicationRow(labelText, valueNode, mono = false) {
  const row = document.createElement("div");
  row.className = "agm-kv-row";
  const dt = document.createElement("dt");
  dt.className = "agm-kv-key";
  dt.textContent = labelText;
  const dd = document.createElement("dd");
  dd.className = mono ? "agm-kv-val agm-mono" : "agm-kv-val";
  if (valueNode instanceof Node) {
    dd.appendChild(valueNode);
  } else {
    dd.textContent = valueNode === null || valueNode === undefined || valueNode === ""
      ? t("common.none")
      : String(valueNode);
  }
  row.appendChild(dt);
  row.appendChild(dd);
  return row;
}

/**
 * The run's publication into the audited repository (ADR 0020 §6): published, waiting, or parked with the reason.
 *
 * The card names the branch and the commit that carried the files, and links the job that owns a parked
 * publication, so the owner can resume it from the job screen.
 */
function renderReportPublication(publication) {
  const status = String(publication.status || "").toLowerCase();
  const tone = status === "published" ? "success" : status === "parked" ? "danger" : "neutral";
  const label =
    status === "published"
      ? t("runDetail.reportPublished")
      : status === "parked"
        ? t("runDetail.reportParked")
        : t("runDetail.reportPending");

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("runDetail.reportPublishHeading");
  head.appendChild(heading);
  head.appendChild(badge(label, { tone, icon: status === "parked" ? "alert-triangle" : "send" }));

  const dl = document.createElement("dl");
  dl.className = "agm-kv-list agm-kv-list--compact";
  if (publication.branch) {
    dl.appendChild(publicationRow(t("runDetail.reportPublishBranch"), publication.branch, true));
  }
  if (publication.path) {
    dl.appendChild(publicationRow(t("runDetail.reportPublishPath"), publication.path, true));
  }
  if (publication.commitSha) {
    dl.appendChild(publicationRow(t("runDetail.reportPublishCommit"), publication.commitSha.slice(0, 12), true));
  }
  if (publication.publishedAt) {
    dl.appendChild(publicationRow(t("runDetail.reportPublishAt"), formatDateTime(publication.publishedAt)));
  }
  if (publication.jobId) {
    const jobLink = document.createElement("a");
    jobLink.className = "agm-table-link agm-mono";
    jobLink.textContent = publication.jobId;
    bindRouteLink(jobLink, `/ui/jobs/${encodeURIComponent(publication.jobId)}`);
    dl.appendChild(publicationRow(t("runDetail.reportPublishJob"), jobLink));
  }

  const children = [head, dl];
  if (publication.error) {
    const err = document.createElement("div");
    err.className = "agm-banner agm-banner--danger";
    err.setAttribute("role", "alert");
    err.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    content.textContent = publication.error;
    err.appendChild(content);
    children.push(err);
  }
  return card(children, { className: "agm-engine-card", tag: "section" });
}

function formatLearnedRankCell(rank) {
  if (!rank || typeof rank.score !== "number") {
    return "—";
  }
  const basisLabel = rank.basis === "project" ? t("runDetail.rankBasisProject") : t("runDetail.rankBasisGlobal");
  const wrap = document.createElement("div");
  wrap.className = "agm-cell-stack agm-cell-stack--right";
  const scoreSpan = document.createElement("span");
  scoreSpan.className = "agm-tabular";
  scoreSpan.textContent = formatPercent(rank.score, { isFraction: true });
  const basisSpan = document.createElement("span");
  basisSpan.className = "agm-list-meta";
  basisSpan.textContent = basisLabel;
  wrap.appendChild(scoreSpan);
  wrap.appendChild(basisSpan);
  return wrap;
}

function learnedRankTitle(rank) {
  if (!rank || typeof rank.score !== "number") {
    return "";
  }
  return t("runDetail.rankTooltip", {
    applies: formatNumber(rank.applies),
    dismissals: formatNumber(rank.dismissals),
    projectDecisions: formatNumber(rank.projectDecisions),
  });
}

/**
 * Mount the Run and report screen.
 *
 * @param {{
 *   runId: string,
 *   hash?: string,
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   setPageMeta?: (meta: {title?: string, breadcrumbs?: Array<{label: string, path: string|null}>}) => void,
 *   eventBus?: any,
 *   onDecisionsChanged?: () => void,
 * }} context
 */
export function renderRunDetail(context) {
  const runId = context.runId;
  const targetAnchor = normalizeFindingAnchor(context.hash);

  const container = document.createElement("div");
  container.className = "agm-section";

  const updatedLabel = document.createElement("span");
  updatedLabel.className = "agm-section-meta";

  let downloadingSarif = false;
  const sarifBtn = button(t("runDetail.downloadSarif"), {
    kind: "secondary",
    iconName: "download",
    onClick: () => downloadSarif(),
  });

  const uploadBtn = button(t("runDetail.uploadSarif"), {
    kind: "secondary",
    iconName: "globe",
    onClick: () => openUploadReport(),
  });

  const advisoriesBtn = button(t("runDetail.exportAdvisories"), {
    kind: "secondary",
    iconName: "external-link",
    onClick: () => openExportAdvisories(),
  });

  const refreshBtn = button(t("common.refresh"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => load({ userTriggered: true }),
  });

  context.setHeaderActions([updatedLabel, sarifBtn, uploadBtn, advisoriesBtn, refreshBtn]);

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let loadingMore = false;
  let scrolledToAnchor = false;
  let state = null;
  let activeDecisionDialog = null;
  let executionNextStep = "";
  let authorizedApproval = null;
  let executionStartSuccess = null;
  let replanSuccess = null;
  let deliverySuccess = null;
  const deliveredExecIds = new Set();
  const selectedIds = new Set();

  function canDeliverLatestExecution() {
    const latest = state && state.latestExecution ? state.latestExecution : null;
    if (!latest || !latest.deliverable || !latest.execId || !latest.projectKey) {
      return false;
    }
    if (deliveredExecIds.has(latest.execId)) {
      return false;
    }
    return true;
  }

  function syncHeaderActions() {
    if (destroyed) {
      return;
    }
    const actions = [updatedLabel, sarifBtn, uploadBtn, advisoriesBtn, refreshBtn];
    // The server counts the whole run, so a large run's first page never hides or undercounts the button.
    const applyCount = state ? countRunApplyFindings(state.run, state.findings) : 0;
    const projectKey = state && state.run ? state.run.projectKey : "";
    const canStartExec = canStartRunExecution(state && state.run, {
      hasActiveExecutionJob: Boolean(state && state.hasActiveExecutionJob),
      localApproval: authorizedApproval,
    });
    const hasAuthorize = applyCount > 0 && Boolean(projectKey);
    const hasReplan =
      Boolean(projectKey) &&
      hasRejectedRemediations(state && state.run, state && state.findings);
    let hasPrimary = false;
    if (canStartExec) {
      const startExecBtn = button(t("runDetail.startExecution"), {
        kind: "primary",
        iconName: "lock",
        onClick: () => openStartExecution(),
      });
      actions.push(startExecBtn);
      hasPrimary = true;
    }
    if (hasAuthorize) {
      const label =
        applyCount === 1
          ? t("runDetail.authorizeExecutionOne")
          : t("runDetail.authorizeExecution", { count: formatNumber(applyCount) });
      const authorizeBtn = button(label, {
        kind: hasPrimary ? "secondary" : "primary",
        iconName: "lock",
        onClick: () => openAuthorizeExecution(),
      });
      actions.push(authorizeBtn);
      hasPrimary = true;
    }
    if (hasReplan) {
      const replanBtn = button(t("runDetail.replanRemediations"), {
        kind: hasPrimary ? "secondary" : "primary",
        iconName: "refresh",
        onClick: () => openReplanRemediations(),
      });
      actions.push(replanBtn);
      hasPrimary = true;
    }
    if (canDeliverLatestExecution()) {
      const deliverBtn = button(t("runDetail.deliverExecution"), {
        kind: hasPrimary ? "secondary" : "primary",
        iconName: "send",
        onClick: () => openStartDelivery(),
      });
      actions.push(deliverBtn);
      hasPrimary = true;
    }
    if (isVerificationRecoverableRun(state && state.run)) {
      const requeueBtn = button(t("runDetail.requeueVerification"), {
        kind: hasPrimary ? "secondary" : "primary",
        iconName: "refresh",
        onClick: () => openRequeueVerification(),
      });
      actions.push(requeueBtn);
    }
    context.setHeaderActions(actions);
  }

  function openUploadReport() {
    if (!state || !state.run) {
      return;
    }
    const targetRunId = state.run.runId || runId;
    if (!targetRunId) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.REPORT_UPLOAD,
      runId: targetRunId,
      payload: buildReportUploadPayload(targetRunId),
      onCommitted: () => {
        if (!destroyed) {
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  /**
   * Read every page of the run's findings, so the export checklist lists an advisory on a later page too.
   */
  async function collectAdvisoriesForExport(targetRunId) {
    let rows = state && Array.isArray(state.findings) ? state.findings.slice() : [];
    let offset = state ? state.nextOffset : null;
    let pages = 0;
    while (offset !== null && pages < ADVISORY_PAGE_LIMIT) {
      const page = mapFindingsDocument(await getFindings({ runId: targetRunId, limit: 50, offset }));
      rows = rows.concat(page.findings);
      offset = page.nextOffset;
      pages += 1;
    }
    const model = collectRunAdvisories(rows);
    const openIds = await openAdvisoryIds(targetRunId);
    if (openIds === null) {
      return model;
    }
    const advisories = model.advisories.filter((row) => openIds.indexOf(row.findingId) !== -1);
    return {
      advisories,
      exportable: advisories.filter((row) => !row.exported),
      exportedCount: advisories.filter((row) => row.exported).length,
    };
  }

  /**
   * The ids the server would export for this run, read from its own `advisories.export` preview.
   *
   * The preview with an empty list is every open advisory of the run — the read `export_plan` makes — so the checklist
   * shows exactly what the server would open instead of a client-side guess that could name a closed or unpromoted
   * finding the server refuses. A run with no open advisory answers `400 invalid`, which is an empty list; any other
   * failure answers `null`, and the client's own filter stands.
   */
  async function openAdvisoryIds(targetRunId) {
    try {
      const preview = await previewOperation(
        DECISION_FAMILIES.ADVISORIES_EXPORT,
        buildAdvisoriesExportAllPayload(targetRunId)
      );
      const items = preview && Array.isArray(preview.items) ? preview.items : [];
      const ids = [];
      for (const item of items) {
        const kind = String(item && item.kind ? item.kind : "");
        if ((kind === "issue" || kind === "skipped") && item.id) {
          ids.push(String(item.id));
        }
      }
      return ids;
    } catch (error) {
      if (error instanceof ApiError && error.status === 400) {
        return [];
      }
      return null;
    }
  }

  async function openExportAdvisories() {
    if (!state || !state.run) {
      return;
    }
    const targetRunId = state.run.runId || runId;
    if (!targetRunId) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    advisoriesBtn.disabled = true;
    advisoriesBtn.setAttribute("aria-busy", "true");
    try {
      const model = await collectAdvisoriesForExport(targetRunId);
      if (destroyed) {
        return;
      }
      activeDecisionDialog = openAdvisoriesExportDialog({
        runId: targetRunId,
        advisories: model.advisories,
        onCommitted: () => {
          if (!destroyed) {
            load({ userTriggered: false });
          }
        },
        onClose: () => {
          activeDecisionDialog = null;
        },
      });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      toast(t("runDetail.advisoriesLoadError"), { tone: "danger" });
    } finally {
      if (!destroyed) {
        advisoriesBtn.disabled = false;
        advisoriesBtn.removeAttribute("aria-busy");
      }
    }
  }

  function openReplanRemediations() {
    if (!state || !state.run || !state.run.projectKey) {
      return;
    }
    const targetProject = state.run.projectKey;
    const targetRunId = state.run.runId || runId;
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.REMEDIATIONS_REPLAN,
      runId: targetRunId,
      payload: buildRemediationsReplanPayload(targetProject, targetRunId),
      onCommitted: (response) => {
        replanSuccess = {
          jobId: extractDecisionJobId(response),
          nextStep: extractDecisionNextStep(response),
        };
        if (!destroyed) {
          renderView();
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openStartExecution() {
    if (!state || !state.run || !state.run.projectKey) {
      return;
    }
    const targetProject = state.run.projectKey;
    const targetRunId = state.run.runId || runId;
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.EXECUTION_START,
      runId: targetRunId,
      payload: buildExecutionStartPayload(targetProject, targetRunId),
      onCommitted: (response) => {
        authorizedApproval = null;
        executionStartSuccess = {
          jobId: extractDecisionJobId(response),
          nextStep: extractDecisionNextStep(response),
        };
        if (state) {
          state.hasActiveExecutionJob = true;
        }
        if (!destroyed) {
          renderView();
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function renderJobStartedCallout(titleText, fallbackBodyText, jobInfo, onDismiss) {
    const callout = document.createElement("div");
    callout.className = "agm-banner agm-banner--success agm-next-step-callout";
    callout.setAttribute("role", "status");
    callout.setAttribute("aria-live", "polite");
    callout.appendChild(icon("check", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = titleText;
    const text = document.createElement("div");
    text.className = "agm-next-step-text";
    text.textContent = jobInfo.nextStep || fallbackBodyText;
    content.appendChild(title);
    content.appendChild(text);

    if (jobInfo.jobId) {
      const linkRow = document.createElement("div");
      linkRow.className = "agm-delivery-job-link-row";
      const jobLink = document.createElement("a");
      jobLink.className = "agm-table-link";
      jobLink.textContent = `${t("jobs.openJobDetail")}: `;
      const jobCode = document.createElement("code");
      jobCode.className = "agm-mono";
      jobCode.textContent = jobInfo.jobId;
      jobLink.appendChild(jobCode);
      bindRouteLink(jobLink, `/ui/jobs/${encodeURIComponent(jobInfo.jobId)}`);
      linkRow.appendChild(jobLink);
      content.appendChild(linkRow);
    }

    callout.appendChild(content);
    callout.appendChild(
      button(t("common.close"), {
        kind: "ghost",
        iconName: "x",
        iconOnly: true,
        ariaLabel: t("common.close"),
        title: t("common.close"),
        onClick: onDismiss,
      })
    );
    return callout;
  }

  function openRequeueVerification() {
    if (!isVerificationRecoverableRun(state && state.run)) {
      return;
    }
    const targetProject = state.run.projectKey;
    const targetRunId = state.run.runId || runId;
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.VERIFICATION_RECOVER,
      runId: targetRunId,
      payload: buildVerificationRecoverPayload(targetProject, targetRunId, "requeue"),
      onCommitted: () => {
        if (!destroyed) {
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openStartDelivery() {
    if (!canDeliverLatestExecution()) {
      return;
    }
    const latest = state.latestExecution;
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.DELIVERY_START,
      payload: buildDeliveryStartPayload(latest.projectKey, latest.execId),
      onCommitted: (response) => {
        const deliveryJobId = extractDecisionDeliveryJobId(response);
        const nextStep = extractDecisionNextStep(response);
        deliveredExecIds.add(latest.execId);
        deliverySuccess = {
          jobId: deliveryJobId,
          nextStep,
          execId: latest.execId,
        };
        if (deliveryJobId && state && state.latestExecution) {
          state.latestExecution.deliverable = false;
          state.latestExecution.deliveryJobId = deliveryJobId;
        }
        if (!destroyed) {
          renderView();
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function renderDeliverySuccessCallout() {
    const callout = document.createElement("div");
    callout.className = "agm-banner agm-banner--success agm-next-step-callout";
    callout.setAttribute("role", "status");
    callout.setAttribute("aria-live", "polite");
    callout.appendChild(icon("check", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("decisions.deliveryStartedTitle");
    const text = document.createElement("div");
    text.className = "agm-next-step-text";
    text.textContent = deliverySuccess.nextStep || t("decisions.deliveryStartedBody");
    content.appendChild(title);
    content.appendChild(text);

    if (deliverySuccess.jobId) {
      const linkRow = document.createElement("div");
      linkRow.className = "agm-delivery-job-link-row";
      const jobLink = document.createElement("a");
      jobLink.className = "agm-table-link";
      jobLink.textContent = `${t("decisions.openDeliveryJob")}: `;
      const jobCode = document.createElement("code");
      jobCode.className = "agm-mono";
      jobCode.textContent = deliverySuccess.jobId;
      jobLink.appendChild(jobCode);
      bindRouteLink(jobLink, `/ui/jobs/${encodeURIComponent(deliverySuccess.jobId)}`);
      linkRow.appendChild(jobLink);
      content.appendChild(linkRow);
    }

    callout.appendChild(content);

    const dismissBtn = button(t("common.close"), {
      kind: "ghost",
      iconName: "x",
      iconOnly: true,
      ariaLabel: t("common.close"),
      title: t("common.close"),
      onClick: () => {
        deliverySuccess = null;
        renderView();
      },
    });
    callout.appendChild(dismissBtn);
    return callout;
  }

  function openAuthorizeExecution() {
    if (!state || !state.run || !state.run.projectKey) {
      return;
    }
    const effectiveRunId = state.run.runId || runId;
    if (!effectiveRunId) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.EXECUTION_AUTHORIZE,
      runId: effectiveRunId,
      payload: buildExecutionAuthorizePayload(state.run.projectKey, effectiveRunId),
      onCommitted: (response) => {
        const resultObj =
          response && response.result && typeof response.result === "object"
            ? response.result
            : response;
        authorizedApproval = {
          approvalId:
            resultObj && typeof resultObj.approval_id === "string" ? resultObj.approval_id : "",
          status: "AUTHORIZED",
          expiresAt: resultObj && resultObj.expires_at ? resultObj.expires_at : null,
        };
        const nextStep = extractDecisionNextStep(response);
        if (nextStep) {
          executionNextStep = nextStep;
        }
        if (!destroyed) {
          renderView();
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function renderNextStepCallout() {
    const callout = document.createElement("div");
    callout.className = "agm-banner agm-banner--success agm-next-step-callout";
    callout.setAttribute("role", "status");
    callout.setAttribute("aria-live", "polite");
    callout.appendChild(icon("check", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("runDetail.executionAuthorizedTitle");
    const text = document.createElement("div");
    text.className = "agm-next-step-text";
    text.textContent = executionNextStep;
    content.appendChild(title);
    content.appendChild(text);
    callout.appendChild(content);

    const dismissBtn = button(t("common.close"), {
      kind: "ghost",
      iconName: "x",
      iconOnly: true,
      ariaLabel: t("common.close"),
      title: t("common.close"),
      onClick: () => {
        executionNextStep = "";
        renderView();
      },
    });
    callout.appendChild(dismissBtn);
    return callout;
  }

  function openBatchDecision(decision) {
    const ids = Array.from(selectedIds);
    if (ids.length === 0 || ids.length > FINDINGS_DECIDE_MAX_ITEMS) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    const effectiveRunId = (state && state.run && state.run.runId) || runId;
    const isDismiss = decision === "DISMISS";
    const summaryItems = isDismiss && state
      ? state.findings
          .filter((row) => selectedIds.has(row.findingId))
          .map((row) => ({
            label: row.title || row.findingId,
            detail: row.location || row.checkId || "",
          }))
      : [];
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.FINDINGS_DECIDE,
      runId: effectiveRunId,
      payload: isDismiss ? null : buildFindingsDecidePayload(effectiveRunId, ids, decision),
      requireNote: isDismiss,
      noteSummaryItems: summaryItems,
      buildPayload: isDismiss
        ? (note) => buildFindingsDecidePayload(effectiveRunId, ids, "DISMISS", note)
        : undefined,
      onCommitted: () => {
        selectedIds.clear();
        if (typeof context.onDecisionsChanged === "function") {
          context.onDecisionsChanged();
        }
        if (!destroyed) {
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  async function downloadSarif() {
    if (downloadingSarif || destroyed) {
      return;
    }
    downloadingSarif = true;
    sarifBtn.disabled = true;
    sarifBtn.setAttribute("aria-busy", "true");
    try {
      const blob = await getReportSarifBlob(runId, { includeAdvisories: true });
      if (destroyed) {
        return;
      }
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = `${runId}.sarif.json`;
      document.body.appendChild(anchor);
      anchor.click();
      document.body.removeChild(anchor);
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
      toast(t("runDetail.sarifDownloaded"), { tone: "success" });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      toast(t("runDetail.sarifError"), { tone: "danger" });
    } finally {
      downloadingSarif = false;
      if (!destroyed) {
        sarifBtn.disabled = false;
        sarifBtn.removeAttribute("aria-busy");
      }
    }
  }

  function renderFindingsSection() {
    const section = document.createElement("section");
    section.className = "agm-section";

    const head = document.createElement("div");
    head.className = "agm-section-head";
    const heading = document.createElement("h2");
    heading.textContent = t("runDetail.findingsHeading");
    head.appendChild(heading);
    const meta = document.createElement("span");
    meta.className = "agm-section-meta";
    meta.textContent = t("runDetail.findingsLoaded", { count: formatNumber(state.findings.length) });
    head.appendChild(meta);
    section.appendChild(head);

    if (state.findings.length === 0) {
      section.appendChild(
        empty(t("runDetail.findingsEmptyTitle"), t("runDetail.findingsEmptyBody"), null, {
          iconName: "bug",
        })
      );
      return section;
    }

    const rowCheckboxes = new Map();
    const selectAllInput = document.createElement("input");
    selectAllInput.type = "checkbox";
    selectAllInput.className = "agm-checkbox";
    selectAllInput.setAttribute("aria-label", t("decisions.selectAllFindings"));

    const actionBar = document.createElement("div");
    actionBar.className = "agm-decision-bar agm-hidden";
    actionBar.setAttribute("role", "region");
    actionBar.setAttribute("aria-label", t("decisions.batchActionsLabel"));

    const barInfo = document.createElement("div");
    barInfo.className = "agm-decision-bar-info";
    const countSpan = document.createElement("span");
    countSpan.className = "agm-decision-bar-count";
    const clearSelBtn = button(t("decisions.clearSelection"), {
      kind: "ghost",
      onClick: () => {
        selectedIds.clear();
        syncSelectionUi();
      },
    });
    const limitNote = document.createElement("span");
    limitNote.className = "agm-decision-bar-limit agm-hidden";
    barInfo.appendChild(countSpan);
    barInfo.appendChild(clearSelBtn);
    barInfo.appendChild(limitNote);

    const barButtons = document.createElement("div");
    barButtons.className = "agm-decision-bar-actions";

    const applyBtn = button(t("decisions.apply"), {
      kind: "primary",
      iconName: "check",
      onClick: () => openBatchDecision("APPLY"),
    });
    const deferBtn = button(t("decisions.defer"), {
      kind: "secondary",
      iconName: "alert-circle",
      onClick: () => openBatchDecision("DEFER"),
    });
    const dismissBtn = button(t("decisions.dismiss"), {
      kind: "danger",
      iconName: "x",
      onClick: () => openBatchDecision("DISMISS"),
    });
    const skipBtn = button(t("decisions.skip"), {
      kind: "secondary",
      iconName: "chevron-right",
      onClick: () => openBatchDecision("SKIP"),
    });
    const decisionBtns = [applyBtn, deferBtn, dismissBtn, skipBtn];
    barButtons.appendChild(applyBtn);
    barButtons.appendChild(deferBtn);
    barButtons.appendChild(dismissBtn);
    barButtons.appendChild(skipBtn);

    actionBar.appendChild(barInfo);
    actionBar.appendChild(barButtons);

    function syncSelectionUi() {
      const total = state.findings.length;
      const selectedCount = selectedIds.size;
      selectAllInput.checked = total > 0 && selectedCount === total;
      selectAllInput.indeterminate = selectedCount > 0 && selectedCount < total;

      for (const [fid, cb] of rowCheckboxes.entries()) {
        const isSelected = selectedIds.has(fid);
        cb.checked = isSelected;
        const tr = cb.closest("tr");
        if (tr) {
          tr.classList.toggle("agm-table-row--selected", isSelected);
        }
      }

      actionBar.classList.toggle("agm-hidden", selectedCount === 0);
      if (selectedCount > 0) {
        countSpan.textContent =
          selectedCount === 1
            ? t("decisions.selectedCountOne")
            : t("decisions.selectedCount", { count: formatNumber(selectedCount) });
        const overLimit = selectedCount > FINDINGS_DECIDE_MAX_ITEMS;
        limitNote.classList.toggle("agm-hidden", !overLimit);
        limitNote.textContent = overLimit
          ? t("decisions.tooManySelected", { max: formatNumber(FINDINGS_DECIDE_MAX_ITEMS) })
          : "";
        for (const btn of decisionBtns) {
          btn.disabled = overLimit;
        }
      }
    }

    selectAllInput.addEventListener("change", () => {
      if (selectAllInput.checked) {
        for (const row of state.findings) {
          if (row.findingId) {
            selectedIds.add(row.findingId);
          }
        }
      } else {
        selectedIds.clear();
      }
      syncSelectionUi();
    });

    const columns = [
      {
        key: "_select",
        label: t("decisions.selectAllFindings"),
        width: "36px",
        cellClass: "agm-table-cell--checkbox",
        headerRender: () => selectAllInput,
        render: (row) => {
          const cb = document.createElement("input");
          cb.type = "checkbox";
          cb.className = "agm-checkbox";
          cb.checked = selectedIds.has(row.findingId);
          cb.setAttribute(
            "aria-label",
            t("decisions.selectFinding", { title: row.title || row.findingId })
          );
          cb.addEventListener("change", () => {
            if (cb.checked) {
              selectedIds.add(row.findingId);
            } else {
              selectedIds.delete(row.findingId);
            }
            syncSelectionUi();
          });
          rowCheckboxes.set(row.findingId, cb);
          return cb;
        },
      },
      {
        key: "severity",
        label: t("findings.colSeverity"),
        sortable: true,
        sortValue: (row) => severityRank(row.severity),
        render: (row) => findingSeverityBadge(row.severity),
      },
      {
        key: "title",
        label: t("findings.colFinding"),
        truncate: true,
        maxWidth: "360px",
        sortable: true,
        title: (row) => (row.location ? `${row.title} (${row.location})` : row.title),
        render: (row) => {
          const stack = document.createElement("div");
          stack.className = "agm-cell-stack";
          const titleLink = document.createElement("a");
          titleLink.className = "agm-table-link agm-truncate";
          titleLink.textContent = row.title || row.findingId;
          bindRouteLink(titleLink, `/ui/findings/${encodeURIComponent(row.findingId)}`);
          stack.appendChild(titleLink);
          if (row.location) {
            const locEl = document.createElement("span");
            locEl.className = "agm-list-meta agm-mono agm-truncate";
            locEl.textContent = row.location;
            stack.appendChild(locEl);
          }
          return stack;
        },
      },
      {
        key: "evidenceClass",
        label: t("findings.colEvidence"),
        sortable: true,
        render: (row) => evidenceClassBadge(row.evidenceClass),
      },
      {
        key: "checkId",
        label: t("findings.colCheck"),
        mono: true,
        sortable: true,
      },
      {
        key: "status",
        label: t("findings.colStatus"),
        sortable: true,
        sortValue: (row) => row.activeDecision || row.verificationStatus || row.lifecycle,
        render: (row) => findingStatusBadge(row.lifecycle, row.verificationStatus, row.activeDecision),
      },
      {
        key: "learnedRank",
        label: t("findings.colLearnedRank"),
        numeric: true,
        sortable: true,
        sortValue: (row) => (row.learnedRank && typeof row.learnedRank.score === "number" ? row.learnedRank.score : null),
        title: (row) => learnedRankTitle(row.learnedRank),
        render: (row) => formatLearnedRankCell(row.learnedRank),
      },
    ];

    section.appendChild(
      table(columns, state.findings, {
        ariaLabel: t("runDetail.findingsHeading"),
        caption: t("runDetail.findingsHeading"),
        stickyHeader: true,
        rowId: (row) => findingAnchorId(row.findingId),
        highlightedRowId: targetAnchor || null,
        rowClass: (row) => (selectedIds.has(row.findingId) ? "agm-table-row--selected" : ""),
      })
    );
    section.appendChild(actionBar);
    syncSelectionUi();

    if (state.nextOffset !== null) {
      const moreRow = document.createElement("div");
      moreRow.className = "agm-pager-row";
      const loadMoreBtn = button(
        loadingMore ? t("app.loading") : t("runDetail.loadMoreFindings"),
        {
          kind: "secondary",
          iconName: "refresh",
          busy: loadingMore,
          onClick: () => loadNextFindingsPage(),
        }
      );
      moreRow.appendChild(loadMoreBtn);
      section.appendChild(moreRow);
    }

    return section;
  }

  function renderReportSection() {
    const section = document.createElement("section");
    section.className = "agm-section";

    const head = document.createElement("div");
    head.className = "agm-section-head";
    const heading = document.createElement("h2");
    heading.textContent = t("runDetail.reportHeading");
    head.appendChild(heading);
    section.appendChild(head);

    if (state.reportText === null) {
      section.appendChild(
        empty(t("runDetail.reportEmptyTitle"), t("runDetail.reportEmptyBody"), null, {
          iconName: "info-circle",
        })
      );
      return section;
    }

    section.appendChild(card(renderMarkdown(state.reportText), { tag: "article" }));
    return section;
  }

  function scrollAnchorIfNeeded() {
    if (!targetAnchor || scrolledToAnchor) {
      return;
    }
    const targetEl = document.getElementById(targetAnchor);
    if (targetEl && typeof targetEl.scrollIntoView === "function") {
      scrolledToAnchor = true;
      targetEl.scrollIntoView({ block: "center" });
    }
  }

  function renderView() {
    if (!state || !state.run) {
      return;
    }

    if (typeof context.setPageMeta === "function") {
      const crumbs = [{ label: t("nav.projects"), path: "/ui/projects" }];
      if (state.run.projectKey) {
        crumbs.push({
          label: state.run.projectKey,
          path: `/ui/projects/${encodeURIComponent(state.run.projectKey)}`,
        });
      }
      crumbs.push({ label: state.run.runId || runId, path: null });
      context.setPageMeta({
        title: state.run.runId || runId,
        breadcrumbs: crumbs,
      });
    }

    syncHeaderActions();

    const twoCol = document.createElement("div");
    twoCol.className = "agm-two-col agm-two-col--run";
    twoCol.appendChild(renderFindingsSection());
    twoCol.appendChild(renderReportSection());

    const nodes = [renderRunHeader(state.run, state.latestExecution)];
    if (state.run.reportPublication) {
      nodes.push(renderReportPublication(state.run.reportPublication));
    }
    if (executionNextStep) {
      nodes.push(renderNextStepCallout());
    }
    if (executionStartSuccess) {
      nodes.push(
        renderJobStartedCallout(
          t("runDetail.executionStartedTitle"),
          t("runDetail.executionStartedBody"),
          executionStartSuccess,
          () => {
            executionStartSuccess = null;
            renderView();
          }
        )
      );
    }
    if (replanSuccess) {
      nodes.push(
        renderJobStartedCallout(
          t("runDetail.replanStartedTitle"),
          t("runDetail.replanStartedBody"),
          replanSuccess,
          () => {
            replanSuccess = null;
            renderView();
          }
        )
      );
    }
    if (deliverySuccess) {
      nodes.push(renderDeliverySuccessCallout());
    }
    nodes.push(twoCol);

    container.replaceChildren(...nodes);
    scrollAnchorIfNeeded();
  }

  async function loadNextFindingsPage() {
    if (destroyed || loadingMore || !state || state.nextOffset === null) {
      return;
    }
    loadingMore = true;
    renderView();
    try {
      const page = mapFindingsDocument(
        await getFindings({ runId, limit: 50, offset: state.nextOffset })
      );
      if (destroyed) {
        return;
      }
      state.findings = state.findings.concat(page.findings);
      state.nextOffset = page.nextOffset;
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      toast(t("runDetail.loadErrorTitle"), { tone: "danger" });
    } finally {
      loadingMore = false;
      if (!destroyed) {
        renderView();
      }
    }
  }

  function renderError() {
    const banner = errorBanner(
      t("runDetail.loadErrorTitle"),
      t("runDetail.loadErrorBody"),
      () => load({ userTriggered: true })
    );
    if (state) {
      renderView();
      container.prepend(banner);
    } else {
      container.replaceChildren(banner);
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
      const [runRaw, reportRaw, findingsRaw] = await Promise.all([
        getRun(runId, { signal: controller.signal }),
        getReport(runId, { signal: controller.signal }).catch((err) => {
          if (err instanceof ApiError && err.status === 404) {
            return null;
          }
          throw err;
        }),
        getFindings({ runId, limit: 50, offset: 0 }, { signal: controller.signal }),
      ]);

      if (destroyed || activeController !== controller) {
        return;
      }

      const run = mapRunDocument(runRaw);
      const firstPage = mapFindingsDocument(findingsRaw);
      let findings = firstPage.findings;
      let nextOffset = firstPage.nextOffset;

      // Preserve already-loaded pages on background refresh if the user paged further.
      if (state && state.findings.length > findings.length) {
        while (nextOffset !== null && findings.length < state.findings.length) {
          const extra = mapFindingsDocument(
            await getFindings({ runId, limit: 50, offset: nextOffset }, { signal: controller.signal })
          );
          if (destroyed || activeController !== controller) {
            return;
          }
          findings = findings.concat(extra.findings);
          nextOffset = extra.nextOffset;
        }
      }

      const { latestExecution, hasActiveExecutionJob } = await loadExecutionStateForRun(
        run.projectKey,
        run.runId || runId,
        controller.signal
      );
      if (destroyed || activeController !== controller) {
        return;
      }
      if (hasActiveExecutionJob) {
        authorizedApproval = null;
      }

      state = {
        run,
        reportText: reportRaw,
        findings,
        nextOffset,
        latestExecution,
        hasActiveExecutionJob,
      };
      const validIds = new Set(findings.map((row) => row.findingId));
      for (const id of Array.from(selectedIds)) {
        if (!validIds.has(id)) {
          selectedIds.delete(id);
        }
      }

      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(new Date()) });
      renderView();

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
      renderError();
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

  container.replaceChildren(skeleton({ prose: true, rows: 5, label: t("runDetail.loading") }));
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
      if (activeDecisionDialog) {
        activeDecisionDialog.close();
        activeDecisionDialog = null;
      }
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
    },
  };
}
