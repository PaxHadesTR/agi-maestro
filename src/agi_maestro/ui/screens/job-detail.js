/**
 * Job detail screen (/ui/jobs/<id>) (docs/gui-design.md, ADR 0018).
 *
 * Reads GET /api/v1/jobs/<id> and renders:
 * - Job summary (state, kind, project, attempts, timestamps, lease, error)
 * - NEEDS_ATTENTION command as a copyable code line
 * - Steps reached (name, state, start, end)
 * - Budget usage (and verification budget for audits)
 * - Log tail in a monospace scroll box that follows the end while new lines arrive
 *   (auto-refreshing while the job is running)
 * - Payload and result JSON blocks
 */

import { ApiError, getJob, getJobs } from "../api.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { openDecisionDialog } from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { skeleton } from "../components/skeleton.js";
import { jobStateBadge } from "../components/status-badges.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import { formatCurrencyUsd, formatDateTime, formatNumber, formatTime, t } from "../i18n.js";
import {
  DECISION_FAMILIES,
  buildDeliveryStartPayload,
  buildExecutionResumePayload,
  buildJobsCancelPayload,
  buildJobsResumePayload,
  extractDecisionDeliveryJobId,
  extractDecisionNextStep,
} from "../models/decisions.js";
import {
  DELIVERY_JOB_KIND,
  extractExecutionDelivery,
  extractExecutionId,
  extractExecutionProjectKey,
  isDeliverableExecutionJob,
  isJobRunning,
  isResumableExecutionJob,
  mapJobDetailPage,
  matchesDeliveryJobForExecution,
} from "../models/job-detail.js";
import { isJobCancellable, isJobResumable, jobKindLabel, mapJobsDocument } from "../models/jobs.js";
import { bindRouteLink, navigate } from "../router.js";

const RUNNING_POLL_MS = 2000;
const DELIVERY_LOOKUP_LIMIT = 20;
const DELIVERY_DETAIL_CHECK_LIMIT = 10;

async function findExistingDeliveryJobId(projectKey, execId, signal) {
  if (!projectKey || !execId) {
    return "";
  }
  try {
    const listRaw = await getJobs(
      { kind: DELIVERY_JOB_KIND, project: projectKey, limit: DELIVERY_LOOKUP_LIMIT },
      { signal }
    );
    const mapped = mapJobsDocument(listRaw);
    const candidates = mapped.jobs.slice(0, DELIVERY_DETAIL_CHECK_LIMIT);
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

async function copyText(text, successKey, failKey) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      toast(t(successKey), { tone: "success", duration: 2500 });
      return;
    }
  } catch {
    // Fall through to failure toast.
  }
  toast(t(failKey), { tone: "danger" });
}

function kvRow(labelText, valueNode, mono = false) {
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
    dd.textContent =
      valueNode === null || valueNode === undefined || valueNode === ""
        ? t("common.none")
        : String(valueNode);
  }
  row.appendChild(dt);
  row.appendChild(dd);
  return row;
}

function renderBudgetTable(titleText, budgetModel) {
  if (!budgetModel || budgetModel.pools.length === 0) {
    return null;
  }
  const block = document.createElement("div");
  block.className = "agm-section";
  const heading = document.createElement("h3");
  heading.textContent = titleText;
  block.appendChild(heading);

  const columns = [
    { key: "pool", label: t("usage.colPool") },
    {
      key: "requests",
      label: t("usage.colRequests"),
      numeric: true,
      render: (r) =>
        r.limits.maxRequests !== null
          ? `${formatNumber(r.requests)} / ${formatNumber(r.limits.maxRequests)}`
          : formatNumber(r.requests),
    },
    {
      key: "tokens",
      label: t("usage.colTotalTokens"),
      numeric: true,
      render: (r) =>
        r.limits.maxTokens !== null
          ? `${formatNumber(r.tokens)} / ${formatNumber(r.limits.maxTokens)}`
          : formatNumber(r.tokens),
    },
    {
      key: "costUsd",
      label: t("usage.colCost"),
      numeric: true,
      render: (r) =>
        r.limits.maxCostUsd !== null
          ? `${formatCurrencyUsd(r.costUsd)} / ${formatCurrencyUsd(r.limits.maxCostUsd)}`
          : formatCurrencyUsd(r.costUsd),
    },
  ];

  block.appendChild(
    table(columns, budgetModel.pools, {
      ariaLabel: titleText,
      showCount: false,
      stickyHeader: false,
    })
  );
  return block;
}

function renderJsonSection(headingText, data) {
  const section = document.createElement("section");
  section.className = "agm-section";
  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = headingText;
  head.appendChild(heading);
  section.appendChild(head);

  if (data === null || data === undefined) {
    section.appendChild(
      empty(t("jobDetail.jsonEmptyTitle"), t("jobDetail.jsonEmptyBody"), null, {
        iconName: "info-circle",
      })
    );
    return section;
  }

  const pre = document.createElement("pre");
  pre.className = "agm-md-pre";
  const code = document.createElement("code");
  code.className = "agm-md-code";
  try {
    code.textContent = JSON.stringify(data, null, 2);
  } catch {
    code.textContent = String(data);
  }
  pre.appendChild(code);
  section.appendChild(card(pre, { tag: "div" }));
  return section;
}

/**
 * Mount the Job detail screen.
 *
 * @param {{
 *   jobId: string,
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   setPageMeta?: (meta: {title?: string, breadcrumbs?: Array<{label: string, path: string|null}>}) => void,
 *   eventBus?: any,
 * }} context
 */
export function renderJobDetail(context) {
  const jobId = context.jobId;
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

  // Persistent slots so the log scroll box keeps its scroll state across refreshes.
  const errorSlot = document.createElement("div");
  const nextStepSlot = document.createElement("div");
  const summarySlot = document.createElement("div");
  summarySlot.className = "agm-section";
  const stepsSlot = document.createElement("div");
  stepsSlot.className = "agm-section";
  const budgetSlot = document.createElement("div");
  budgetSlot.className = "agm-section";

  const logSection = document.createElement("section");
  logSection.className = "agm-section";
  const logHead = document.createElement("div");
  logHead.className = "agm-section-head";
  const logHeading = document.createElement("h2");
  logHeading.textContent = t("jobDetail.logHeading");
  const logMeta = document.createElement("span");
  logMeta.className = "agm-section-meta";
  logHead.appendChild(logHeading);
  logHead.appendChild(logMeta);

  const logBox = document.createElement("div");
  logBox.className = "agm-log-box";
  logBox.setAttribute("role", "log");
  logBox.setAttribute("aria-live", "polite");
  logBox.setAttribute("aria-label", t("jobDetail.logHeading"));
  logBox.tabIndex = 0;

  const logEmptyWrap = document.createElement("div");
  logSection.appendChild(logHead);
  logSection.appendChild(logBox);
  logSection.appendChild(logEmptyWrap);

  const dataSlot = document.createElement("div");
  dataSlot.className = "agm-section";

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let runningTimer = null;
  let state = null;
  let notFound = false;
  let layoutMounted = false;
  let followLogEnd = true;
  let renderedLogCount = 0;
  let activeDecisionDialog = null;
  let resumeNextStep = "";
  let existingDeliveryJobId = "";
  let deliveryCommitted = false;
  let startedDelivery = null;

  function canDeliverExecution() {
    if (notFound || !state || deliveryCommitted || existingDeliveryJobId) {
      return false;
    }
    return isDeliverableExecutionJob(state);
  }

  function syncHeaderActions() {
    if (destroyed) {
      return;
    }
    const actions = [updatedLabel, refreshBtn];
    let hasPrimary = false;
    if (!notFound && isJobCancellable(state)) {
      const cancelJobBtn = button(t("ops.cancelJob"), {
        kind: "danger",
        iconName: "x",
        onClick: () => openCancelJob(),
      });
      actions.push(cancelJobBtn);
    }
    if (!notFound && isResumableExecutionJob(state)) {
      const resumeBtn = button(t("jobDetail.resumeExecution"), {
        kind: "primary",
        iconName: "lock",
        onClick: () => openResumeExecution(),
      });
      actions.push(resumeBtn);
      hasPrimary = true;
    }
    if (!notFound && isJobResumable(state)) {
      const resumeJobBtn = button(t("ops.resumeJob"), {
        kind: hasPrimary ? "secondary" : "primary",
        iconName: "refresh",
        onClick: () => openResumeJob(),
      });
      actions.push(resumeJobBtn);
      if (!hasPrimary) {
        hasPrimary = true;
      }
    }
    if (canDeliverExecution()) {
      const deliverBtn = button(t("jobDetail.deliverExecution"), {
        kind: hasPrimary ? "secondary" : "primary",
        iconName: "send",
        onClick: () => openStartDelivery(),
      });
      actions.push(deliverBtn);
    }
    context.setHeaderActions(actions);
  }

  function openCancelJob() {
    if (!state || !state.jobId || !isJobCancellable(state)) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.JOBS_CANCEL,
      payload: buildJobsCancelPayload(state.jobId),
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

  function openResumeJob() {
    if (!state || !state.jobId || !isJobResumable(state)) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.JOBS_RESUME,
      payload: buildJobsResumePayload(state.jobId),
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
    if (!canDeliverExecution()) {
      return;
    }
    const execId = extractExecutionId(state);
    const projectKey = extractExecutionProjectKey(state);
    if (!execId || !projectKey) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.DELIVERY_START,
      payload: buildDeliveryStartPayload(projectKey, execId),
      onCommitted: (response) => {
        const deliveryJobId = extractDecisionDeliveryJobId(response);
        const nextStep = extractDecisionNextStep(response);
        deliveryCommitted = true;
        if (deliveryJobId) {
          existingDeliveryJobId = deliveryJobId;
        }
        startedDelivery = {
          jobId: deliveryJobId,
          nextStep,
        };
        if (!destroyed) {
          syncHeaderActions();
          renderNextStepCallout();
          if (state) {
            renderSummary(state);
          }
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openResumeExecution() {
    if (!state || !isResumableExecutionJob(state)) {
      return;
    }
    const execId = extractExecutionId(state);
    if (!execId) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.EXECUTION_RESUME,
      payload: buildExecutionResumePayload(execId),
      onCommitted: (response) => {
        const nextStep = extractDecisionNextStep(response);
        if (nextStep) {
          resumeNextStep = nextStep;
        }
        if (!destroyed) {
          renderNextStepCallout();
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function renderNextStepCallout() {
    const callouts = [];

    if (resumeNextStep) {
      const callout = document.createElement("div");
      callout.className = "agm-banner agm-banner--success agm-next-step-callout";
      callout.setAttribute("role", "status");
      callout.setAttribute("aria-live", "polite");
      callout.appendChild(icon("check", { size: 16 }));

      const content = document.createElement("div");
      content.className = "agm-banner-content";
      const title = document.createElement("div");
      title.className = "agm-banner-title";
      title.textContent = t("jobDetail.executionResumedTitle");
      const text = document.createElement("div");
      text.className = "agm-next-step-text";
      text.textContent = resumeNextStep;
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
          resumeNextStep = "";
          renderNextStepCallout();
        },
      });
      callout.appendChild(dismissBtn);
      callouts.push(callout);
    }

    if (startedDelivery) {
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
      text.textContent = startedDelivery.nextStep || t("decisions.deliveryStartedBody");
      content.appendChild(title);
      content.appendChild(text);

      if (startedDelivery.jobId) {
        const linkRow = document.createElement("div");
        linkRow.className = "agm-delivery-job-link-row";
        const jobLink = document.createElement("a");
        jobLink.className = "agm-table-link";
        jobLink.textContent = `${t("decisions.openDeliveryJob")}: `;
        const jobCode = document.createElement("code");
        jobCode.className = "agm-mono";
        jobCode.textContent = startedDelivery.jobId;
        jobLink.appendChild(jobCode);
        bindRouteLink(jobLink, `/ui/jobs/${encodeURIComponent(startedDelivery.jobId)}`);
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
          startedDelivery = null;
          renderNextStepCallout();
        },
      });
      callout.appendChild(dismissBtn);
      callouts.push(callout);
    }

    nextStepSlot.replaceChildren(...callouts);
  }

  logBox.addEventListener("scroll", () => {
    const distanceFromBottom = logBox.scrollHeight - logBox.scrollTop - logBox.clientHeight;
    followLogEnd = distanceFromBottom <= 24;
  });

  function stopRunningPoll() {
    if (runningTimer !== null) {
      window.clearInterval(runningTimer);
      runningTimer = null;
    }
  }

  function syncRunningPoll() {
    if (destroyed || document.visibilityState !== "visible" || !isJobRunning(state)) {
      stopRunningPoll();
      return;
    }
    if (runningTimer === null) {
      runningTimer = window.setInterval(() => {
        if (destroyed || document.visibilityState !== "visible" || !isJobRunning(state)) {
          stopRunningPoll();
          return;
        }
        load({ reason: "poll" });
      }, RUNNING_POLL_MS);
    }
  }

  function renderSummary(job) {
    const children = [];

    const topBar = document.createElement("div");
    topBar.className = "agm-engine-summary";

    const statusGroup = document.createElement("div");
    statusGroup.className = "agm-inline-badges";
    statusGroup.appendChild(jobStateBadge(job.state));
    if (job.cancelRequested && job.state === "RUNNING") {
      statusGroup.appendChild(badge(t("jobs.cancelling"), { tone: "warning", icon: "x" }));
    }
    if (job.kind) {
      const kindBadge = badge(jobKindLabel(job.kind, t), { tone: "neutral", icon: "list-check" });
      kindBadge.title = job.kind;
      statusGroup.appendChild(kindBadge);
    }
    if (isJobRunning(job)) {
      statusGroup.appendChild(badge(t("jobDetail.liveFollowActive"), { tone: "accent", icon: "refresh" }));
    }

    const idWrap = document.createElement("span");
    idWrap.className = "agm-id-copy";
    const idCode = document.createElement("code");
    idCode.className = "agm-mono";
    idCode.textContent = job.jobId;
    const copyIdBtn = button(t("jobs.copyJobId"), {
      kind: "ghost",
      iconName: "copy",
      iconOnly: true,
      ariaLabel: t("jobs.copyJobId"),
      title: t("jobs.copyJobId"),
      className: "agm-copy-btn",
      onClick: () => copyText(job.jobId, "jobs.jobIdCopied", "jobs.jobIdCopyFailed"),
    });
    idWrap.appendChild(idCode);
    idWrap.appendChild(copyIdBtn);

    topBar.appendChild(statusGroup);
    topBar.appendChild(idWrap);
    children.push(topBar);

    if (job.error) {
      const err = document.createElement("div");
      err.className = "agm-banner agm-banner--danger";
      err.setAttribute("role", "alert");
      err.appendChild(icon("alert-triangle", { size: 16 }));
      const content = document.createElement("div");
      content.className = "agm-banner-content";
      content.textContent = job.error;
      err.appendChild(content);
      children.push(err);
    }

    if (job.command) {
      const cmdBanner = document.createElement("div");
      cmdBanner.className = "agm-banner agm-banner--warning";
      cmdBanner.appendChild(icon("info-circle", { size: 16 }));

      const content = document.createElement("div");
      content.className = "agm-banner-content";
      const title = document.createElement("div");
      title.className = "agm-banner-title";
      title.textContent = t("jobs.detailCommand");

      const cmdLine = document.createElement("div");
      cmdLine.className = "agm-command-line";
      const cmdCode = document.createElement("code");
      cmdCode.className = "agm-mono agm-command-code";
      cmdCode.textContent = job.command;
      const copyCmdBtn = button(t("jobDetail.copyCommand"), {
        kind: "secondary",
        iconName: "copy",
        onClick: () =>
          copyText(job.command, "jobDetail.commandCopied", "jobDetail.commandCopyFailed"),
      });
      cmdLine.appendChild(cmdCode);
      cmdLine.appendChild(copyCmdBtn);

      content.appendChild(title);
      content.appendChild(cmdLine);
      cmdBanner.appendChild(content);
      children.push(cmdBanner);
    }

    const dl = document.createElement("dl");
    dl.className = "agm-kv-list agm-kv-list--compact";

    if (job.projectKey) {
      const projLink = document.createElement("a");
      projLink.className = "agm-table-link agm-mono";
      projLink.textContent = job.projectKey;
      bindRouteLink(projLink, `/ui/projects/${encodeURIComponent(job.projectKey)}`);
      dl.appendChild(kvRow(t("findings.colProject"), projLink));
    } else {
      dl.appendChild(kvRow(t("findings.colProject"), t("jobs.scheduleGlobal")));
    }

    dl.appendChild(kvRow(t("jobs.detailStep"), job.step || t("common.none"), true));
    dl.appendChild(
      kvRow(
        t("jobs.detailAttempts"),
        `${formatNumber(job.attempts)} / ${formatNumber(job.maxAttempts)} (${t("jobs.detailWakes", {
          count: formatNumber(job.wakeCount),
        })})`
      )
    );
    dl.appendChild(kvRow(t("jobDetail.priority"), formatNumber(job.priority)));
    if (job.pid !== null) {
      dl.appendChild(kvRow(t("overview.enginePid"), String(job.pid), true));
    }
    if (job.scheduleId) {
      dl.appendChild(kvRow(t("jobs.colScheduleId"), job.scheduleId, true));
    }
    if (job.parentJobId) {
      const parentLink = document.createElement("a");
      parentLink.className = "agm-table-link agm-mono";
      parentLink.textContent = job.parentJobId;
      bindRouteLink(parentLink, `/ui/jobs/${encodeURIComponent(job.parentJobId)}`);
      dl.appendChild(kvRow(t("jobs.detailParentJob"), parentLink));
    }
    if (job.dedupeKey) {
      dl.appendChild(kvRow(t("jobs.detailDedupeKey"), job.dedupeKey, true));
    }
    if (job.leaseOwner) {
      dl.appendChild(kvRow(t("jobs.detailLease"), job.leaseOwner, true));
    }
    if (job.createdAt) {
      dl.appendChild(kvRow(t("jobDetail.createdAt"), formatDateTime(job.createdAt)));
    }
    if (job.startedAt) {
      dl.appendChild(kvRow(t("projectDetail.colStarted"), formatDateTime(job.startedAt)));
    }
    if (job.finishedAt) {
      dl.appendChild(kvRow(t("runDetail.finishedAt"), formatDateTime(job.finishedAt)));
    }
    if (job.updatedAt) {
      dl.appendChild(kvRow(t("jobs.colUpdated"), formatDateTime(job.updatedAt)));
    }
    if (job.notBefore) {
      dl.appendChild(kvRow(t("jobs.detailNotBefore"), formatDateTime(job.notBefore)));
    }
    if (job.heartbeatAt) {
      dl.appendChild(kvRow(t("jobDetail.heartbeatAt"), formatDateTime(job.heartbeatAt)));
    }
    if (job.executionResult) {
      if (job.executionResult.execId) {
        dl.appendChild(kvRow(t("jobDetail.executionId"), job.executionResult.execId, true));
      }
      if (job.executionResult.runId) {
        const runLink = document.createElement("a");
        runLink.className = "agm-table-link agm-mono";
        runLink.textContent = job.executionResult.runId;
        bindRouteLink(runLink, `/ui/runs/${encodeURIComponent(job.executionResult.runId)}`);
        dl.appendChild(kvRow(t("findingDetail.fieldRun"), runLink));
      }
      if (job.executionResult.reviewBranch) {
        dl.appendChild(kvRow(t("jobDetail.reviewBranch"), job.executionResult.reviewBranch, true));
      }
    }
    if (existingDeliveryJobId) {
      const deliveryLink = document.createElement("a");
      deliveryLink.className = "agm-table-link agm-mono";
      deliveryLink.textContent = existingDeliveryJobId;
      bindRouteLink(deliveryLink, `/ui/jobs/${encodeURIComponent(existingDeliveryJobId)}`);
      dl.appendChild(kvRow(t("jobDetail.deliveryJob"), deliveryLink));
    }
    if (job.kind === "report_publish") {
      // A publication job says what it published, or that it parked (ADR 0020 §6): the runs and the branch they
      // went to, so the job screen answers "did my report get published?" without opening the log.
      const published = Array.isArray(job.result && job.result.published) ? job.result.published : [];
      const runs = published
        .map((entry) => String((entry && entry.run_id) || ""))
        .filter(Boolean);
      dl.appendChild(
        kvRow(
          t("jobDetail.reportPublishRuns"),
          runs.length > 0 ? runs.join(", ") : t("jobDetail.reportPublishNone"),
          true
        )
      );
      const branch = published.length > 0 ? String(published[0].branch || "") : "";
      if (branch) {
        dl.appendChild(kvRow(t("runDetail.reportPublishBranch"), branch, true));
      }
    }

    children.push(dl);
    summarySlot.replaceChildren(card(children, { className: "agm-engine-card", tag: "section" }));
  }

  function renderSteps(job) {
    const head = document.createElement("div");
    head.className = "agm-section-head";
    const heading = document.createElement("h2");
    heading.textContent = t("jobDetail.stepsHeading");
    head.appendChild(heading);

    if (!job.steps || job.steps.length === 0) {
      stepsSlot.replaceChildren(
        head,
        empty(t("jobDetail.stepsEmptyTitle"), t("jobDetail.stepsEmptyBody"), null, {
          iconName: "list-check",
        })
      );
      return;
    }

    const columns = [
      { key: "name", label: t("jobs.detailStep"), mono: true },
      {
        key: "state",
        label: t("projectDetail.colStatus"),
        render: (row) => jobStateBadge(row.state),
      },
      {
        key: "startedAt",
        label: t("projectDetail.colStarted"),
        render: (row) => (row.startedAt ? formatDateTime(row.startedAt) : "—"),
      },
      {
        key: "finishedAt",
        label: t("runDetail.finishedAt"),
        render: (row) => (row.finishedAt ? formatDateTime(row.finishedAt) : "—"),
      },
    ];

    stepsSlot.replaceChildren(
      head,
      table(columns, job.steps, {
        ariaLabel: t("jobDetail.stepsHeading"),
        showCount: false,
        stickyHeader: false,
      })
    );
  }

  function renderBudgets(job) {
    const head = document.createElement("div");
    head.className = "agm-section-head";
    const heading = document.createElement("h2");
    heading.textContent = t("jobs.detailBudget");
    head.appendChild(heading);

    const mainTable = renderBudgetTable(t("jobs.detailBudget"), job.budget);
    const verifyTable = renderBudgetTable(t("jobs.detailVerificationBudget"), job.verificationBudget);

    if (!mainTable && !verifyTable) {
      budgetSlot.replaceChildren(
        head,
        empty(t("jobDetail.budgetEmptyTitle"), t("jobDetail.budgetEmptyBody"), null, {
          iconName: "chart-bar",
        })
      );
      return;
    }

    const nodes = [head];
    if (mainTable) {
      nodes.push(mainTable);
    }
    if (verifyTable) {
      nodes.push(verifyTable);
    }
    budgetSlot.replaceChildren(...nodes);
  }

  function renderLogTail(job) {
    const lines = Array.isArray(job.logTail) ? job.logTail : [];
    logMeta.textContent =
      lines.length === 1
        ? t("jobDetail.logLinesOne")
        : t("jobDetail.logLines", { count: formatNumber(lines.length) });

    if (lines.length === 0) {
      logBox.classList.add("agm-hidden");
      logBox.replaceChildren();
      renderedLogCount = 0;
      logEmptyWrap.replaceChildren(
        empty(t("jobDetail.logEmptyTitle"), t("jobDetail.logEmptyBody"), null, {
          iconName: "info-circle",
        })
      );
      return;
    }

    const shouldScrollToEnd =
      followLogEnd || renderedLogCount === 0 || logBox.classList.contains("agm-hidden");
    logBox.classList.remove("agm-hidden");
    logEmptyWrap.replaceChildren();

    const fragment = document.createDocumentFragment();
    for (const line of lines) {
      const div = document.createElement("div");
      div.className = "agm-log-line";
      div.textContent = line;
      fragment.appendChild(div);
    }
    logBox.replaceChildren(fragment);
    renderedLogCount = lines.length;

    if (shouldScrollToEnd) {
      logBox.scrollTop = logBox.scrollHeight;
    }
  }

  function renderDataBlocks(job) {
    dataSlot.replaceChildren(
      renderJsonSection(t("jobs.detailPayload"), job.payload),
      renderJsonSection(t("jobs.detailResult"), job.result)
    );
  }

  function renderNotFound() {
    layoutMounted = false;
    stopRunningPoll();
    syncHeaderActions();
    const backBtn = button(t("jobDetail.backToJobs"), {
      kind: "secondary",
      iconName: "list-check",
      onClick: () => navigate("/ui/jobs"),
    });
    container.replaceChildren(
      empty(t("jobDetail.notFoundTitle", { id: jobId }), t("jobDetail.notFoundBody"), backBtn, {
        iconName: "list-check",
      })
    );
  }

  function renderView() {
    if (notFound) {
      renderNotFound();
      return;
    }
    if (!state) {
      return;
    }

    if (typeof context.setPageMeta === "function") {
      context.setPageMeta({
        title: state.jobId || jobId,
        breadcrumbs: [
          { label: t("nav.jobs"), path: "/ui/jobs" },
          { label: state.jobId || jobId, path: null },
        ],
      });
    }

    syncHeaderActions();

    if (!layoutMounted) {
      layoutMounted = true;
      container.replaceChildren(
        errorSlot,
        nextStepSlot,
        summarySlot,
        stepsSlot,
        budgetSlot,
        logSection,
        dataSlot
      );
    }

    errorSlot.replaceChildren();
    renderNextStepCallout();
    renderSummary(state);
    renderSteps(state);
    renderBudgets(state);
    renderLogTail(state);
    renderDataBlocks(state);
    syncRunningPoll();
  }

  function renderError() {
    const banner = errorBanner(
      t("jobs.detailErrorTitle"),
      t("jobs.detailErrorBody"),
      () => load({ userTriggered: true })
    );
    if (state && layoutMounted) {
      errorSlot.replaceChildren(banner);
    } else {
      layoutMounted = false;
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
      const raw = await getJob(jobId, { signal: controller.signal });
      if (destroyed || activeController !== controller) {
        return;
      }
      notFound = false;
      const mapped = mapJobDetailPage(raw);
      let matchedDeliveryJobId = "";
      const resultDelivery = extractExecutionDelivery(mapped);
      if (resultDelivery && resultDelivery.jobId) {
        matchedDeliveryJobId = resultDelivery.jobId;
      } else if (isDeliverableExecutionJob(mapped) && !deliveryCommitted) {
        const execId = extractExecutionId(mapped);
        const projectKey = extractExecutionProjectKey(mapped);
        if (execId && projectKey) {
          matchedDeliveryJobId = await findExistingDeliveryJobId(
            projectKey,
            execId,
            controller.signal
          );
          if (destroyed || activeController !== controller) {
            return;
          }
        }
      }
      existingDeliveryJobId =
        matchedDeliveryJobId || (startedDelivery && startedDelivery.jobId ? startedDelivery.jobId : "");
      state = mapped;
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
      if (error instanceof ApiError && error.status === 404) {
        notFound = true;
        state = null;
        renderNotFound();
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

  function onVisibilityChange() {
    if (destroyed) {
      return;
    }
    if (document.visibilityState === "visible") {
      syncRunningPoll();
    } else {
      stopRunningPoll();
    }
  }

  document.addEventListener("visibilitychange", onVisibilityChange);
  container.replaceChildren(skeleton({ metrics: 2, rows: 5, label: t("jobs.detailLoading") }));
  load({ userTriggered: false });

  const live = createLiveRefresh((reason) => load({ reason }), {
    eventBus: context.eventBus,
    eventTypes: ["job"],
  });

  return {
    element: container,
    refresh() {
      return load({ userTriggered: false });
    },
    destroy() {
      destroyed = true;
      stopRunningPoll();
      document.removeEventListener("visibilitychange", onVisibilityChange);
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
