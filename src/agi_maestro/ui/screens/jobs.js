/**
 * Jobs and schedules screen (/ui/jobs) (docs/gui-design.md, ADR 0018).
 *
 * Shows:
 * - The Engine job queue (GET /api/v1/jobs with state/kind/project filters).
 *   Each job row expands inline to what GET /api/v1/jobs/<id> returns today
 *   (summary, command, budget usage, payload, result).
 * - The schedules with their next and last runs (GET /api/v1/schedules).
 *
 * Updates in real time from the Engine SSE stream ("job" events) with a 5-second
 * visibility-aware fallback when the stream is unavailable.
 */

import { ApiError, getJob, getJobs, getProjects, getSchedules } from "../api.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { openDecisionDialog, openScheduleCronDialog } from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { skeleton } from "../components/skeleton.js";
import { enabledBadge, jobStateBadge } from "../components/status-badges.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import { formatCurrencyUsd, formatDateTime, formatNumber, formatTime, getLocale, t } from "../i18n.js";
import {
  DECISION_FAMILIES,
  buildJobsCancelPayload,
  buildJobsResumePayload,
  buildScheduleDisablePayload,
  buildScheduleEnablePayload,
  buildScheduleRunNowPayload,
} from "../models/decisions.js";
import {
  formatShortJobId,
  isJobCancellable,
  isJobResumable,
  JOB_STATES,
  jobKindLabel,
  mapJobDetailDocument,
  mapJobsDocument,
  mapSchedulesDocument,
} from "../models/jobs.js";
import { mapProjectsDocument } from "../models/projects.js";
import { describeSchedule, scheduleDisplayName } from "../models/schedule.js";
import { bindRouteLink } from "../router.js";

// Every kind the Engine registers (engine/__init__.py, `kinds.kinds()`), except the internal `selftest` one it does
// not offer in normal help. The filter lists them all: a kind the fetched hundred rows happen not to hold is still
// one an older job can be filtered for.
const KNOWN_KINDS = [
  "advisor_report",
  "audit",
  "bench_run",
  "context_check",
  "delivery",
  "embeddings_reembed",
  "execution",
  "maintenance",
  "model_check",
  "model_dispatch",
  "model_measure",
  "model_review",
  "model_sync",
  "model_task",
  "notify",
  "remediation_replan",
  "report_publish",
  "tools_pull",
  "upkeep",
  "verification",
];

/** The filter's choices, in the reader's own alphabetical order. */
function kindOptions(kinds) {
  return kinds
    .map((kind) => ({ value: kind, label: jobKindLabel(kind, t) }))
    .sort((a, b) => a.label.localeCompare(b.label, getLocale()));
}

function kindCell(kind) {
  const cell = document.createElement("span");
  cell.textContent = jobKindLabel(kind, t);
  cell.title = String(kind || "");
  return cell;
}

function buildSelect(id, labelText, onChange) {
  const wrap = document.createElement("div");
  wrap.className = "agm-filter-field";
  const label = document.createElement("label");
  label.className = "agm-field-label";
  label.htmlFor = id;
  label.textContent = labelText;
  const select = document.createElement("select");
  select.id = id;
  select.className = "agm-input agm-select";
  select.addEventListener("change", () => onChange(select.value));
  wrap.appendChild(label);
  wrap.appendChild(select);
  return { wrap, select };
}

function syncSelectOptions(select, allLabel, options, currentValue) {
  select.replaceChildren();
  const allOpt = document.createElement("option");
  allOpt.value = "";
  allOpt.textContent = allLabel;
  select.appendChild(allOpt);
  for (const item of options) {
    const opt = document.createElement("option");
    opt.value = item.value;
    opt.textContent = item.label;
    select.appendChild(opt);
  }
  select.value = currentValue;
}

function stateOptionLabel(state) {
  switch (state) {
    case "QUEUED":
      return t("jobState.queued");
    case "RUNNING":
      return t("jobState.running");
    case "WAITING":
      return t("jobState.waiting");
    case "SUCCEEDED":
      return t("jobState.succeeded");
    case "FAILED":
      return t("jobState.failed");
    case "CANCELLED":
      return t("jobState.cancelled");
    case "NEEDS_ATTENTION":
      return t("jobState.needsAttention");
    default:
      return state;
  }
}

async function copyJobId(jobId) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(jobId);
      toast(t("jobs.jobIdCopied"), { tone: "success", duration: 2500 });
      return;
    }
  } catch {
    // Fall through to failure toast.
  }
  toast(t("jobs.jobIdCopyFailed"), { tone: "danger" });
}

function kvRow(labelText, valueText, mono = false) {
  const row = document.createElement("div");
  row.className = "agm-kv-row";
  const dt = document.createElement("dt");
  dt.className = "agm-kv-key";
  dt.textContent = labelText;
  const dd = document.createElement("dd");
  dd.className = mono ? "agm-kv-val agm-mono" : "agm-kv-val";
  dd.textContent = valueText;
  row.appendChild(dt);
  row.appendChild(dd);
  return row;
}

function renderBudgetBlock(titleText, budgetModel) {
  if (!budgetModel || budgetModel.pools.length === 0) {
    return null;
  }
  const box = document.createElement("div");
  box.className = "agm-job-subblock";
  const h = document.createElement("h4");
  h.textContent = titleText;
  box.appendChild(h);

  const cols = [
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
  box.appendChild(table(cols, budgetModel.pools, { showCount: false, stickyHeader: false }));
  return box;
}

function renderJsonBlock(titleText, data) {
  if (data === null || data === undefined) {
    return null;
  }
  const box = document.createElement("div");
  box.className = "agm-job-subblock";
  const h = document.createElement("h4");
  h.textContent = titleText;
  box.appendChild(h);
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
  box.appendChild(pre);
  return box;
}

function renderExpandedJobDetail(entry, onRetry) {
  const wrap = document.createElement("div");
  wrap.className = "agm-job-detail";

  if (!entry || entry.loading) {
    const label = document.createElement("span");
    label.className = "agm-section-meta";
    label.textContent = t("jobs.detailLoading");
    wrap.appendChild(label);
    return wrap;
  }

  if (entry.error) {
    wrap.appendChild(errorBanner(t("jobs.detailErrorTitle"), t("jobs.detailErrorBody"), onRetry));
    return wrap;
  }

  const job = entry.data;
  if (!job) {
    return wrap;
  }

  const openRow = document.createElement("div");
  openRow.className = "agm-job-detail-actions";
  const openLink = document.createElement("a");
  openLink.className = "agm-table-link agm-inline-link";
  openLink.textContent = t("jobs.openJobDetail");
  openLink.appendChild(icon("chevron-right", { size: 16 }));
  bindRouteLink(openLink, `/ui/jobs/${encodeURIComponent(job.jobId)}`);
  openRow.appendChild(openLink);
  wrap.appendChild(openRow);

  if (job.error) {
    const err = document.createElement("div");
    err.className = "agm-banner agm-banner--danger";
    err.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    content.textContent = job.error;
    err.appendChild(content);
    wrap.appendChild(err);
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
    const cmdCode = document.createElement("code");
    cmdCode.textContent = job.command;
    content.appendChild(title);
    content.appendChild(cmdCode);
    cmdBanner.appendChild(content);
    wrap.appendChild(cmdBanner);
  }

  const dl = document.createElement("dl");
  dl.className = "agm-kv-list agm-kv-list--compact";
  dl.appendChild(kvRow(t("jobs.colJobId"), job.jobId, true));
  dl.appendChild(kvRow(t("jobs.detailStep"), job.step || t("common.none"), true));
  dl.appendChild(
    kvRow(
      t("jobs.detailAttempts"),
      `${formatNumber(job.attempts)} / ${formatNumber(job.maxAttempts)} (${t("jobs.detailWakes", {
        count: formatNumber(job.wakeCount),
      })})`
    )
  );
  if (job.pid !== null) {
    dl.appendChild(kvRow(t("overview.enginePid"), String(job.pid), true));
  }
  if (job.scheduleId) {
    dl.appendChild(kvRow(t("jobs.colScheduleId"), job.scheduleId, true));
  }
  if (job.parentJobId) {
    dl.appendChild(kvRow(t("jobs.detailParentJob"), job.parentJobId, true));
  }
  if (job.dedupeKey) {
    dl.appendChild(kvRow(t("jobs.detailDedupeKey"), job.dedupeKey, true));
  }
  if (job.notBefore) {
    dl.appendChild(kvRow(t("jobs.detailNotBefore"), formatDateTime(job.notBefore)));
  }
  if (job.startedAt) {
    dl.appendChild(kvRow(t("projectDetail.colStarted"), formatDateTime(job.startedAt)));
  }
  if (job.finishedAt) {
    dl.appendChild(kvRow(t("runDetail.finishedAt"), formatDateTime(job.finishedAt)));
  }
  if (job.leaseOwner) {
    dl.appendChild(kvRow(t("jobs.detailLease"), job.leaseOwner, true));
  }
  wrap.appendChild(dl);

  const mainBudget = renderBudgetBlock(t("jobs.detailBudget"), job.budget);
  if (mainBudget) {
    wrap.appendChild(mainBudget);
  }
  const verifyBudget = renderBudgetBlock(t("jobs.detailVerificationBudget"), job.verificationBudget);
  if (verifyBudget) {
    wrap.appendChild(verifyBudget);
  }

  const payloadBlock = renderJsonBlock(t("jobs.detailPayload"), job.payload);
  if (payloadBlock) {
    wrap.appendChild(payloadBlock);
  }
  const resultBlock = renderJsonBlock(t("jobs.detailResult"), job.result);
  if (resultBlock) {
    wrap.appendChild(resultBlock);
  }

  return wrap;
}

/**
 * Mount the Jobs and schedules screen.
 *
 * @param {{
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   eventBus?: any,
 * }} context
 */
export function renderJobs(context) {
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

  const filters = {
    state: "",
    kind: "",
    project: "",
  };

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let activeDecisionDialog = null;
  let state = null;
  const expandedJobs = new Set();
  const detailCache = new Map();

  function openJobOperation(family, payload) {
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family,
      payload,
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

  function openEditCron(schedule) {
    if (!schedule || !schedule.scheduleId) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openScheduleCronDialog({
      schedule,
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

  function openScheduleToggle(schedule, nextEnabled) {
    if (!schedule || !schedule.scheduleId) {
      return;
    }
    const family = nextEnabled
      ? DECISION_FAMILIES.SCHEDULE_ENABLE
      : DECISION_FAMILIES.SCHEDULE_DISABLE;
    const payload = nextEnabled
      ? buildScheduleEnablePayload(schedule.scheduleId)
      : buildScheduleDisablePayload(schedule.scheduleId);
    openJobOperation(family, payload);
  }

  const errorSlot = document.createElement("div");

  // Queue filter bar (persistent across reloads).
  const filterBar = document.createElement("div");
  filterBar.className = "agm-filter-bar";

  const stateSelect = buildSelect("agm-jobs-state", t("jobs.filterState"), (val) => {
    filters.state = val;
    load({ userTriggered: false });
  });
  syncSelectOptions(
    stateSelect.select,
    t("findings.filterAll"),
    JOB_STATES.map((s) => ({ value: s, label: stateOptionLabel(s) })),
    ""
  );

  const kindSelect = buildSelect("agm-jobs-kind", t("jobs.filterKind"), (val) => {
    filters.kind = val;
    load({ userTriggered: false });
  });
  syncSelectOptions(
    kindSelect.select,
    t("findings.filterAll"),
    kindOptions(KNOWN_KINDS),
    ""
  );

  const projectSelect = buildSelect("agm-jobs-project", t("findings.filterProject"), (val) => {
    filters.project = val;
    load({ userTriggered: false });
  });
  syncSelectOptions(projectSelect.select, t("findings.filterAll"), [], "");

  filterBar.appendChild(stateSelect.wrap);
  filterBar.appendChild(kindSelect.wrap);
  filterBar.appendChild(projectSelect.wrap);

  const queueHead = document.createElement("div");
  queueHead.className = "agm-section-head";
  const queueTitle = document.createElement("h2");
  queueTitle.textContent = t("jobs.queueHeading");
  queueHead.appendChild(queueTitle);

  const queueSlot = document.createElement("div");
  queueSlot.className = "agm-section";

  const schedulesSection = document.createElement("section");
  schedulesSection.className = "agm-section";

  container.appendChild(errorSlot);
  container.appendChild(queueHead);
  container.appendChild(filterBar);
  container.appendChild(queueSlot);
  container.appendChild(schedulesSection);

  async function loadJobDetail(jobId) {
    detailCache.set(jobId, { loading: true, error: false, data: null });
    renderQueue();
    try {
      const detail = mapJobDetailDocument(await getJob(jobId));
      if (destroyed) {
        return;
      }
      detailCache.set(jobId, { loading: false, error: false, data: detail });
    } catch (error) {
      if (destroyed) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      detailCache.set(jobId, { loading: false, error: true, data: null });
    }
    if (!destroyed) {
      renderQueue();
    }
  }

  function toggleJobExpand(jobId) {
    if (expandedJobs.has(jobId)) {
      expandedJobs.delete(jobId);
      renderQueue();
      return;
    }
    expandedJobs.add(jobId);
    loadJobDetail(jobId);
  }

  function renderQueue() {
    if (!state) {
      return;
    }
    if (state.jobs.jobs.length === 0) {
      queueSlot.replaceChildren(
        empty(t("jobs.queueEmptyTitle"), t("jobs.queueEmptyBody"), null, { iconName: "list-check" })
      );
      return;
    }

    const columns = [
      {
        key: "expand",
        label: "",
        width: "40px",
        render: (row) => {
          const isOpen = expandedJobs.has(row.jobId);
          const btn = button(isOpen ? t("jobs.collapseJob") : t("jobs.expandJob"), {
            kind: "ghost",
            iconName: "chevron-right",
            iconOnly: true,
            ariaLabel: isOpen ? t("jobs.collapseJob") : t("jobs.expandJob"),
            className: isOpen ? "agm-expand-btn agm-expand-btn--open" : "agm-expand-btn",
            onClick: () => toggleJobExpand(row.jobId),
          });
          btn.setAttribute("aria-expanded", isOpen ? "true" : "false");
          return btn;
        },
      },
      {
        key: "jobId",
        label: t("jobs.colJobId"),
        mono: true,
        sortable: true,
        title: (row) => row.jobId,
        render: (row) => {
          const wrap = document.createElement("span");
          wrap.className = "agm-id-copy";
          const idLink = document.createElement("a");
          idLink.className = "agm-table-link agm-mono";
          idLink.textContent = formatShortJobId(row.jobId);
          idLink.title = row.jobId;
          bindRouteLink(idLink, `/ui/jobs/${encodeURIComponent(row.jobId)}`);
          const copyBtn = button(t("jobs.copyJobId"), {
            kind: "ghost",
            iconName: "copy",
            iconOnly: true,
            ariaLabel: t("jobs.copyJobId"),
            title: t("jobs.copyJobId"),
            className: "agm-copy-btn",
            onClick: (event) => {
              event.stopPropagation();
              copyJobId(row.jobId);
            },
          });
          wrap.appendChild(idLink);
          wrap.appendChild(copyBtn);
          return wrap;
        },
      },
      {
        key: "kind",
        label: t("jobs.colKind"),
        sortable: true,
        render: (row) => kindCell(row.kind),
      },
      {
        key: "projectKey",
        label: t("findings.colProject"),
        sortable: true,
        render: (row) => {
          if (!row.projectKey) {
            return t("jobs.scheduleGlobal");
          }
          const link = document.createElement("a");
          link.className = "agm-table-link agm-mono";
          link.textContent = row.projectKey;
          bindRouteLink(link, `/ui/projects/${encodeURIComponent(row.projectKey)}`);
          return link;
        },
      },
      {
        key: "state",
        label: t("projectDetail.colStatus"),
        sortable: true,
        render: (row) => {
          const wrap = document.createElement("div");
          wrap.className = "agm-inline-badges";
          wrap.appendChild(jobStateBadge(row.state));
          if (row.cancelRequested && row.state === "RUNNING") {
            wrap.appendChild(badge(t("jobs.cancelling"), { tone: "warning", icon: "x" }));
          }
          return wrap;
        },
      },
      {
        key: "step",
        label: t("jobs.detailStep"),
        mono: true,
        render: (row) => row.step || "—",
      },
      {
        key: "updatedAt",
        label: t("jobs.colUpdated"),
        sortable: true,
        render: (row) => (row.updatedAt ? formatDateTime(row.updatedAt) : "—"),
      },
      {
        key: "actions",
        label: t("settings.colActions"),
        render: (row) => {
          const actions = [];
          if (isJobCancellable(row)) {
            actions.push(
              button(t("ops.cancelJob"), {
                kind: "danger",
                iconName: "x",
                onClick: (event) => {
                  event.stopPropagation();
                  openJobOperation(DECISION_FAMILIES.JOBS_CANCEL, buildJobsCancelPayload(row.jobId));
                },
              })
            );
          }
          if (isJobResumable(row)) {
            actions.push(
              button(t("ops.resumeJob"), {
                kind: "ghost",
                iconName: "refresh",
                onClick: (event) => {
                  event.stopPropagation();
                  openJobOperation(DECISION_FAMILIES.JOBS_RESUME, buildJobsResumePayload(row.jobId));
                },
              })
            );
          }
          if (actions.length === 0) {
            return "—";
          }
          const wrap = document.createElement("div");
          wrap.className = "agm-row-actions";
          for (const btn of actions) {
            wrap.appendChild(btn);
          }
          return wrap;
        },
      },
    ];

    queueSlot.replaceChildren(
      table(columns, state.jobs.jobs, {
        ariaLabel: t("jobs.queueHeading"),
        caption: t("jobs.queueHeading"),
        stickyHeader: true,
        onRowClick: (row) => toggleJobExpand(row.jobId),
        isRowExpanded: (row) => expandedJobs.has(row.jobId),
        renderExpandedRow: (row) =>
          renderExpandedJobDetail(detailCache.get(row.jobId), () => loadJobDetail(row.jobId)),
      })
    );
  }

  function renderSchedules() {
    if (!state) {
      return;
    }
    const head = document.createElement("div");
    head.className = "agm-section-head";
    const heading = document.createElement("h2");
    heading.textContent = t("jobs.schedulesHeading");
    head.appendChild(heading);

    if (state.schedules.schedules.length === 0) {
      schedulesSection.replaceChildren(
        head,
        empty(t("jobs.schedulesEmptyTitle"), t("jobs.schedulesEmptyBody"), null, {
          iconName: "list-check",
        })
      );
      return;
    }

    const columns = [
      {
        key: "scheduleId",
        label: t("jobs.colScheduleId"),
        sortable: true,
        render: (row) => {
          const stack = document.createElement("div");
          stack.className = "agm-cell-stack";
          const nameEl = document.createElement("span");
          nameEl.textContent = scheduleDisplayName(row, t);
          stack.appendChild(nameEl);
          if (row.scheduleId) {
            const idEl = document.createElement("span");
            idEl.className = "agm-list-meta agm-mono";
            idEl.textContent = row.scheduleId;
            stack.appendChild(idEl);
          }
          return stack;
        },
      },
      {
        key: "kind",
        label: t("jobs.colKind"),
        sortable: true,
        render: (row) => kindCell(row.kind),
      },
      {
        key: "projectKey",
        label: t("findings.colProject"),
        sortable: true,
        render: (row) => {
          if (!row.projectKey) {
            return t("jobs.scheduleGlobal");
          }
          const link = document.createElement("a");
          link.className = "agm-table-link agm-mono";
          link.textContent = row.projectKey;
          bindRouteLink(link, `/ui/projects/${encodeURIComponent(row.projectKey)}`);
          return link;
        },
      },
      {
        key: "cron",
        label: t("jobs.colCron"),
        truncate: true,
        maxWidth: "320px",
        title: (row) => (row.cron ? `${describeSchedule(row.spec, t, getLocale())} (${row.cron})` : ""),
        render: (row) => {
          const stack = document.createElement("div");
          stack.className = "agm-cell-stack";
          const sentence = document.createElement("span");
          sentence.textContent = row.enabled
            ? describeSchedule(row.spec, t, getLocale())
            : t("schedule.descOff");
          stack.appendChild(sentence);
          if (row.cron) {
            const code = document.createElement("span");
            code.className = "agm-list-meta agm-mono";
            code.textContent = row.cron;
            stack.appendChild(code);
          }
          return stack;
        },
      },
      {
        key: "enabled",
        label: t("projects.colEnabled"),
        sortable: true,
        sortValue: (row) => (row.enabled ? 1 : 0),
        render: (row) => {
          if (!row.scheduleId) {
            return enabledBadge(row.enabled);
          }
          const toggleId = `agm-schedule-toggle-${row.scheduleId.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
          const switchLabel = document.createElement("label");
          switchLabel.className = "agm-toggle";
          switchLabel.htmlFor = toggleId;

          const input = document.createElement("input");
          input.id = toggleId;
          input.type = "checkbox";
          input.className = "agm-toggle-input";
          input.setAttribute("role", "switch");
          input.setAttribute(
            "aria-label",
            row.enabled
              ? t("jobs.scheduleDisableAria", { id: row.scheduleId })
              : t("jobs.scheduleEnableAria", { id: row.scheduleId })
          );
          input.checked = Boolean(row.enabled);

          const track = document.createElement("span");
          track.className = "agm-toggle-track";
          track.setAttribute("aria-hidden", "true");
          const thumb = document.createElement("span");
          thumb.className = "agm-toggle-thumb";
          track.appendChild(thumb);

          const stateText = document.createElement("span");
          stateText.className = "agm-toggle-state";
          stateText.textContent = row.enabled ? t("status.enabled") : t("status.disabled");

          input.addEventListener("change", (event) => {
            event.stopPropagation();
            const requested = input.checked;
            input.checked = Boolean(row.enabled);
            stateText.textContent = row.enabled ? t("status.enabled") : t("status.disabled");
            openScheduleToggle(row, requested);
          });

          switchLabel.appendChild(input);
          switchLabel.appendChild(track);
          switchLabel.appendChild(stateText);
          return switchLabel;
        },
      },
      {
        key: "nextRunAt",
        label: t("jobs.colNextRun"),
        sortable: true,
        // A disabled schedule never runs, so the moment it kept from before is not a next run.
        render: (row) => (row.enabled && row.nextRunAt ? formatDateTime(row.nextRunAt) : t("common.none")),
      },
      {
        key: "lastJobState",
        label: t("jobs.colLastState"),
        sortable: true,
        render: (row) => (row.lastJobState ? jobStateBadge(row.lastJobState) : t("common.none")),
      },
      {
        key: "actions",
        label: t("settings.colActions"),
        render: (row) => {
          if (!row.scheduleId) {
            return "—";
          }
          const wrap = document.createElement("div");
          wrap.className = "agm-row-actions";
          wrap.appendChild(
            button(t("jobs.editCron"), {
              kind: "ghost",
              iconName: "edit",
              onClick: (event) => {
                event.stopPropagation();
                openEditCron(row);
              },
            })
          );
          wrap.appendChild(
            button(t("ops.runScheduleNow"), {
              kind: "ghost",
              iconName: "refresh",
              onClick: (event) => {
                event.stopPropagation();
                openJobOperation(
                  DECISION_FAMILIES.SCHEDULE_RUN_NOW,
                  buildScheduleRunNowPayload(row.scheduleId)
                );
              },
            })
          );
          return wrap;
        },
      },
    ];

    schedulesSection.replaceChildren(
      head,
      table(columns, state.schedules.schedules, {
        ariaLabel: t("jobs.schedulesHeading"),
        caption: t("jobs.schedulesHeading"),
        stickyHeader: true,
      })
    );
  }

  function renderError() {
    errorSlot.replaceChildren(
      errorBanner(t("jobs.loadErrorTitle"), t("jobs.loadErrorBody"), () =>
        load({ userTriggered: true })
      )
    );
    if (!state) {
      queueSlot.replaceChildren();
      schedulesSection.replaceChildren();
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
      const [jobsRaw, schedulesRaw, projectsRaw] = await Promise.all([
        getJobs(
          {
            state: filters.state || undefined,
            kind: filters.kind || undefined,
            project: filters.project || undefined,
            limit: 100,
          },
          { signal: controller.signal }
        ),
        getSchedules({ signal: controller.signal }),
        getProjects({ signal: controller.signal }),
      ]);

      if (destroyed || activeController !== controller) {
        return;
      }

      errorSlot.replaceChildren();
      const jobsModel = mapJobsDocument(jobsRaw);
      const schedulesModel = mapSchedulesDocument(schedulesRaw);
      const projectsModel = mapProjectsDocument(projectsRaw);

      const kindSet = new Set(KNOWN_KINDS);
      for (const job of jobsModel.jobs) {
        if (job.kind) {
          kindSet.add(job.kind);
        }
      }
      syncSelectOptions(
        kindSelect.select,
        t("findings.filterAll"),
        kindOptions(Array.from(kindSet)),
        filters.kind
      );

      syncSelectOptions(
        projectSelect.select,
        t("findings.filterAll"),
        projectsModel.projects.map((p) => ({ value: p.projectKey, label: p.displayName })),
        filters.project
      );

      state = {
        jobs: jobsModel,
        schedules: schedulesModel,
      };

      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(new Date()) });
      renderQueue();
      renderSchedules();

      // Refresh any currently expanded job details quietly.
      for (const jobId of expandedJobs) {
        if (jobsModel.jobs.some((j) => j.jobId === jobId)) {
          loadJobDetail(jobId);
        }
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

  queueSlot.replaceChildren(skeleton({ rows: 5, label: t("jobs.loading") }));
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
