/**
 * Project detail screen (/ui/projects/<key>) (docs/gui-design.md, ADR 0018).
 *
 * Uses a CSS container query on .agm-main: below 1100px main width the project
 * summary renders as a compact horizontal strip above the full-width tabs; at
 * 1100px or wider it switches to a two-column layout (tabs left, summary card
 * right). Tabs:
 * - Runs (/api/v1/runs?project=)
 * - Schedules (/api/v1/schedules filtered to this project)
 * - Runtime context (/api/v1/context?project=)
 * - Benchmarks (/api/v1/benchmarks?project=)
 * - Rules (repository rubrics and suppressions from /api/v1/projects)
 * - Learning (/api/v1/learning/rules?project=)
 * - Settings (/api/v1/projects/<key>/settings, editable via project.settings decision)
 */

import {
  ApiError,
  getApplyPolicy,
  getBenchmarks,
  getContext,
  getRuntimeSources,
  getLearningRules,
  getProjects,
  getProjectSettings,
  getRuns,
  getSchedules,
  getSettings,
} from "../api.js";
import { renderApplyPolicyCard } from "../components/apply-policy-card.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import {
  openAuditStartDialog,
  openDecisionDialog,
  openScheduleCronDialog,
} from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { field } from "../components/field.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { metric, metricRow } from "../components/metric.js";
import { skeleton } from "../components/skeleton.js";
import {
  benchmarkStatusBadge,
  contextStateBadge,
  enabledBadge,
  jobStateBadge,
  projectHealthBadge,
  repoApprovalBadge,
  runStatusBadge,
} from "../components/status-badges.js";
import { table } from "../components/table.js";
import { tabs } from "../components/tabs.js";
import { toast } from "../components/toast.js";
import { formatDateTime, formatNumber, formatPercent, formatTime, getLocale, t } from "../i18n.js";
import { mapApplyPolicyDocument } from "../models/apply-policy.js";
import {
  DECISION_FAMILIES,
  buildContextCheckPayload,
  buildContextRemovePayload,
  buildLearningDisablePayload,
  buildLearningEnablePayload,
  buildLearningUndoPayload,
  buildProjectRegisterPayload,
  buildProjectRemovePayload,
  buildProjectSettingsPayload,
  buildRubricsApprovePayload,
  buildRubricsRevokePayload,
  buildRuntimeExposurePayload,
  buildRuntimePullPayload,
  buildRuntimeRemovePayload,
  buildScheduleDisablePayload,
  buildScheduleEnablePayload,
  buildScheduleRunNowPayload,
  buildSuppressionsApprovePayload,
  buildSuppressionsRevokePayload,
} from "../models/decisions.js";
import { mapSchedulesDocument } from "../models/jobs.js";
import {
  PROJECT_APPROVAL_MODES,
  PROJECT_AUDIT_PROFILES_FALLBACK,
  PROJECT_DELIVERY_MODES,
  PROJECT_DISPLAY_NAME_MAX,
  PROJECT_EMBEDDINGS_REMOTE_DEFAULT,
  PROJECT_FIX_MODES,
  PROJECT_ISOLATION_MODES,
  PROJECT_REPORT_PUBLISH_DEFAULT_BRANCH,
  PROJECT_REPORT_PUBLISH_DEFAULT_PATH,
  PROJECT_TIMEOUT_DEFAULT,
  PROJECT_TIMEOUT_MAX,
  PROJECT_TIMEOUT_MIN,
  computeProjectSettingsDiff,
  createProjectSettingsDraft,
  mapBenchmarksDocument,
  mapContextDocument,
  mapLearningDocument,
  mapProjectsDocument,
  mapProjectSettingsDocument,
  mapRunsDocument,
  mapRuntimeSourcesDocument,
} from "../models/projects.js";
import { runTriggerLabel } from "../models/run.js";
import {
  describeSchedule,
  formatNextRun,
  nextRun,
  normalizeScheduleSpec,
  scheduleDisplayName,
} from "../models/schedule.js";
import { extractSettingChoices } from "../models/settings.js";
import { bindRouteLink, navigate } from "../router.js";
import {
  openBenchRunDialog,
  openContextSetDialog,
  openRuntimeAddDialog,
  renderRuntimeEnvironmentCard,
} from "./project-runtime.js";

function detailRow(labelText, valueNode, mono = false) {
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

function findPrimaryAuditSchedule(schedulesModel, projectKey) {
  const list = schedulesModel && Array.isArray(schedulesModel.schedules) ? schedulesModel.schedules : [];
  if (list.length === 0) {
    return null;
  }
  const exactId = `audit:${projectKey}`;
  return (
    list.find((s) => s.scheduleId === exactId) ||
    list.find((s) => s.kind === "audit") ||
    list[0]
  );
}

/** A disabled project runs nothing: its schedule keeps its own enabled flag, so the project's is read first. */
export function isAuditScheduleOn(project, auditSchedule) {
  if (project && project.enabled === false) {
    return false;
  }
  return auditSchedule ? Boolean(auditSchedule.enabled) : Boolean(project && project.scheduleCron);
}

function formatScheduleSentenceForProject(project, auditSchedule) {
  const lang = getLocale();
  if (!isAuditScheduleOn(project, auditSchedule)) {
    return t("schedule.descOff");
  }
  if (auditSchedule) {
    return describeSchedule(auditSchedule.spec, t, lang);
  }
  return describeSchedule(normalizeScheduleSpec(null, project.scheduleCron), t, lang);
}

function renderSummaryCard(project, auditSchedule, contextEntry, { onEditSchedule } = {}) {
  const head = document.createElement("div");
  head.className = "agm-summary-head";
  const heading = document.createElement("h2");
  heading.textContent = t("projectDetail.summaryHeading");
  head.appendChild(heading);

  const badges = document.createElement("div");
  badges.className = "agm-inline-badges";
  badges.appendChild(projectHealthBadge(project.healthStatus));
  badges.appendChild(enabledBadge(project.enabled));
  if (contextEntry) {
    badges.appendChild(contextStateBadge(contextEntry.state));
  }
  head.appendChild(badges);

  const dl = document.createElement("dl");
  dl.className = "agm-kv-list agm-summary-facts";
  dl.appendChild(detailRow(t("projectDetail.fieldKey"), project.projectKey, true));
  dl.appendChild(detailRow(t("projectDetail.fieldRepoPath"), project.repoPath, true));

  const schedWrap = document.createElement("div");
  schedWrap.className = "agm-summary-schedule-row";
  const schedSentence = document.createElement("span");
  schedSentence.textContent = formatScheduleSentenceForProject(project, auditSchedule);
  schedWrap.appendChild(schedSentence);
  if (auditSchedule && typeof onEditSchedule === "function") {
    const changeBtn = button(t("projectDetail.changeSchedule"), {
      kind: "ghost",
      className: "agm-inline-link-btn",
      onClick: () => onEditSchedule(auditSchedule),
    });
    schedWrap.appendChild(changeBtn);
  }
  dl.appendChild(detailRow(t("projectDetail.fieldSchedule"), schedWrap));

  if (project.latestRun) {
    const runWrap = document.createElement("div");
    runWrap.className = "agm-inline-badges";
    runWrap.appendChild(runStatusBadge(project.latestRun.status));
    if (project.latestRun.id) {
      const link = document.createElement("a");
      link.className = "agm-mono agm-meta-link";
      link.textContent = project.latestRun.id;
      bindRouteLink(link, `/ui/runs/${encodeURIComponent(project.latestRun.id)}`);
      runWrap.appendChild(link);
    }
    dl.appendChild(detailRow(t("projectDetail.fieldLatestRun"), runWrap));
  } else {
    dl.appendChild(detailRow(t("projectDetail.fieldLatestRun"), t("projects.noRuns")));
  }

  dl.appendChild(detailRow(t("projectDetail.fieldRubric"), repoApprovalBadge(project.repoRubric.state)));
  dl.appendChild(
    detailRow(t("projectDetail.fieldSuppressions"), repoApprovalBadge(project.repoSuppressions.state))
  );

  const children = [head, dl];
  if (project.engineJobState === "NEEDS_ATTENTION" && project.engineJobReason) {
    const warn = document.createElement("div");
    warn.className = "agm-banner agm-banner--warning";
    warn.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("overview.projectNeedsAttention");
    const body = document.createElement("div");
    body.textContent = project.engineJobReason;
    content.appendChild(title);
    content.appendChild(body);
    warn.appendChild(content);
    children.push(warn);
  }

  return card(children, { className: "agm-summary-card agm-project-summary", tag: "section" });
}

function renderRunsTab(runsModel) {
  if (runsModel.runs.length === 0) {
    return empty(t("projectDetail.runsEmptyTitle"), t("projectDetail.runsEmptyBody"), null, {
      iconName: "list-check",
    });
  }
  const columns = [
    {
      key: "runId",
      label: t("projectDetail.colRunId"),
      mono: true,
      sortable: true,
      title: (row) => row.runId,
      render: (row) => {
        const link = document.createElement("a");
        link.className = "agm-table-link agm-mono";
        link.textContent = row.runId;
        bindRouteLink(link, `/ui/runs/${encodeURIComponent(row.runId)}`);
        return link;
      },
    },
    {
      key: "status",
      label: t("projectDetail.colStatus"),
      sortable: true,
      render: (row) => runStatusBadge(row.status),
    },
    {
      key: "profile",
      label: t("projectDetail.colProfile"),
      sortable: true,
      render: (row) => row.profile || t("common.none"),
    },
    {
      key: "triggerSource",
      label: t("projectDetail.colTrigger"),
      sortable: true,
      render: (row) => runTriggerLabel(row.triggerSource, t) || t("common.none"),
    },
    {
      key: "baseCommit",
      label: t("projectDetail.colCommit"),
      mono: true,
      title: (row) => row.baseCommit || "",
      render: (row) => (row.baseCommit ? row.baseCommit.slice(0, 8) : "—"),
    },
    {
      key: "startedAt",
      label: t("projectDetail.colStarted"),
      sortable: true,
      render: (row) => (row.startedAt ? formatDateTime(row.startedAt) : "—"),
    },
  ];

  return table(columns, runsModel.runs, {
    ariaLabel: t("projectDetail.tabRuns"),
    caption: t("projectDetail.tabRuns"),
    stickyHeader: true,
  });
}

export function renderSchedulesTab(
  schedulesModel,
  { onRunScheduleNow, onEditScheduleCron, onToggleScheduleEnabled, projectDisabled = false } = {}
) {
  if (projectDisabled) {
    // Shown as off, with nothing to run or switch: the project has to be enabled first.
    onRunScheduleNow = undefined;
    onToggleScheduleEnabled = undefined;
  }
  const rows = projectDisabled
    ? schedulesModel.schedules.map((row) => ({ ...row, enabled: false, stored: row }))
    : schedulesModel.schedules;
  if (schedulesModel.schedules.length === 0) {
    return empty(t("projectDetail.schedulesEmptyTitle"), t("projectDetail.schedulesEmptyBody"), null, {
      iconName: "list-check",
    });
  }
  const columns = [
    {
      key: "scheduleId",
      label: t("jobs.colScheduleId"),
      sortable: true,
      render: (row) => {
        const box = document.createElement("div");
        box.className = "agm-cell-stack";
        const nameEl = document.createElement("span");
        nameEl.textContent = scheduleDisplayName(row, t);
        box.appendChild(nameEl);
        if (row.scheduleId) {
          const idEl = document.createElement("span");
          idEl.className = "agm-list-meta agm-mono";
          idEl.textContent = row.scheduleId;
          box.appendChild(idEl);
        }
        return box;
      },
    },
    {
      key: "cron",
      label: t("jobs.colCron"),
      truncate: true,
      maxWidth: "320px",
      sortable: true,
      title: (row) => (row.cron ? `${describeSchedule(row.spec, t, getLocale())} (${row.cron})` : ""),
      render: (row) => {
        const box = document.createElement("div");
        box.className = "agm-cell-stack";
        const sentence = document.createElement("span");
        sentence.textContent = row.enabled
          ? describeSchedule(row.spec, t, getLocale())
          : t("schedule.descOff");
        box.appendChild(sentence);
        if (row.cron) {
          const code = document.createElement("span");
          code.className = "agm-list-meta agm-mono";
          code.textContent = row.cron;
          box.appendChild(code);
        }
        return box;
      },
    },
    {
      key: "enabled",
      label: t("projects.colEnabled"),
      sortable: true,
      sortValue: (row) => (row.enabled ? 1 : 0),
      render: (row) => {
        if (!row.scheduleId || typeof onToggleScheduleEnabled !== "function") {
          return enabledBadge(row.enabled);
        }
        const toggleId = `agm-proj-schedule-toggle-${row.scheduleId.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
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
          onToggleScheduleEnabled(row, requested);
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
        if (typeof onEditScheduleCron === "function") {
          wrap.appendChild(
            button(t("jobs.editCron"), {
              kind: "ghost",
              iconName: "edit",
              onClick: (event) => {
                event.stopPropagation();
                onEditScheduleCron(row.stored || row);
              },
            })
          );
        }
        if (typeof onRunScheduleNow === "function") {
          wrap.appendChild(
            button(t("ops.runScheduleNow"), {
              kind: "ghost",
              iconName: "refresh",
              onClick: (event) => {
                event.stopPropagation();
                onRunScheduleNow(row);
              },
            })
          );
        }
        return wrap.childElementCount > 0 ? wrap : "—";
      },
    },
  ];
  return table(columns, rows, {
    ariaLabel: t("projectDetail.tabSchedules"),
    caption: t("projectDetail.tabSchedules"),
    stickyHeader: true,
  });
}

function renderBenchmarksTab(benchModel) {
  if (!benchModel) {
    return empty(t("projectDetail.benchmarksEmptyTitle"), t("projectDetail.benchmarksEmptyBody"), null, {
      iconName: "chart-bar",
    });
  }

  const hasAny =
    benchModel.measurements.length > 0 ||
    benchModel.benchmarks.length > 0 ||
    benchModel.uiFlows.length > 0 ||
    benchModel.refused.length > 0;

  if (!hasAny) {
    return empty(t("projectDetail.benchmarksEmptyTitle"), t("projectDetail.benchmarksEmptyBody"), null, {
      iconName: "chart-bar",
    });
  }

  const wrap = document.createElement("div");
  wrap.className = "agm-section";

  const metaRow = document.createElement("div");
  metaRow.className = "agm-inline-badges";
  const repoLabel = document.createElement("span");
  repoLabel.className = "agm-section-meta";
  repoLabel.textContent = t("projectDetail.benchmarksRepoState");
  metaRow.appendChild(repoLabel);
  metaRow.appendChild(repoApprovalBadge(benchModel.repositoryState));
  wrap.appendChild(metaRow);

  const measHeading = document.createElement("h3");
  measHeading.textContent = t("projectDetail.benchmarksMeasurementsHeading");
  wrap.appendChild(measHeading);

  if (benchModel.measurements.length === 0) {
    wrap.appendChild(
      empty(
        t("projectDetail.benchmarksNoMeasurementsTitle"),
        t("projectDetail.benchmarksNoMeasurementsBody"),
        null,
        { iconName: "chart-bar" }
      )
    );
  } else {
    const measColumns = [
      { key: "name", label: t("projectDetail.colBenchName"), mono: true, sortable: true },
      { key: "metric", label: t("projectDetail.colMetric"), sortable: true },
      {
        key: "status",
        label: t("projectDetail.colStatus"),
        sortable: true,
        render: (row) => benchmarkStatusBadge(row.status),
      },
      {
        key: "headMedian",
        label: t("projectDetail.colHeadMedian"),
        numeric: true,
        sortable: true,
        render: (row) => (row.headMedian !== null ? `${formatNumber(row.headMedian)} ${row.unit}` : "—"),
      },
      {
        key: "ratioMedian",
        label: t("projectDetail.colRatio"),
        numeric: true,
        sortable: true,
        render: (row) => (row.ratioMedian !== null ? `${formatNumber(row.ratioMedian, { maximumFractionDigits: 3 })}×` : "—"),
      },
      {
        key: "createdAt",
        label: t("projectDetail.colMeasuredAt"),
        sortable: true,
        title: (row) => row.reason || "",
        render: (row) => (row.createdAt ? formatDateTime(row.createdAt) : "—"),
      },
    ];
    wrap.appendChild(
      table(measColumns, benchModel.measurements, {
        ariaLabel: t("projectDetail.benchmarksMeasurementsHeading"),
        stickyHeader: true,
      })
    );
  }

  if (benchModel.benchmarks.length > 0) {
    const declHeading = document.createElement("h3");
    declHeading.textContent = t("projectDetail.benchmarksDeclaredHeading");
    wrap.appendChild(declHeading);
    const declColumns = [
      { key: "name", label: t("projectDetail.colBenchName"), mono: true, sortable: true },
      { key: "metric", label: t("projectDetail.colMetric"), sortable: true },
      { key: "parser", label: t("projectDetail.colParser"), mono: true },
      { key: "direction", label: t("projectDetail.colDirection") },
      { key: "source", label: t("projectDetail.colSource") },
      {
        key: "timeout",
        label: t("projectDetail.colTimeout"),
        numeric: true,
        render: (row) => (row.timeout !== null ? `${formatNumber(row.timeout)}s` : "—"),
      },
    ];
    wrap.appendChild(
      table(declColumns, benchModel.benchmarks, {
        ariaLabel: t("projectDetail.benchmarksDeclaredHeading"),
        stickyHeader: true,
      })
    );
  }

  if (benchModel.uiFlows.length > 0) {
    const flowsHeading = document.createElement("h3");
    flowsHeading.textContent = t("projectDetail.benchmarksFlowsHeading");
    wrap.appendChild(flowsHeading);
    wrap.appendChild(
      table(
        [
          { key: "name", label: t("projectDetail.colBenchName"), mono: true },
          { key: "start", label: t("projectDetail.colFlowStart"), mono: true, truncate: true, maxWidth: "280px" },
          { key: "stepCount", label: t("projectDetail.colSteps"), numeric: true },
          { key: "source", label: t("projectDetail.colSource") },
          {
            key: "timeout",
            label: t("projectDetail.colTimeout"),
            numeric: true,
            render: (row) => (row.timeout !== null ? `${formatNumber(row.timeout)}s` : "—"),
          },
        ],
        benchModel.uiFlows,
        { ariaLabel: t("projectDetail.benchmarksFlowsHeading"), stickyHeader: true }
      )
    );
  }

  return wrap;
}

function repoRuleStateDescription(kind, state) {
  const norm = String(state || "absent").toLowerCase();
  if (kind === "rubric") {
    if (norm === "approved") {
      return t("projectDetail.rulesRubricApprovedBody");
    }
    if (norm === "pending") {
      return t("projectDetail.rulesRubricPendingBody");
    }
    if (norm === "changed") {
      return t("projectDetail.rulesRubricChangedBody");
    }
    return t("projectDetail.rulesRubricAbsentBody");
  }
  if (norm === "approved") {
    return t("projectDetail.rulesSuppressionsApprovedBody");
  }
  if (norm === "pending") {
    return t("projectDetail.rulesSuppressionsPendingBody");
  }
  if (norm === "changed") {
    return t("projectDetail.rulesSuppressionsChangedBody");
  }
  return t("projectDetail.rulesSuppressionsAbsentBody");
}

function renderRepoRuleCard({ kind, titleText, subtitleText, info, onApprove, onRevoke }) {
  const state = String((info && info.state) || "absent").toLowerCase();
  const canApprove = state === "pending" || state === "changed";
  const canRevoke =
    state === "approved" || state === "changed" || Boolean(info && info.approvedHash);

  const head = document.createElement("div");
  head.className = "agm-rules-card-head";

  const titleWrap = document.createElement("div");
  titleWrap.className = "agm-cell-stack";
  const heading = document.createElement("h3");
  heading.textContent = titleText;
  titleWrap.appendChild(heading);
  if (subtitleText) {
    const sub = document.createElement("span");
    sub.className = "agm-section-meta agm-mono";
    sub.textContent = subtitleText;
    titleWrap.appendChild(sub);
  }
  head.appendChild(titleWrap);
  head.appendChild(repoApprovalBadge(state));

  const desc = document.createElement("p");
  desc.className = "agm-rules-card-desc";
  desc.textContent = repoRuleStateDescription(kind, state);

  const children = [head, desc];

  if (info && info.error) {
    const warn = document.createElement("div");
    warn.className = "agm-banner agm-banner--warning";
    warn.setAttribute("role", "alert");
    warn.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    content.textContent = info.error;
    warn.appendChild(content);
    children.push(warn);
  }

  const dl = document.createElement("dl");
  dl.className = "agm-kv-list agm-kv-list--compact";
  dl.appendChild(detailRow(t("projectDetail.colStatus"), repoApprovalBadge(state)));
  if (info && info.count !== null && info.count !== undefined) {
    dl.appendChild(detailRow(t("projectDetail.rulesEntryCount"), formatNumber(info.count)));
  }
  if (info && info.fileCount !== null && info.fileCount !== undefined) {
    dl.appendChild(detailRow(t("projectDetail.rulesFileCount"), formatNumber(info.fileCount)));
  }
  if (info && info.enableChecksCount !== null && info.enableChecksCount !== undefined) {
    dl.appendChild(
      detailRow(t("projectDetail.rulesEnableChecksCount"), formatNumber(info.enableChecksCount))
    );
  }
  if (info && info.refusedCount !== null && info.refusedCount !== undefined) {
    const refusedVal =
      info.refusedCount > 0
        ? badge(formatNumber(info.refusedCount), { tone: "warning", icon: "alert-triangle" })
        : formatNumber(info.refusedCount);
    dl.appendChild(detailRow(t("projectDetail.rulesRefusedCount"), refusedVal));
  }
  if (info && info.hash) {
    dl.appendChild(detailRow(t("projectDetail.rulesHash"), info.hash, true));
  }
  if (info && info.approvedHash && info.approvedHash !== info.hash) {
    dl.appendChild(detailRow(t("projectDetail.rulesApprovedHash"), info.approvedHash, true));
  }
  children.push(dl);

  const actions = document.createElement("div");
  actions.className = "agm-rules-card-actions";
  if (canApprove) {
    actions.appendChild(
      button(t("projectDetail.rulesApprove"), {
        kind: "primary",
        iconName: "lock",
        onClick: () => {
          if (typeof onApprove === "function") {
            onApprove();
          }
        },
      })
    );
  }
  if (canRevoke) {
    actions.appendChild(
      button(t("projectDetail.rulesRevoke"), {
        kind: "danger",
        iconName: "x",
        onClick: () => {
          if (typeof onRevoke === "function") {
            onRevoke();
          }
        },
      })
    );
  }
  if (actions.childElementCount > 0) {
    children.push(actions);
  }

  return card(children, { className: "agm-engine-card agm-rules-card", tag: "section" });
}

function renderRulesTab(project, handlers) {
  const wrap = document.createElement("div");
  wrap.className = "agm-section";

  const note = document.createElement("div");
  note.className = "agm-banner agm-banner--info";
  note.appendChild(icon("lock", { size: 16 }));
  const noteContent = document.createElement("div");
  noteContent.className = "agm-banner-content";
  noteContent.textContent = t("projectDetail.rulesCriticalNote");
  note.appendChild(noteContent);
  wrap.appendChild(note);

  const grid = document.createElement("div");
  grid.className = "agm-rules-grid";
  grid.appendChild(
    renderRepoRuleCard({
      kind: "rubric",
      titleText: t("projectDetail.rulesRubricHeading"),
      subtitleText: ".agimaestro.toml",
      info: project.repoRubric,
      onApprove: handlers.onRubricsApprove,
      onRevoke: handlers.onRubricsRevoke,
    })
  );
  grid.appendChild(
    renderRepoRuleCard({
      kind: "suppressions",
      titleText: t("projectDetail.rulesSuppressionsHeading"),
      subtitleText: ".gitleaksignore · .semgrepignore · ruff",
      info: project.repoSuppressions,
      onApprove: handlers.onSuppressionsApprove,
      onRevoke: handlers.onSuppressionsRevoke,
    })
  );
  wrap.appendChild(grid);
  return wrap;
}

function renderLearningTab(learningModel, projectKey, { onUndoRule, onToggleLearning }) {
  const wrap = document.createElement("div");
  wrap.className = "agm-section";

  const scopeKey = learningModel.autoSuppress.projectKey || projectKey || null;
  const isEnabled = Boolean(learningModel.autoSuppress.enabled);
  const toggleId = "agm-project-learning-toggle";

  const toggleWrap = document.createElement("div");
  toggleWrap.className = "agm-toggle-field agm-learning-toggle";

  const toggleInfo = document.createElement("div");
  toggleInfo.className = "agm-toggle-info";
  const toggleLabel = document.createElement("label");
  toggleLabel.className = "agm-field-label";
  toggleLabel.htmlFor = toggleId;
  toggleLabel.textContent = t("projectDetail.learningToggleLabel");
  toggleInfo.appendChild(toggleLabel);

  const toggleHelp = document.createElement("div");
  toggleHelp.className = "agm-field-help";
  toggleHelp.textContent = scopeKey
    ? t("projectDetail.learningToggleHelpProject", { project: scopeKey })
    : t("projectDetail.learningToggleHelpGlobal");
  toggleInfo.appendChild(toggleHelp);

  const controlWrap = document.createElement("label");
  controlWrap.className = "agm-toggle";
  controlWrap.htmlFor = toggleId;

  const toggleInput = document.createElement("input");
  toggleInput.id = toggleId;
  toggleInput.type = "checkbox";
  toggleInput.className = "agm-toggle-input";
  toggleInput.setAttribute("role", "switch");
  toggleInput.checked = isEnabled;

  const track = document.createElement("span");
  track.className = "agm-toggle-track";
  track.setAttribute("aria-hidden", "true");
  const thumb = document.createElement("span");
  thumb.className = "agm-toggle-thumb";
  track.appendChild(thumb);

  const stateText = document.createElement("span");
  stateText.className = "agm-toggle-state";
  stateText.textContent = isEnabled ? t("projectDetail.learningOn") : t("projectDetail.learningOff");

  toggleInput.addEventListener("change", () => {
    const requested = toggleInput.checked;
    // Revert visual state until the critical decision dialog is confirmed and committed.
    toggleInput.checked = isEnabled;
    stateText.textContent = isEnabled
      ? t("projectDetail.learningOn")
      : t("projectDetail.learningOff");
    if (typeof onToggleLearning === "function") {
      onToggleLearning(requested, scopeKey);
    }
  });

  controlWrap.appendChild(toggleInput);
  controlWrap.appendChild(track);
  controlWrap.appendChild(stateText);
  toggleWrap.appendChild(toggleInfo);
  toggleWrap.appendChild(controlWrap);
  wrap.appendChild(toggleWrap);

  const metrics = metricRow([
    metric(
      t("projectDetail.learningAutoSuppress"),
      learningModel.autoSuppress.enabled ? t("status.enabled") : t("status.disabled"),
      { tone: learningModel.autoSuppress.enabled ? "info" : "neutral" }
    ),
    metric(t("projectDetail.learningActiveRules"), formatNumber(learningModel.activeCount)),
    metric(t("projectDetail.learningTotalRules"), formatNumber(learningModel.count)),
    metric(t("projectDetail.learningTombstones"), formatNumber(learningModel.tombstones.length)),
  ]);
  wrap.appendChild(metrics);

  if (learningModel.autoSuppress.notice) {
    const notice = document.createElement("div");
    notice.className = "agm-banner agm-banner--warning";
    notice.appendChild(icon("alert-circle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    content.textContent = learningModel.autoSuppress.notice;
    notice.appendChild(content);
    wrap.appendChild(notice);
  }

  const rulesHeading = document.createElement("h3");
  rulesHeading.textContent = t("projectDetail.learningRulesHeading");
  wrap.appendChild(rulesHeading);

  if (learningModel.rules.length === 0) {
    wrap.appendChild(
      empty(t("projectDetail.learningEmptyTitle"), t("projectDetail.learningEmptyBody"), null, {
        iconName: "info-circle",
      })
    );
  } else {
    const ruleColumns = [
      { key: "checkId", label: t("findings.colCheck"), mono: true, sortable: true },
      { key: "filePath", label: t("projectDetail.colFilePath"), mono: true, truncate: true, maxWidth: "300px", sortable: true },
      {
        key: "active",
        label: t("projectDetail.colStatus"),
        sortable: true,
        sortValue: (row) => (row.active ? 1 : 0),
        render: (row) => {
          if (row.active) {
            return badge(t("projectDetail.ruleActive"), { tone: "success", icon: "check" });
          }
          if (row.expired) {
            return badge(t("projectDetail.ruleExpired"), { tone: "neutral", icon: "info-circle" });
          }
          return badge(row.state || t("projectDetail.ruleInactive"), { tone: "neutral", icon: "info-circle" });
        },
      },
      {
        key: "dismissals",
        label: t("projectDetail.colDismissals"),
        numeric: true,
        sortable: true,
        render: (row) => `${formatNumber(row.dismissals)} / ${formatNumber(row.runs)}`,
      },
      {
        key: "suppressedFindings",
        label: t("projectDetail.colSuppressed"),
        numeric: true,
        sortable: true,
        render: (row) => formatNumber(row.suppressedFindings),
      },
      {
        key: "expiresAt",
        label: t("projectDetail.colExpires"),
        sortable: true,
        render: (row) => (row.expiresAt ? formatDateTime(row.expiresAt) : "—"),
      },
      {
        key: "actions",
        label: t("projectDetail.colActions"),
        render: (row) => {
          if (!row.active || !row.ruleId || typeof onUndoRule !== "function") {
            return "—";
          }
          return button(t("projectDetail.learningUndo"), {
            kind: "ghost",
            iconName: "refresh",
            onClick: () => onUndoRule(row),
          });
        },
      },
    ];
    wrap.appendChild(
      table(ruleColumns, learningModel.rules, {
        ariaLabel: t("projectDetail.learningRulesHeading"),
        stickyHeader: true,
      })
    );
  }

  if (learningModel.routing.pairs.length > 0) {
    const routingHeading = document.createElement("h3");
    routingHeading.textContent = t("projectDetail.learningRoutingHeading");
    wrap.appendChild(routingHeading);
    const routingColumns = [
      { key: "checkFamily", label: t("projectDetail.colCheckFamily"), mono: true, sortable: true },
      { key: "writer", label: t("projectDetail.colWriter"), mono: true, sortable: true },
      {
        key: "samples",
        label: t("projectDetail.colSamples"),
        numeric: true,
        sortable: true,
        render: (row) => `${formatNumber(row.verified)} / ${formatNumber(row.samples)}`,
      },
      {
        key: "successRate",
        label: t("projectDetail.colSuccessRate"),
        numeric: true,
        sortable: true,
        render: (row) => (row.measured ? formatPercent(row.successRate, { isFraction: true }) : "—"),
      },
      {
        key: "measured",
        label: t("projectDetail.colStatus"),
        render: (row) =>
          row.measured
            ? badge(t("projectDetail.routingMeasured"), { tone: "success", icon: "check" })
            : badge(t("projectDetail.routingUnmeasured"), { tone: "neutral", icon: "info-circle" }),
      },
    ];
    wrap.appendChild(
      table(routingColumns, learningModel.routing.pairs, {
        ariaLabel: t("projectDetail.learningRoutingHeading"),
        stickyHeader: true,
      })
    );
  }

  return wrap;
}

function projectSettingValueLabel(group, value) {
  const norm = String(value || "").toLowerCase();
  if (group === "approval") {
    if (norm === "simple") {
      return t("projectDetail.settingApprovalSimple");
    }
    if (norm === "strict") {
      return t("projectDetail.settingApprovalStrict");
    }
  }
  if (group === "delivery") {
    if (norm === "local") {
      return t("projectDetail.settingDeliveryLocal");
    }
    if (norm === "pull_request") {
      return t("projectDetail.settingDeliveryPr");
    }
    if (norm === "auto_merge") {
      return t("projectDetail.settingDeliveryAutoMerge");
    }
  }
  if (group === "fix") {
    if (norm === "headless") {
      return t("projectDetail.settingFixHeadless");
    }
    if (norm === "chat") {
      return t("projectDetail.settingFixChat");
    }
  }
  if (group === "isolation") {
    if (norm === "auto") {
      return t("projectDetail.settingIsolationAuto");
    }
    if (norm === "process") {
      return t("projectDetail.settingIsolationProcess");
    }
  }
  if (group === "exposure") {
    if (norm === "none") {
      return t("projectDetail.settingExposureNone");
    }
    if (norm === "local") {
      return t("projectDetail.settingExposureLocal");
    }
    if (norm === "all") {
      return t("projectDetail.settingExposureAll");
    }
  }
  if (group === "publish") {
    if (norm === "off") {
      return t("projectDetail.settingReportPublishOff");
    }
    if (norm === "on") {
      return t("projectDetail.settingReportPublishOn");
    }
  }
  return value || t("common.none");
}

function buildSelectInput(options, currentValue) {
  const select = document.createElement("select");
  select.className = "agm-input";
  for (const opt of options) {
    const optionEl = document.createElement("option");
    optionEl.value = opt.value;
    optionEl.textContent = opt.label;
    select.appendChild(optionEl);
  }
  select.value = currentValue;
  return select;
}

function buildToggleRow(id, labelText, helpText, checked, onChange) {
  const wrap = document.createElement("div");
  wrap.className = "agm-toggle-field";

  const textCol = document.createElement("div");
  textCol.className = "agm-toggle-info";
  const label = document.createElement("label");
  label.className = "agm-field-label";
  label.htmlFor = id;
  label.textContent = labelText;
  textCol.appendChild(label);
  if (helpText) {
    const help = document.createElement("div");
    help.className = "agm-field-help";
    help.textContent = helpText;
    textCol.appendChild(help);
  }

  const controlWrap = document.createElement("label");
  controlWrap.className = "agm-toggle";
  controlWrap.htmlFor = id;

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

  controlWrap.appendChild(input);
  controlWrap.appendChild(track);
  controlWrap.appendChild(stateText);

  wrap.appendChild(textCol);
  wrap.appendChild(controlWrap);
  return wrap;
}

function resolveProfileOptions(profileChoices, currentProfile) {
  const base =
    Array.isArray(profileChoices) && profileChoices.length > 0
      ? [...profileChoices]
      : [...PROJECT_AUDIT_PROFILES_FALLBACK];
  if (currentProfile && !base.includes(currentProfile)) {
    base.push(currentProfile);
  }
  return [
    { value: "", label: t("projectDetail.settingGlobalDefault") },
    ...base.map((name) => ({ value: name, label: name })),
  ];
}

function renderAutoAuditCard(
  project,
  auditSchedule,
  { onEditSchedule, onToggleSchedule, onRunScheduleNow } = {}
) {
  const head = document.createElement("div");
  head.className = "agm-summary-head";
  const heading = document.createElement("h3");
  heading.textContent = t("projectDetail.autoAuditHeading");
  head.appendChild(heading);

  const projectDisabled = Boolean(project && project.enabled === false);
  const isEnabled = isAuditScheduleOn(project, auditSchedule);
  head.appendChild(enabledBadge(isEnabled));

  const sentenceEl = document.createElement("p");
  sentenceEl.className = "agm-auto-audit-sentence";
  sentenceEl.textContent = formatScheduleSentenceForProject(project, auditSchedule);

  const dl = document.createElement("dl");
  dl.className = "agm-kv-list agm-kv-list--compact";

  let nextText = t("common.none");
  if (auditSchedule && isEnabled) {
    if (auditSchedule.nextRunAt) {
      nextText = formatDateTime(auditSchedule.nextRunAt);
    } else {
      const computed = nextRun(auditSchedule.spec, new Date());
      if (computed) {
        nextText = formatNextRun(computed, getLocale());
      }
    }
  }
  dl.appendChild(detailRow(t("jobs.colNextRun"), nextText));

  if (auditSchedule && (auditSchedule.lastRunAt || auditSchedule.lastJobState)) {
    const lastWrap = document.createElement("div");
    lastWrap.className = "agm-inline-badges";
    if (auditSchedule.lastRunAt) {
      lastWrap.appendChild(document.createTextNode(formatDateTime(auditSchedule.lastRunAt)));
    }
    if (auditSchedule.lastJobState) {
      lastWrap.appendChild(jobStateBadge(auditSchedule.lastJobState));
    }
    dl.appendChild(detailRow(t("projectDetail.autoAuditLastRun"), lastWrap));
  } else {
    dl.appendChild(detailRow(t("projectDetail.autoAuditLastRun"), t("common.none")));
  }

  const children = [head, sentenceEl, dl];

  if (auditSchedule && auditSchedule.scheduleId) {
    const actions = document.createElement("div");
    actions.className = "agm-rules-card-actions";
    if (typeof onEditSchedule === "function") {
      actions.appendChild(
        button(t("projectDetail.changeSchedule"), {
          kind: "secondary",
          iconName: "edit",
          onClick: () => onEditSchedule(auditSchedule),
        })
      );
    }
    // Running or switching the schedule of a disabled project would be refused or do nothing.
    if (!projectDisabled && typeof onToggleSchedule === "function") {
      actions.appendChild(
        button(
          auditSchedule.enabled
            ? t("projectDetail.autoAuditTurnOff")
            : t("projectDetail.autoAuditTurnOn"),
          {
            kind: "secondary",
            onClick: () => onToggleSchedule(auditSchedule, !auditSchedule.enabled),
          }
        )
      );
    }
    if (!projectDisabled && typeof onRunScheduleNow === "function") {
      actions.appendChild(
        button(t("ops.runScheduleNow"), {
          kind: "secondary",
          iconName: "refresh",
          onClick: () => onRunScheduleNow(auditSchedule),
        })
      );
    }
    if (actions.childElementCount > 0) {
      children.push(actions);
    }
  }

  return card(children, { className: "agm-engine-card agm-auto-audit-card", tag: "section" });
}

function renderSettingsTab(
  settingsModel,
  draft,
  profileChoices,
  {
    project,
    projectKey,
    auditSchedule,
    applyPolicy,
    onEditSchedule,
    onToggleSchedule,
    onRunScheduleNow,
    onSave,
    onResetDraft,
    onSaveApplyPolicy,
    onRemoveApplyPolicy,
  }
) {
  if (!settingsModel || !draft) {
    return empty(
      t("projectDetail.settingsEmptyTitle"),
      t("projectDetail.settingsEmptyBody"),
      null,
      { iconName: "settings" }
    );
  }

  const wrap = document.createElement("div");
  wrap.className = "agm-section";

  // First card in Settings tab: Automatic audit schedule.
  wrap.appendChild(
    renderAutoAuditCard(project, auditSchedule, {
      onEditSchedule,
      onToggleSchedule,
      onRunScheduleNow,
    })
  );

  const note = document.createElement("div");
  note.className = "agm-banner agm-banner--info";
  note.appendChild(icon("lock", { size: 16 }));
  const noteContent = document.createElement("div");
  noteContent.className = "agm-banner-content";
  noteContent.textContent = t("projectDetail.settingsCriticalNote");
  note.appendChild(noteContent);
  wrap.appendChild(note);

  const form = document.createElement("form");
  form.className = "agm-section agm-project-settings-form";
  form.noValidate = true;

  // --- Name group: the name the project is shown by, without registering the project again ---
  const nameInput = document.createElement("input");
  nameInput.type = "text";
  nameInput.className = "agm-input";
  nameInput.value = draft.displayName;
  nameInput.maxLength = PROJECT_DISPLAY_NAME_MAX;
  nameInput.autocomplete = "off";
  const nameField = field(t("projectDetail.settingDisplayName"), nameInput, {
    help: t("projectDetail.settingDisplayNameHelp"),
  });

  const nameHeading = document.createElement("h3");
  nameHeading.textContent = t("projectDetail.settingsGroupName");
  form.appendChild(card([nameHeading, nameField], { className: "agm-engine-card", tag: "section" }));

  // --- Workflow group ---
  const approvalSelect = buildSelectInput(
    PROJECT_APPROVAL_MODES.map((value) => ({
      value,
      label: projectSettingValueLabel("approval", value),
    })),
    draft.approvalMode
  );
  const deliverySelect = buildSelectInput(
    PROJECT_DELIVERY_MODES.map((value) => ({
      value,
      label: projectSettingValueLabel("delivery", value),
    })),
    draft.deliveryMode
  );
  const fixSelect = buildSelectInput(
    PROJECT_FIX_MODES.map((value) => ({
      value,
      label: projectSettingValueLabel("fix", value),
    })),
    draft.fixMode
  );

  const workflowFields = document.createElement("div");
  workflowFields.className = "agm-form-grid";
  workflowFields.appendChild(
    field(t("projectDetail.settingApprovalMode"), approvalSelect, {
      help: t("projectDetail.settingApprovalModeHelp"),
    })
  );
  workflowFields.appendChild(
    field(t("projectDetail.settingDeliveryMode"), deliverySelect, {
      help: t("projectDetail.settingDeliveryModeHelp"),
    })
  );
  workflowFields.appendChild(
    field(t("projectDetail.settingFixMode"), fixSelect, {
      help: t("projectDetail.settingFixModeHelp"),
    })
  );

  const workflowHeading = document.createElement("h3");
  workflowHeading.textContent = t("projectDetail.settingsGroupWorkflow");
  form.appendChild(card([workflowHeading, workflowFields], { className: "agm-engine-card", tag: "section" }));

  // --- Verification tests group ---
  const cmdInput = document.createElement("input");
  cmdInput.type = "text";
  cmdInput.className = "agm-input agm-mono";
  cmdInput.value = draft.testCommandText;
  cmdInput.placeholder = t("projectDetail.settingAutoDetect");
  cmdInput.autocomplete = "off";
  cmdInput.spellcheck = false;

  const clearCmdBtn = button(t("projectDetail.clearTestCommand"), {
    kind: "secondary",
    iconName: "x",
    onClick: () => {
      cmdInput.value = "";
      draft.testCommandText = "";
      syncFormState();
      cmdInput.focus();
    },
  });

  const cmdField = field(t("projectDetail.settingTestCommand"), cmdInput, {
    help: t("projectDetail.settingTestCommandHelp"),
  });
  const cmdRow = document.createElement("div");
  cmdRow.className = "agm-settings-command-row";
  cmdRow.appendChild(cmdField);
  cmdRow.appendChild(clearCmdBtn);

  const timeoutInput = document.createElement("input");
  timeoutInput.type = "number";
  timeoutInput.className = "agm-input agm-mono";
  timeoutInput.min = String(PROJECT_TIMEOUT_MIN);
  timeoutInput.max = String(PROJECT_TIMEOUT_MAX);
  timeoutInput.step = "1";
  timeoutInput.value = draft.testTimeoutText;
  timeoutInput.placeholder = t("projectDetail.settingTimeoutPlaceholder", {
    seconds: formatNumber(PROJECT_TIMEOUT_DEFAULT),
  });
  const timeoutField = field(t("projectDetail.settingTestTimeout"), timeoutInput, {
    help: t("projectDetail.settingTestTimeoutHelp", {
      min: formatNumber(PROJECT_TIMEOUT_MIN),
      max: formatNumber(PROJECT_TIMEOUT_MAX),
    }),
  });

  const isolationSelect = buildSelectInput(
    PROJECT_ISOLATION_MODES.map((value) => ({
      value,
      label: projectSettingValueLabel("isolation", value),
    })),
    draft.testIsolation
  );

  const imageInput = document.createElement("input");
  imageInput.type = "text";
  imageInput.className = "agm-input agm-mono";
  imageInput.value = draft.testImage;
  imageInput.placeholder = t("projectDetail.settingAutoDetect");
  imageInput.autocomplete = "off";
  imageInput.spellcheck = false;
  const imageField = field(t("projectDetail.settingTestImage"), imageInput, {
    help: t("projectDetail.settingTestImageHelp"),
  });

  const testsFields = document.createElement("div");
  testsFields.className = "agm-form-grid";
  testsFields.appendChild(timeoutField);
  testsFields.appendChild(
    field(t("projectDetail.settingTestIsolation"), isolationSelect, {
      help: t("projectDetail.settingTestIsolationHelp"),
    })
  );
  testsFields.appendChild(imageField);

  const testsHeading = document.createElement("h3");
  testsHeading.textContent = t("projectDetail.settingsGroupTests");
  form.appendChild(
    card([testsHeading, cmdRow, testsFields], { className: "agm-engine-card", tag: "section" })
  );

  // --- Audit and models group ---
  const profileSelect = buildSelectInput(
    resolveProfileOptions(profileChoices, settingsModel.auditProfile),
    draft.auditProfile
  );
  const reserveToggle = buildToggleRow(
    "agm-project-allow-reserves",
    t("projectDetail.settingAllowReserves"),
    t("projectDetail.settingAllowReservesHelp"),
    draft.allowReserveModels,
    (nextChecked) => {
      draft.allowReserveModels = nextChecked;
      syncFormState();
    }
  );

  const exposureDl = document.createElement("dl");
  exposureDl.className = "agm-kv-list agm-kv-list--compact";
  const exposureWrap = document.createElement("div");
  exposureWrap.className = "agm-inline-badges";
  exposureWrap.appendChild(
    document.createTextNode(projectSettingValueLabel("exposure", settingsModel.runtimeExposure))
  );
  const exposureNote = document.createElement("span");
  exposureNote.className = "agm-section-meta";
  exposureNote.textContent = t("projectDetail.settingRuntimeExposureNote");
  exposureWrap.appendChild(exposureNote);
  exposureDl.appendChild(detailRow(t("projectDetail.settingRuntimeExposure"), exposureWrap));

  const auditFields = document.createElement("div");
  auditFields.className = "agm-form-grid";
  auditFields.appendChild(
    field(t("projectDetail.settingAuditProfile"), profileSelect, {
      help: t("projectDetail.settingAuditProfileHelp"),
    })
  );

  const auditHeading = document.createElement("h3");
  auditHeading.textContent = t("projectDetail.settingsGroupAuditModels");
  form.appendChild(
    card([auditHeading, auditFields, reserveToggle, exposureDl], {
      className: "agm-engine-card",
      tag: "section",
    })
  );

  // --- Reports group (ADR 0020 §6) ---
  const publishToggle = buildToggleRow(
    "agm-project-report-publish",
    t("projectDetail.settingReportPublish"),
    t("projectDetail.settingReportPublishHelp"),
    draft.reportPublish === "on",
    (nextChecked) => {
      draft.reportPublish = nextChecked ? "on" : "off";
      syncFormState();
    }
  );

  const publishPathInput = document.createElement("input");
  publishPathInput.type = "text";
  publishPathInput.className = "agm-input agm-mono";
  publishPathInput.value = draft.reportPublishPath;
  publishPathInput.placeholder = PROJECT_REPORT_PUBLISH_DEFAULT_PATH;
  publishPathInput.autocomplete = "off";
  publishPathInput.spellcheck = false;
  const publishPathField = field(t("projectDetail.settingReportPublishPath"), publishPathInput, {
    help: t("projectDetail.settingReportPublishPathHelp", {
      path: PROJECT_REPORT_PUBLISH_DEFAULT_PATH,
    }),
  });

  const publishBranchInput = document.createElement("input");
  publishBranchInput.type = "text";
  publishBranchInput.className = "agm-input agm-mono";
  publishBranchInput.value = draft.reportPublishBranch;
  publishBranchInput.placeholder = PROJECT_REPORT_PUBLISH_DEFAULT_BRANCH;
  publishBranchInput.autocomplete = "off";
  publishBranchInput.spellcheck = false;
  const publishBranchField = field(t("projectDetail.settingReportPublishBranch"), publishBranchInput, {
    help: t("projectDetail.settingReportPublishBranchHelp", {
      branch: PROJECT_REPORT_PUBLISH_DEFAULT_BRANCH,
    }),
  });

  const publishFields = document.createElement("div");
  publishFields.className = "agm-form-grid";
  publishFields.appendChild(publishPathField);
  publishFields.appendChild(publishBranchField);

  const publishWarning = document.createElement("div");
  publishWarning.className = "agm-banner agm-banner--warning";
  publishWarning.setAttribute("role", "note");
  publishWarning.appendChild(icon("alert-triangle", { size: 16 }));
  const publishWarningContent = document.createElement("div");
  publishWarningContent.className = "agm-banner-content";
  publishWarningContent.textContent = t("projectDetail.reportPublishWarning");
  publishWarning.appendChild(publishWarningContent);

  const reportsHeading = document.createElement("h3");
  reportsHeading.textContent = t("projectDetail.settingsGroupReports");
  form.appendChild(
    card([reportsHeading, publishToggle, publishFields, publishWarning], {
      className: "agm-engine-card",
      tag: "section",
    })
  );

  // --- Embeddings group (ADR 0021 §3) ---
  const remoteToggle = buildToggleRow(
    "agm-project-embeddings-remote",
    t("projectDetail.settingEmbeddingsRemote"),
    t("projectDetail.settingEmbeddingsRemoteHelp"),
    (draft.embeddingsRemote || PROJECT_EMBEDDINGS_REMOTE_DEFAULT) === "allowed",
    (nextChecked) => {
      draft.embeddingsRemote = nextChecked ? "allowed" : "never";
      syncFormState();
    }
  );

  const remoteWarning = document.createElement("div");
  remoteWarning.className = "agm-banner agm-banner--warning";
  remoteWarning.setAttribute("role", "note");
  remoteWarning.appendChild(icon("alert-triangle", { size: 16 }));
  const remoteWarningContent = document.createElement("div");
  remoteWarningContent.className = "agm-banner-content";
  remoteWarningContent.textContent = t("projectDetail.embeddingsRemoteWarning");
  remoteWarning.appendChild(remoteWarningContent);

  const embeddingsHeading = document.createElement("h3");
  embeddingsHeading.textContent = t("projectDetail.settingsGroupEmbeddings");
  form.appendChild(
    card([embeddingsHeading, remoteToggle, remoteWarning], {
      className: "agm-engine-card",
      tag: "section",
    })
  );

  // --- Actions bar ---
  const actionsBar = document.createElement("div");
  actionsBar.className = "agm-settings-form-actions";

  const statusText = document.createElement("span");
  statusText.className = "agm-section-meta";
  statusText.setAttribute("aria-live", "polite");

  const actionsBtns = document.createElement("div");
  actionsBtns.className = "agm-inline-badges";

  const discardBtn = button(t("projectDetail.settingsDiscard"), {
    kind: "secondary",
    onClick: () => {
      if (typeof onResetDraft === "function") {
        onResetDraft();
      }
    },
  });

  const saveBtn = button(t("projectDetail.settingsSave"), {
    kind: "primary",
    type: "submit",
    iconName: "lock",
  });

  actionsBtns.appendChild(discardBtn);
  actionsBtns.appendChild(saveBtn);
  actionsBar.appendChild(statusText);
  actionsBar.appendChild(actionsBtns);
  form.appendChild(actionsBar);

  function syncFormState() {
    const diff = computeProjectSettingsDiff(settingsModel, draft);
    clearCmdBtn.disabled = !draft.testCommandText.trim();
    saveBtn.disabled = !diff.hasDirtyInput;
    discardBtn.classList.toggle("agm-hidden", !diff.hasDirtyInput);

    if (!diff.hasDirtyInput) {
      statusText.textContent = t("projectDetail.settingsNoChanges");
    } else if (diff.changeCount === 0 && Object.keys(diff.errors).length > 0) {
      statusText.textContent = t("projectDetail.settingsFixErrors");
    } else if (diff.changeCount === 1) {
      statusText.textContent = t("projectDetail.settingsChangedCountOne");
    } else {
      statusText.textContent = t("projectDetail.settingsChangedCount", {
        count: formatNumber(diff.changeCount),
      });
    }
  }

  approvalSelect.addEventListener("change", () => {
    draft.approvalMode = approvalSelect.value;
    syncFormState();
  });
  deliverySelect.addEventListener("change", () => {
    draft.deliveryMode = deliverySelect.value;
    syncFormState();
  });
  fixSelect.addEventListener("change", () => {
    draft.fixMode = fixSelect.value;
    syncFormState();
  });
  cmdInput.addEventListener("input", () => {
    draft.testCommandText = cmdInput.value;
    syncFormState();
  });
  timeoutInput.addEventListener("input", () => {
    draft.testTimeoutText = timeoutInput.value;
    syncFormState();
  });
  isolationSelect.addEventListener("change", () => {
    draft.testIsolation = isolationSelect.value;
    syncFormState();
  });
  imageInput.addEventListener("input", () => {
    draft.testImage = imageInput.value;
    syncFormState();
  });
  profileSelect.addEventListener("change", () => {
    draft.auditProfile = profileSelect.value;
    syncFormState();
  });
  nameInput.addEventListener("input", () => {
    draft.displayName = nameInput.value;
    syncFormState();
  });
  publishPathInput.addEventListener("input", () => {
    draft.reportPublishPath = publishPathInput.value;
    syncFormState();
  });
  publishBranchInput.addEventListener("input", () => {
    draft.reportPublishBranch = publishBranchInput.value;
    syncFormState();
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    timeoutField.clearError();
    nameField.clearError();
    const diff = computeProjectSettingsDiff(settingsModel, draft);
    if (diff.errors.display_name) {
      nameField.setError(t("projectDetail.settingDisplayNameError"));
      nameInput.focus();
      return;
    }
    if (diff.errors.test_timeout_seconds) {
      timeoutField.setError(
        t("projectDetail.settingTestTimeoutError", {
          min: formatNumber(PROJECT_TIMEOUT_MIN),
          max: formatNumber(PROJECT_TIMEOUT_MAX),
        })
      );
      timeoutInput.focus();
      return;
    }
    if (diff.changeCount === 0) {
      return;
    }
    if (typeof onSave === "function") {
      onSave(diff.changes);
    }
  });

  syncFormState();
  wrap.appendChild(form);
  if (applyPolicy) {
    wrap.appendChild(
      renderApplyPolicyCard({
        projectKey,
        policyModel: applyPolicy,
        idPrefix: `agm-project-policy-${String(projectKey || "").replace(/[^a-zA-Z0-9_-]/g, "-")}`,
        onSave: onSaveApplyPolicy,
        onRemove: onRemoveApplyPolicy,
      })
    );
  }
  return wrap;
}

/**
 * Mount the Project detail screen.
 *
 * @param {{
 *   projectKey: string,
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   setPageMeta?: (meta: {title?: string, breadcrumbs?: Array<{label: string, path: string|null}>}) => void,
 *   eventBus?: any,
 * }} context
 */
export function renderProjectDetail(context) {
  const projectKey = context.projectKey;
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

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let activeTab = "runs";
  let state = null;
  let settingsDraft = null;
  let activeDecisionDialog = null;
  let activeRuntimeDialog = null;

  // The Settings tab's cards keep drafts of their own, which only they know about: a background read leaves the tab
  // alone while the owner works in it.
  let settingsPanel = null;
  let settingsTouched = false;

  function settingsBusy() {
    return (
      settingsPanel !== null &&
      (settingsTouched || hasUnsavedSettingsEdits() || settingsPanel.contains(document.activeElement))
    );
  }

  function hasUnsavedSettingsEdits() {
    if (!state || !state.projectSettings || !settingsDraft) {
      return false;
    }
    return computeProjectSettingsDiff(state.projectSettings, settingsDraft).hasDirtyInput;
  }

  function openProjectSettingsDialog(changes) {
    if (!changes || Object.keys(changes).length === 0) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.PROJECT_SETTINGS,
      payload: buildProjectSettingsPayload(projectKey, changes),
      onCommitted: () => {
        if (!destroyed) {
          settingsDraft = null;
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openUndoRuleDialog(rule) {
    if (!rule || !rule.ruleId) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.LEARNING_UNDO,
      payload: buildLearningUndoPayload(rule.ruleId),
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

  function openProjectDecision(family, payload) {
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

  function openRuntimeFormDialog(opener) {
    if (activeRuntimeDialog) {
      activeRuntimeDialog.close();
      activeRuntimeDialog = null;
    }
    activeRuntimeDialog = opener();
  }

  function openContextEditDialog() {
    openRuntimeFormDialog(() =>
      openContextSetDialog({
        projectKey,
        contextEntry: state && state.contextDoc ? state.contextDoc.entry : null,
        onCommitted: () => {
          if (!destroyed) {
            load({ userTriggered: false });
          }
        },
        onClose: () => {
          activeRuntimeDialog = null;
        },
      })
    );
  }

  function openRuntimeAddSourceDialog() {
    openRuntimeFormDialog(() =>
      openRuntimeAddDialog({
        projectKey,
        onCommitted: () => {
          if (!destroyed) {
            load({ userTriggered: false });
          }
        },
        onClose: () => {
          activeRuntimeDialog = null;
        },
      })
    );
  }

  function openBenchRunFormDialog() {
    openRuntimeFormDialog(() =>
      openBenchRunDialog({
        projectKey,
        benchmarksModel: state ? state.benchmarks : null,
        onCommitted: () => {
          if (!destroyed) {
            load({ userTriggered: false });
          }
        },
        onClose: () => {
          activeRuntimeDialog = null;
        },
      })
    );
  }

  function runtimeEnvironmentHandlers() {
    return {
      onEditContext: openContextEditDialog,
      onRemoveContext: () =>
        openProjectDecision(
          DECISION_FAMILIES.CONTEXT_REMOVE,
          buildContextRemovePayload(projectKey)
        ),
      onCheckContext: () =>
        openProjectDecision(
          DECISION_FAMILIES.CONTEXT_CHECK,
          buildContextCheckPayload(projectKey)
        ),
      onAddSource: openRuntimeAddSourceDialog,
      onRemoveSource: (source) =>
        openProjectDecision(
          DECISION_FAMILIES.RUNTIME_REMOVE,
          buildRuntimeRemovePayload(projectKey, source ? source.sourceId : null)
        ),
      onPull: () =>
        openProjectDecision(
          DECISION_FAMILIES.RUNTIME_PULL,
          buildRuntimePullPayload(projectKey)
        ),
      onExposureChange: (exposure) =>
        openProjectDecision(
          DECISION_FAMILIES.RUNTIME_EXPOSURE,
          buildRuntimeExposurePayload(projectKey, exposure)
        ),
      onRunBenchmarks: openBenchRunFormDialog,
    };
  }

  function openRubricsApproveDialog() {
    openProjectDecision(
      DECISION_FAMILIES.RUBRICS_APPROVE,
      buildRubricsApprovePayload(projectKey)
    );
  }

  function openRubricsRevokeDialog() {
    openProjectDecision(
      DECISION_FAMILIES.RUBRICS_REVOKE,
      buildRubricsRevokePayload(projectKey)
    );
  }

  function openSuppressionsApproveDialog() {
    openProjectDecision(
      DECISION_FAMILIES.SUPPRESSIONS_APPROVE,
      buildSuppressionsApprovePayload(projectKey)
    );
  }

  function openSuppressionsRevokeDialog() {
    openProjectDecision(
      DECISION_FAMILIES.SUPPRESSIONS_REVOKE,
      buildSuppressionsRevokePayload(projectKey)
    );
  }

  function openLearningToggleDialog(nextEnabled, scopeProjectKey) {
    const family = nextEnabled
      ? DECISION_FAMILIES.LEARNING_ENABLE
      : DECISION_FAMILIES.LEARNING_DISABLE;
    const payload = nextEnabled
      ? buildLearningEnablePayload(scopeProjectKey)
      : buildLearningDisablePayload(scopeProjectKey);
    openProjectDecision(family, payload);
  }

  function openStartAudit() {
    if (!state || !state.project) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openAuditStartDialog({
      project: state.project,
      profileChoices: state.profileChoices || [],
      defaultProfile:
        state.projectSettings && state.projectSettings.auditProfile
          ? state.projectSettings.auditProfile
          : null,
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

  function openScheduleRunNowDialog(schedule) {
    if (!schedule || !schedule.scheduleId) {
      return;
    }
    openProjectDecision(
      DECISION_FAMILIES.SCHEDULE_RUN_NOW,
      buildScheduleRunNowPayload(schedule.scheduleId)
    );
  }

  function openScheduleEditCronDialog(schedule) {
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

  function openScheduleToggleDialog(schedule, nextEnabled) {
    if (!schedule || !schedule.scheduleId) {
      return;
    }
    const family = nextEnabled
      ? DECISION_FAMILIES.SCHEDULE_ENABLE
      : DECISION_FAMILIES.SCHEDULE_DISABLE;
    const payload = nextEnabled
      ? buildScheduleEnablePayload(schedule.scheduleId)
      : buildScheduleDisablePayload(schedule.scheduleId);
    openProjectDecision(family, payload);
  }

  function openRemoveProjectDialog() {
    if (!state || !state.project) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.PROJECT_REMOVE,
      payload: buildProjectRemovePayload(projectKey),
      onCommitted: () => {
        if (!destroyed) {
          load({ userTriggered: false }).then(() => {
            if (!destroyed && (!state || !state.project)) {
              navigate("/ui/projects");
            }
          });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  // A disabled project keeps its runs, findings and reports, and the Engine refuses its audit: registering the same
  // key, path, name and cron again is how it is enabled, so the page offers that instead of an audit it cannot run.
  function openEnableProjectDialog() {
    if (!state || !state.project) {
      return;
    }
    const project = state.project;
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.PROJECT_REGISTER,
      payload: buildProjectRegisterPayload({
        key: project.projectKey,
        path: project.repoPath,
        name: project.displayName,
        cron: project.scheduleCron || null,
      }),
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

  function syncHeaderActions() {
    if (destroyed) {
      return;
    }
    const actions = [updatedLabel, refreshBtn];
    if (state && state.project) {
      const projectEnabled = state.project.enabled !== false;
      if (projectEnabled) {
        actions.push(
          button(t("projectDetail.disableProject"), {
            kind: "danger",
            iconName: "trash",
            onClick: () => openRemoveProjectDialog(),
          })
        );
        actions.push(
          button(t("ops.startAudit"), {
            kind: "primary",
            iconName: "refresh",
            onClick: () => openStartAudit(),
          })
        );
      } else {
        actions.push(
          button(t("projectDetail.enableProject"), {
            kind: "primary",
            iconName: "check",
            onClick: () => openEnableProjectDialog(),
          })
        );
      }
    }
    context.setHeaderActions(actions);
  }

  function renderView() {
    if (!state) {
      return;
    }
    const {
      project,
      runs,
      schedules,
      contextDoc,
      runtimeModel,
      benchmarks,
      learning,
      projectSettings,
      applyPolicy,
      profileChoices,
    } = state;
    if (!project) {
      syncHeaderActions();
      container.replaceChildren(
        empty(
          t("projectDetail.notFoundTitle", { key: projectKey }),
          t("projectDetail.notFoundBody"),
          null,
          { iconName: "folder" }
        )
      );
      return;
    }

    syncHeaderActions();

    if (typeof context.setPageMeta === "function") {
      context.setPageMeta({
        title: project.displayName,
        breadcrumbs: [
          { label: t("nav.projects"), path: "/ui/projects" },
          { label: project.projectKey, path: null },
        ],
      });
    }

    const panelId = "agm-project-tabpanel";
    const tabItems = [
      { id: "runs", label: t("projectDetail.tabRuns"), count: runs.count },
      { id: "schedules", label: t("projectDetail.tabSchedules"), count: schedules.count },
      { id: "context", label: t("projectDetail.tabContext") },
      {
        id: "benchmarks",
        label: t("projectDetail.tabBenchmarks"),
        count: benchmarks ? benchmarks.measurements.length : null,
      },
      { id: "rules", label: t("projectDetail.tabRules") },
      { id: "learning", label: t("projectDetail.tabLearning"), count: learning.count },
      { id: "settings", label: t("projectDetail.tabSettings") },
    ];

    const primaryCol = document.createElement("div");
    primaryCol.className = "agm-section agm-project-primary";
    primaryCol.appendChild(
      tabs(
        tabItems,
        activeTab,
        (nextTab) => {
          activeTab = nextTab;
          renderView();
        },
        { ariaLabel: t("projectDetail.tabsLabel"), panelId }
      )
    );

    const auditSchedule = findPrimaryAuditSchedule(schedules, project.projectKey);

    const panel = document.createElement("div");
    panel.id = panelId;
    panel.setAttribute("role", "tabpanel");
    panel.className = "agm-section";
    settingsPanel = null;
    settingsTouched = false;

    if (activeTab === "runs") {
      panel.appendChild(renderRunsTab(runs));
    } else if (activeTab === "schedules") {
      panel.appendChild(
        renderSchedulesTab(schedules, {
          onRunScheduleNow: openScheduleRunNowDialog,
          onEditScheduleCron: openScheduleEditCronDialog,
          onToggleScheduleEnabled: openScheduleToggleDialog,
          projectDisabled: project.enabled === false,
        })
      );
    } else if (activeTab === "context") {
      panel.appendChild(
        renderRuntimeEnvironmentCard({
          projectKey,
          contextModel: contextDoc,
          runtimeModel,
          benchmarksModel: benchmarks,
          handlers: runtimeEnvironmentHandlers(),
        })
      );
    } else if (activeTab === "benchmarks") {
      panel.appendChild(renderBenchmarksTab(benchmarks));
    } else if (activeTab === "rules") {
      panel.appendChild(
        renderRulesTab(project, {
          onRubricsApprove: openRubricsApproveDialog,
          onRubricsRevoke: openRubricsRevokeDialog,
          onSuppressionsApprove: openSuppressionsApproveDialog,
          onSuppressionsRevoke: openSuppressionsRevokeDialog,
        })
      );
    } else if (activeTab === "learning") {
      panel.appendChild(
        renderLearningTab(learning, projectKey, {
          onUndoRule: openUndoRuleDialog,
          onToggleLearning: openLearningToggleDialog,
        })
      );
    } else {
      settingsPanel = panel;
      for (const type of ["input", "change"]) {
        panel.addEventListener(type, () => {
          settingsTouched = true;
        });
      }
      if (projectSettings && !settingsDraft) {
        settingsDraft = createProjectSettingsDraft(projectSettings);
      }
      panel.appendChild(
        renderSettingsTab(projectSettings, settingsDraft, profileChoices, {
          project,
          projectKey,
          auditSchedule,
          applyPolicy,
          onEditSchedule: openScheduleEditCronDialog,
          onToggleSchedule: openScheduleToggleDialog,
          onRunScheduleNow: openScheduleRunNowDialog,
          onSave: openProjectSettingsDialog,
          onResetDraft: () => {
            settingsDraft = createProjectSettingsDraft(projectSettings);
            renderView();
          },
          onSaveApplyPolicy: (payload) => {
            openProjectDecision(DECISION_FAMILIES.APPLY_POLICY_SET, payload);
          },
          onRemoveApplyPolicy: (payload) => {
            openProjectDecision(DECISION_FAMILIES.APPLY_POLICY_REMOVE, payload);
          },
        })
      );
    }

    primaryCol.appendChild(panel);

    const grid = document.createElement("div");
    grid.className = "agm-two-col agm-two-col--project";
    grid.appendChild(
      renderSummaryCard(project, auditSchedule, contextDoc ? contextDoc.entry : null, {
        onEditSchedule: openScheduleEditCronDialog,
      })
    );
    grid.appendChild(primaryCol);

    container.replaceChildren(grid);
  }

  let loadError = null;

  function clearLoadError() {
    if (loadError) {
      loadError.remove();
      loadError = null;
    }
  }

  function renderError() {
    clearLoadError();
    const banner = errorBanner(
      t("projectDetail.loadErrorTitle"),
      t("projectDetail.loadErrorBody"),
      () => load({ userTriggered: true })
    );
    loadError = banner;
    if (state) {
      // What is shown stays as it is: a form may hold text that is not saved.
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
      const [
        projectsRaw,
        runsRaw,
        schedulesRaw,
        contextRaw,
        benchmarksRaw,
        learningRaw,
        projectSettingsRaw,
        globalSettingsRaw,
        applyPolicyRaw,
        runtimeSourcesRaw,
      ] = await Promise.all([
        getProjects({ signal: controller.signal }),
        getRuns({ project: projectKey, limit: 100 }, { signal: controller.signal }),
        getSchedules({ signal: controller.signal }),
        getContext({ project: projectKey }, { signal: controller.signal }).catch((err) => {
          if (err instanceof ApiError && err.status === 404) {
            return null;
          }
          throw err;
        }),
        getBenchmarks({ project: projectKey }, { signal: controller.signal }).catch((err) => {
          if (err instanceof ApiError && err.status === 404) {
            return null;
          }
          throw err;
        }),
        getLearningRules({ project: projectKey }, { signal: controller.signal }),
        getProjectSettings(projectKey, { signal: controller.signal }).catch((err) => {
          if (err instanceof ApiError && err.status === 404) {
            return null;
          }
          throw err;
        }),
        getSettings({ signal: controller.signal }).catch(() => null),
        getApplyPolicy({ project: projectKey }, { signal: controller.signal }).catch(() => null),
        getRuntimeSources({ project: projectKey }, { signal: controller.signal }).catch((err) => {
          if (err instanceof ApiError && err.status === 404) {
            return null;
          }
          throw err;
        }),
      ]);

      if (destroyed || activeController !== controller) {
        return;
      }

      const wasEditingSettings = activeTab === "settings" && hasUnsavedSettingsEdits();
      const projectsModel = mapProjectsDocument(projectsRaw);
      const project = projectsModel.projects.find((p) => p.projectKey === projectKey) || null;
      const nextProjectSettings = projectSettingsRaw
        ? mapProjectSettingsDocument(projectSettingsRaw)
        : null;
      const profileChoices = globalSettingsRaw
        ? extractSettingChoices(globalSettingsRaw, "audit.default_profile")
        : [];
      const applyPolicy = mapApplyPolicyDocument(
        applyPolicyRaw ||
          (projectSettingsRaw && projectSettingsRaw.apply_policy
            ? projectSettingsRaw.apply_policy
            : null),
        projectKey
      );

      state = {
        project,
        runs: mapRunsDocument(runsRaw),
        schedules: mapSchedulesDocument(schedulesRaw, projectKey),
        contextDoc: contextRaw ? mapContextDocument(contextRaw) : null,
        runtimeModel: mapRuntimeSourcesDocument(
          runtimeSourcesRaw || (contextRaw && contextRaw.runtime ? contextRaw.runtime : null),
          nextProjectSettings ? nextProjectSettings.runtimeExposure : "none"
        ),
        benchmarks: benchmarksRaw ? mapBenchmarksDocument(benchmarksRaw) : null,
        learning: mapLearningDocument(learningRaw),
        projectSettings: nextProjectSettings,
        applyPolicy,
        profileChoices,
      };
      // What the owner did here, and a manual refresh, are shown at once; a background read waits for a busy tab. The
      // form on the page writes into the draft it was drawn with, so both are replaced together or not at all.
      const redraw = !reason || !settingsBusy();
      if (redraw && (!wasEditingSettings || userTriggered)) {
        settingsDraft = nextProjectSettings ? createProjectSettingsDraft(nextProjectSettings) : null;
      }

      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(new Date()) });
      clearLoadError();
      if (redraw) {
        renderView();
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

  container.replaceChildren(skeleton({ metrics: 3, rows: 5, label: t("projectDetail.loading") }));
  load({ userTriggered: false });

  const live = createLiveRefresh((reason) => load({ reason }), {
    eventBus: context.eventBus,
    eventTypes: ["job"],
  });

  return {
    element: container,
    wide: true,
    refresh() {
      return load({ reason: "refresh" });
    },
    destroy() {
      destroyed = true;
      live.destroy();
      if (activeDecisionDialog) {
        activeDecisionDialog.close();
        activeDecisionDialog = null;
      }
      if (activeRuntimeDialog) {
        activeRuntimeDialog.close();
        activeRuntimeDialog = null;
      }
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
    },
  };
}
