/**
 * Minimal Overview screen for part 2b (docs/gui-design.md, ADR 0018).
 *
 * Reads GET /api/v1/status via the GUI session cookie and displays:
 * - Engine health (running state, version, PID, port, uptime, queue counts, active jobs)
 * - Registered projects with their live health status and latest audit run
 *
 * Refreshes every 5 seconds while the browser tab is visible.
 */

import { ApiError, getAlerts, getStatus, getUpkeep } from "../api.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { openAuditStartDialog } from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import {
  computeOnboardingState,
  onboardingSignature,
  renderGettingStartedCard,
} from "../components/getting-started-card.js";
import { icon } from "../components/icon.js";
import { list } from "../components/list.js";
import { metric, metricRow } from "../components/metric.js";
import { toast } from "../components/toast.js";
import {
  formatDateTime,
  formatDuration,
  formatNumber,
  formatPercent,
  formatRelativeTime,
  formatTime,
  hasTranslation,
  t,
} from "../i18n.js";
import {
  alertSeverityMeta,
  alertSubjectLabel,
  mapAlertsDocument,
  resolveAlertCopy,
  selectOverviewAlerts,
  OVERVIEW_ALERTS_LIMIT,
} from "../models/alerts.js";
import { jobKindLabel } from "../models/jobs.js";
import {
  OVERVIEW_UPKEEP_LIMIT,
  actionRowIcon,
  actionStatusMeta,
  formatUpkeepActionSentence,
  mapUpkeepDocument,
  selectOverviewUpkeepActions,
} from "../models/upkeep.js";
import { bindRouteLink } from "../router.js";
import { mapStatusDocument } from "../status-model.js";
import { openRegisterProjectDialog } from "./projects.js";

const POLL_INTERVAL_MS = 5000;

function projectHealthBadge(healthStatus) {
  switch (String(healthStatus || "").toUpperCase()) {
    case "HEALTHY":
      return badge(t("health.healthy"), { tone: "success", icon: "check" });
    case "DEGRADED":
      return badge(t("health.degraded"), { tone: "warning", icon: "alert-circle" });
    case "MOVED_OR_MISSING":
      return badge(t("health.movedOrMissing"), { tone: "danger", icon: "alert-triangle" });
    case "PENDING_PROJECT_ID":
      return badge(t("health.pendingProjectId"), { tone: "info", icon: "info-circle" });
    case "BLOCKED_CONFIGURATION":
      return badge(t("health.blockedConfiguration"), { tone: "danger", icon: "alert-triangle" });
    default:
      return badge(t("health.unknown"), { tone: "neutral", icon: "info-circle" });
  }
}

function runStatusBadge(status) {
  switch (String(status || "").toUpperCase()) {
    case "COMPLETED":
    case "INGESTED":
      return badge(t("runStatus.completed"), { tone: "success", icon: "check" });
    case "READY_FOR_REVIEW":
      return badge(t("runStatus.readyForReview"), { tone: "warning", icon: "alert-circle" });
    case "PENDING_APPROVAL":
      return badge(t("runStatus.pendingApproval"), { tone: "warning", icon: "alert-circle" });
    case "PREFLIGHT":
    case "PRIMARY_AUDIT_RUNNING":
    case "DISPATCHED":
    case "ANALYZING":
      return badge(t("runStatus.running"), { tone: "accent", icon: "refresh" });
    case "VERIFICATION_PENDING":
    case "VERIFICATION_DISPATCHING":
    case "VERIFICATION_RUNNING":
    case "EVIDENCE_VALIDATION":
      return badge(t("runStatus.verifying"), { tone: "info", icon: "info-circle" });
    case "FAILED":
    case "VERIFICATION_FAILED":
    case "VERIFICATION_BLOCKED":
      return badge(t("runStatus.failed"), { tone: "danger", icon: "alert-triangle" });
    case "PARTIAL":
    case "VERIFICATION_UNCERTAIN":
    case "RECOVERABLE":
      return badge(t("runStatus.partial"), { tone: "warning", icon: "alert-circle" });
    case "STALE":
    case "VERIFICATION_STALE":
      return badge(t("runStatus.stale"), { tone: "warning", icon: "alert-circle" });
    case "SKIPPED":
      return badge(t("runStatus.skipped"), { tone: "neutral", icon: "info-circle" });
    case "ARCHIVED":
      return badge(t("runStatus.archived"), { tone: "neutral", icon: "info-circle" });
    case "APPROVED":
      return badge(t("runStatus.approved"), { tone: "success", icon: "check" });
    case "EXECUTING":
      return badge(t("runStatus.executing"), { tone: "accent", icon: "refresh" });
    case "ROLLED_BACK":
      return badge(t("runStatus.rolledBack"), { tone: "warning", icon: "alert-circle" });
    case "QUARANTINED":
      return badge(t("runStatus.quarantined"), { tone: "danger", icon: "alert-triangle" });
    case "RECOVERED":
      return badge(t("runStatus.recovered"), { tone: "info", icon: "info-circle" });
    case "IDLE":
      return badge(t("runStatus.idle"), { tone: "neutral", icon: "info-circle" });
    default:
      return badge(String(status || t("common.unknown")), { tone: "neutral", icon: "info-circle" });
  }
}

function buildFact(labelText, valueText, mono = false) {
  const span = document.createElement("span");
  span.className = "agm-engine-fact";

  const label = document.createElement("span");
  label.className = "agm-engine-fact-label";
  label.textContent = `${labelText}:`;

  const value = document.createElement("span");
  value.className = mono ? "agm-engine-fact-value agm-mono" : "agm-engine-fact-value";
  value.textContent = valueText;

  span.appendChild(label);
  span.appendChild(value);
  return span;
}

function formatFindingsCount(count) {
  if (count === 1) {
    return t("overview.projectFindingsCountOne");
  }
  return t("overview.projectFindingsCount", { count: formatNumber(count) });
}

function renderAlertsCard(alertsState) {
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-overview-alerts-heading");

  const cardHead = document.createElement("div");
  cardHead.className = "agm-overview-alerts-head";

  const titleGroup = document.createElement("div");
  titleGroup.className = "agm-overview-alerts-title-group";

  const heading = document.createElement("h2");
  heading.id = "agm-overview-alerts-heading";
  heading.textContent = t("overview.alertsHeading");
  titleGroup.appendChild(heading);

  const counts = (alertsState && alertsState.counts) || { error: 0, warning: 0, info: 0 };
  if (counts.error > 0) {
    titleGroup.appendChild(
      badge(t("nav.alertsErrorCount", { count: formatNumber(counts.error) }), {
        tone: "danger",
        icon: "alert-triangle",
      })
    );
  }
  if (counts.warning > 0) {
    titleGroup.appendChild(
      badge(t("nav.alertsWarningCount", { count: formatNumber(counts.warning) }), {
        tone: "warning",
        icon: "alert-circle",
      })
    );
  }

  const viewAllLink = document.createElement("a");
  viewAllLink.className = "agm-overview-alerts-all";
  viewAllLink.textContent = t("overview.alertsViewAll");
  bindRouteLink(viewAllLink, "/ui/alerts");

  cardHead.appendChild(titleGroup);
  cardHead.appendChild(viewAllLink);

  const topAlerts = selectOverviewAlerts(
    (alertsState && alertsState.alerts) || [],
    OVERVIEW_ALERTS_LIMIT
  );

  const helpers = {
    translate: t,
    hasTranslation,
    formatDateTime,
    formatNumber,
    formatPercent,
  };

  let bodyNode;
  if (alertsState && alertsState.loading && topAlerts.length === 0) {
    bodyNode = document.createElement("div");
    bodyNode.className = "agm-overview-alerts-empty";
    bodyNode.textContent = t("alerts.loading");
  } else if (alertsState && alertsState.error && topAlerts.length === 0) {
    bodyNode = document.createElement("div");
    bodyNode.className = "agm-overview-alerts-empty";
    bodyNode.textContent = t("overview.alertsLoadError");
  } else if (topAlerts.length === 0) {
    bodyNode = document.createElement("div");
    bodyNode.className = "agm-overview-alerts-empty";
    bodyNode.appendChild(icon("check", { size: 16 }));
    const emptyText = document.createElement("span");
    emptyText.textContent = t("overview.alertsEmpty");
    bodyNode.appendChild(emptyText);
  } else {
    const rows = topAlerts.map((item) => {
      const meta = alertSeverityMeta(item.severity);
      const copy = resolveAlertCopy(item, helpers);
      const secondaryParts = [];
      if (item.subject && item.subject.label) {
        const subjectSpan = document.createElement("span");
        subjectSpan.className = "agm-mono";
        subjectSpan.textContent = alertSubjectLabel(item, t);
        secondaryParts.push(subjectSpan);
      }
      if (item.since) {
        if (secondaryParts.length > 0) {
          secondaryParts.push(document.createTextNode(" · "));
        }
        const timeSpan = document.createElement("span");
        timeSpan.textContent = formatRelativeTime(item.since);
        const exact = formatDateTime(item.since);
        if (exact) {
          timeSpan.title = exact;
        }
        secondaryParts.push(timeSpan);
      }
      return {
        primary: [
          badge(t(meta.labelKey), { tone: meta.tone, icon: meta.icon }),
          document.createTextNode(copy.title),
        ],
        secondary: secondaryParts,
        href: (item.remedy && item.remedy.screen) || "/ui/alerts",
      };
    });
    bodyNode = list(rows, { ariaLabel: t("overview.alertsHeading") });
  }

  section.appendChild(
    card([cardHead, bodyNode], { className: "agm-overview-alerts-card", tag: "div" })
  );
  return section;
}

function renderUpkeepCard(upkeepState) {
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-overview-upkeep-heading");

  const cardHead = document.createElement("div");
  cardHead.className = "agm-overview-alerts-head";

  const heading = document.createElement("h2");
  heading.id = "agm-overview-upkeep-heading";
  heading.textContent = t("overview.upkeepHeading");

  const viewAllLink = document.createElement("a");
  viewAllLink.className = "agm-overview-alerts-all";
  viewAllLink.textContent = t("overview.upkeepViewAll");
  bindRouteLink(viewAllLink, "/ui/upkeep");

  cardHead.appendChild(heading);
  cardHead.appendChild(viewAllLink);

  let bodyNode;
  if (upkeepState.unavailable) {
    bodyNode = document.createElement("div");
    bodyNode.className = "agm-overview-alerts-empty";
    bodyNode.textContent = t("overview.upkeepUnavailable");
  } else if (upkeepState.error) {
    // A failed read is not an empty one: a green check here would report healthy upkeep nothing ever checked.
    bodyNode = document.createElement("div");
    bodyNode.className = "agm-overview-alerts-empty";
    bodyNode.setAttribute("role", "alert");
    bodyNode.appendChild(icon("alert-triangle", { size: 16 }));
    const errorText = document.createElement("span");
    errorText.textContent = t("upkeep.loadErrorTitle");
    bodyNode.appendChild(errorText);
  } else if (upkeepState.loading && upkeepState.actions.length === 0) {
    bodyNode = document.createElement("div");
    bodyNode.className = "agm-overview-alerts-empty";
    bodyNode.textContent = t("upkeep.loading");
  } else if (upkeepState.actions.length === 0) {
    bodyNode = document.createElement("div");
    bodyNode.className = "agm-overview-alerts-empty";
    bodyNode.appendChild(icon("check", { size: 16 }));
    const emptyText = document.createElement("span");
    emptyText.textContent = t("overview.upkeepEmpty");
    bodyNode.appendChild(emptyText);
  } else {
    const helpers = { translate: t, hasTranslation, formatNumber };
    const rows = upkeepState.actions.map((action) => {
      const stMeta = actionStatusMeta(action.status);
      const timeParts = [];
      if (action.createdAt) {
        const timeSpan = document.createElement("span");
        timeSpan.textContent = formatRelativeTime(action.createdAt);
        const exact = formatDateTime(action.createdAt);
        if (exact) {
          timeSpan.title = exact;
        }
        timeParts.push(timeSpan);
      }
      return {
        primary: [
          icon(actionRowIcon(action), { size: 16 }),
          document.createTextNode(formatUpkeepActionSentence(action, helpers)),
        ],
        secondary: timeParts,
        trailing: badge(t(stMeta.labelKey), { tone: stMeta.tone, icon: stMeta.icon }),
        href: "/ui/upkeep",
      };
    });
    bodyNode = list(rows, { ariaLabel: t("overview.upkeepHeading") });
  }

  section.appendChild(
    card([cardHead, bodyNode], { className: "agm-overview-upkeep-card", tag: "div" })
  );
  return section;
}

function renderEngineSection(model) {
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-overview-engine-heading");

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.id = "agm-overview-engine-heading";
  heading.textContent = t("overview.engineSection");
  head.appendChild(heading);
  section.appendChild(head);

  const engine = model.engine;
  const projects = model.projects;
  const runningJobs = engine ? engine.runningJobs : [];

  const isRunning = Boolean(engine && engine.running);
  const statusGroup = document.createElement("div");
  statusGroup.className = "agm-engine-status-group";
  statusGroup.appendChild(
    isRunning
      ? badge(t("overview.engineRunning"), { tone: "success", icon: "check" })
      : badge(t("overview.engineStopped"), { tone: "danger", icon: "alert-triangle" })
  );

  const facts = document.createElement("div");
  facts.className = "agm-engine-facts";
  if (engine && engine.version) {
    facts.appendChild(buildFact(t("overview.engineVersion"), engine.version, true));
  }
  if (engine && engine.pid !== null) {
    facts.appendChild(buildFact(t("overview.enginePid"), String(engine.pid), true));
  }
  if (engine && engine.apiPort !== null) {
    facts.appendChild(buildFact(t("overview.enginePort"), `127.0.0.1:${engine.apiPort}`, true));
  }
  if (engine && engine.uptimeSeconds !== null) {
    facts.appendChild(buildFact(t("overview.engineUptime"), formatDuration(engine.uptimeSeconds)));
  } else if (engine && engine.startedAt) {
    facts.appendChild(buildFact(t("overview.engineStartedAt"), formatDateTime(engine.startedAt)));
  }

  const summaryBar = document.createElement("div");
  summaryBar.className = "agm-engine-summary";
  summaryBar.appendChild(statusGroup);
  summaryBar.appendChild(facts);

  const runningCount = engine ? engine.counts.running : 0;
  const queuedCount = engine ? engine.counts.queued : 0;
  const attentionCount = engine ? engine.counts.needsAttention : 0;

  const metrics = metricRow([
    metric(t("overview.metricRunningJobs"), formatNumber(runningCount), {
      tone: runningCount > 0 ? "info" : "neutral",
    }),
    metric(t("overview.metricQueuedJobs"), formatNumber(queuedCount)),
    metric(t("overview.metricNeedsAttention"), formatNumber(attentionCount), {
      tone: attentionCount > 0 ? "warning" : "neutral",
    }),
    metric(t("overview.metricProjects"), formatNumber(projects.length)),
  ]);

  section.appendChild(card([summaryBar, metrics], { className: "agm-engine-card", tag: "div" }));

  if (runningJobs.length > 0) {
    const jobsHeading = document.createElement("h3");
    jobsHeading.textContent = t("overview.runningJobsHeading");
    section.appendChild(jobsHeading);

    const jobRows = runningJobs.map((job) => {
      const primaryParts = [jobKindLabel(job.kind, t)];
      if (job.projectKey) {
        const keyEl = document.createElement("span");
        keyEl.className = "agm-project-key";
        keyEl.textContent = job.projectKey;
        primaryParts.push(keyEl);
      }
      const secondaryText = job.step
        ? t("overview.runningJobStep", { step: job.step })
        : job.jobId;

      return {
        primary: primaryParts,
        secondary: secondaryText,
        trailing: badge(t("runStatus.running"), { tone: "accent", icon: "refresh" }),
      };
    });
    section.appendChild(list(jobRows, { ariaLabel: t("overview.runningJobsHeading") }));
  }

  return section;
}

function renderProjectsSection(model) {
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-overview-projects-heading");

  const projects = model.projects;

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.id = "agm-overview-projects-heading";
  heading.textContent = t("overview.projectsSection");
  head.appendChild(heading);

  const countMeta = document.createElement("span");
  countMeta.className = "agm-section-meta";
  countMeta.textContent = t("overview.projectsCount", { count: formatNumber(projects.length) });
  head.appendChild(countMeta);
  section.appendChild(head);

  if (projects.length === 0) {
    section.appendChild(
      empty(t("overview.projectsEmptyTitle"), t("overview.projectsEmptyBody"), null, { iconName: "folder" })
    );
    return section;
  }

  const rows = projects.map((project) => {
    const key = project.projectKey;
    const name = project.displayName;

    const primaryNodes = [document.createTextNode(name)];
    if (key && key !== name) {
      const keySpan = document.createElement("span");
      keySpan.className = "agm-project-key";
      keySpan.textContent = key;
      primaryNodes.push(keySpan);
    }
    if (!project.enabled) {
      primaryNodes.push(badge(t("overview.projectDisabled"), { tone: "neutral", icon: "info-circle" }));
    }

    const secondaryParts = [];
    if (project.repoPath) {
      const pathSpan = document.createElement("span");
      pathSpan.className = "agm-mono";
      pathSpan.textContent = project.repoPath;
      secondaryParts.push(pathSpan);
    }
    if (project.engineJobState === "NEEDS_ATTENTION" && project.engineJobReason) {
      if (secondaryParts.length > 0) {
        secondaryParts.push(document.createTextNode(" · "));
      }
      secondaryParts.push(document.createTextNode(project.engineJobReason));
    }

    const trailingNodes = [projectHealthBadge(project.healthStatus)];

    if (project.engineJobState === "NEEDS_ATTENTION") {
      trailingNodes.push(
        badge(t("overview.projectNeedsAttention"), { tone: "warning", icon: "alert-circle" })
      );
    }
    if (project.lostProcess) {
      trailingNodes.push(
        badge(t("overview.projectLostProcess"), { tone: "warning", icon: "alert-triangle" })
      );
    }

    if (project.latestRun) {
      const run = project.latestRun;
      const runBox = document.createElement("div");
      runBox.className = "agm-project-run";
      runBox.appendChild(runStatusBadge(run.status));

      const metaParts = [];
      if (typeof run.findingsCount === "number") {
        metaParts.push(formatFindingsCount(run.findingsCount));
      }
      const timeText = run.timestamp ? formatDateTime(run.timestamp) : "";
      if (run.id) {
        if (metaParts.length === 0 && !timeText) {
          metaParts.push(t("overview.projectLatestRun", { runId: run.id }));
        } else {
          metaParts.push(run.id);
        }
      }
      if (timeText) {
        metaParts.push(timeText);
      }

      if (metaParts.length > 0) {
        const runMeta = document.createElement("span");
        runMeta.className = "agm-list-meta";
        runMeta.textContent = metaParts.join(" · ");
        runBox.appendChild(runMeta);
      }
      trailingNodes.push(runBox);
    } else {
      const noRunMeta = document.createElement("span");
      noRunMeta.className = "agm-list-meta";
      noRunMeta.textContent = t("overview.projectsNoRuns");
      trailingNodes.push(noRunMeta);
    }

    return {
      primary: primaryNodes,
      secondary: secondaryParts,
      trailing: trailingNodes,
      href: `/ui/projects/${encodeURIComponent(key)}`,
    };
  });

  section.appendChild(list(rows, { ariaLabel: t("overview.projectsSection") }));
  return section;
}

/**
 * Mount the Overview screen.
 *
 * @param {{
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   onStatusUpdate: (statusDoc: any) => void,
 * }} context
 * @returns {{element: HTMLElement, refresh: () => Promise<void>, destroy: () => void}}
 */
export function renderOverview(context) {
  const container = document.createElement("div");
  container.className = "agm-section";

  const alertsSlot = document.createElement("div");
  const upkeepSlot = document.createElement("div");
  const statusSlot = document.createElement("div");
  statusSlot.className = "agm-section";
  // The first steps of a new installation come before everything else, and disappear with the first finished audit.
  const startSlot = document.createElement("div");
  startSlot.className = "agm-section";
  startSlot.hidden = true;
  container.appendChild(startSlot);
  container.appendChild(alertsSlot);
  container.appendChild(upkeepSlot);
  container.appendChild(statusSlot);

  const updatedLabel = document.createElement("span");
  updatedLabel.className = "agm-section-meta";

  const refreshBtn = button(t("overview.refresh"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => {
      loadStatus({ userTriggered: true });
      loadUpkeep();
      if (context.alertsStore && typeof context.alertsStore.refresh === "function") {
        context.alertsStore.refresh({ userTriggered: false });
      }
    },
  });

  context.setHeaderActions([updatedLabel, refreshBtn]);

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let upkeepController = null;
  let pollTimer = null;
  let lastStatusModel = null;
  let startSignature = null;
  let unsubAlerts = null;
  let activeOnboardingDialog = null;

  function openAddProject() {
    if (activeOnboardingDialog) {
      activeOnboardingDialog.close();
      activeOnboardingDialog = null;
    }
    activeOnboardingDialog = openRegisterProjectDialog({
      onCommitted: () => {
        if (!destroyed) {
          loadStatus({ userTriggered: false });
        }
      },
      onClose: () => {
        activeOnboardingDialog = null;
      },
    });
  }

  function openStartFirstAudit(project) {
    if (!project || !project.projectKey) {
      return;
    }
    if (activeOnboardingDialog) {
      activeOnboardingDialog.close();
      activeOnboardingDialog = null;
    }
    activeOnboardingDialog = openAuditStartDialog({
      project,
      onCommitted: () => {
        if (!destroyed) {
          loadStatus({ userTriggered: false });
        }
      },
      onClose: () => {
        activeOnboardingDialog = null;
      },
    });
  }

  function loadUpkeep() {
    if (destroyed) {
      return;
    }
    if (upkeepController) {
      upkeepController.abort();
    }
    const controller = new AbortController();
    upkeepController = controller;
    getUpkeep({ limit: OVERVIEW_UPKEEP_LIMIT }, { signal: controller.signal })
      .then((raw) => {
        if (destroyed || upkeepController !== controller) {
          return;
        }
        const mapped = mapUpkeepDocument(raw);
        upkeepSlot.replaceChildren(
          renderUpkeepCard({
            actions: selectOverviewUpkeepActions(mapped.actions, OVERVIEW_UPKEEP_LIMIT),
            loading: false,
            unavailable: false,
            error: false,
          })
        );
      })
      .catch((error) => {
        if (destroyed || (error && error.name === "AbortError")) {
          return;
        }
        if (error instanceof ApiError && error.status === 401) {
          return;
        }
        const unavailable = error instanceof ApiError && error.status === 404;
        upkeepSlot.replaceChildren(
          renderUpkeepCard({
            actions: [],
            loading: false,
            unavailable,
            // Anything but a missing endpoint is a read that failed: 5xx and a dropped connection included.
            error: !unavailable,
          })
        );
      })
      .finally(() => {
        if (upkeepController === controller) {
          upkeepController = null;
        }
      });
  }

  upkeepSlot.replaceChildren(
    renderUpkeepCard({ actions: [], loading: true, unavailable: false, error: false })
  );
  loadUpkeep();

  if (context.alertsStore && typeof context.alertsStore.subscribe === "function") {
    unsubAlerts = context.alertsStore.subscribe((alertsState) => {
      if (!destroyed) {
        alertsSlot.replaceChildren(renderAlertsCard(alertsState));
      }
    });
  } else {
    alertsSlot.replaceChildren(
      renderAlertsCard({ alerts: [], counts: { error: 0, warning: 0, info: 0 }, loading: true, error: false })
    );
    getAlerts()
      .then((raw) => {
        if (!destroyed) {
          const mapped = mapAlertsDocument(raw);
          alertsSlot.replaceChildren(
            renderAlertsCard({ ...mapped, loading: false, error: false })
          );
        }
      })
      .catch(() => {
        if (!destroyed) {
          alertsSlot.replaceChildren(
            renderAlertsCard({ alerts: [], counts: { error: 0, warning: 0, info: 0 }, loading: false, error: true })
          );
        }
      });
  }

  function renderLoading() {
    const box = document.createElement("div");
    box.className = "agm-loading-box";
    box.textContent = t("overview.loading");
    statusSlot.replaceChildren(card(box, { tag: "div" }));
  }

  function renderError() {
    const retryBtn = button(t("app.retry"), {
      kind: "secondary",
      iconName: "refresh",
      onClick: () => loadStatus({ userTriggered: true }),
    });

    const banner = document.createElement("div");
    banner.className = "agm-banner agm-banner--danger";
    banner.setAttribute("role", "alert");
    banner.appendChild(icon("alert-triangle", { size: 16 }));

    const bar = document.createElement("div");
    bar.className = "agm-banner-content";

    const row = document.createElement("div");
    row.className = "agm-error-bar";

    const textCol = document.createElement("div");
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("overview.loadErrorTitle");
    const body = document.createElement("div");
    body.textContent = t("overview.loadErrorBody");
    textCol.appendChild(title);
    textCol.appendChild(body);

    row.appendChild(textCol);
    row.appendChild(retryBtn);
    bar.appendChild(row);
    banner.appendChild(bar);

    if (lastStatusModel) {
      statusSlot.replaceChildren(
        banner,
        renderEngineSection(lastStatusModel),
        renderProjectsSection(lastStatusModel)
      );
    } else {
      statusSlot.replaceChildren(banner);
    }
  }

  function renderStatus(statusDoc) {
    const model = mapStatusDocument(statusDoc);
    lastStatusModel = model;
    updatedLabel.textContent = t("overview.refreshedAt", { time: formatTime(new Date()) });
    const projects = Array.isArray(model.projects) ? model.projects : [];
    // Rebuilt only on a change: a rebuild on every poll would take the keyboard focus off its buttons.
    const signature = onboardingSignature(projects);
    if (signature !== startSignature) {
      startSignature = signature;
      startSlot.hidden = !computeOnboardingState(projects).show;
      startSlot.replaceChildren(
        ...(startSlot.hidden
          ? []
          : [
              renderGettingStartedCard({
                projects,
                onAddProject: openAddProject,
                onStartFirstAudit: openStartFirstAudit,
              }),
            ])
      );
    }
    statusSlot.replaceChildren(renderEngineSection(model), renderProjectsSection(model));
    if (typeof context.onStatusUpdate === "function") {
      context.onStatusUpdate(statusDoc);
    }
  }

  async function loadStatus({ userTriggered = false, reason = "" } = {}) {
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
      const statusDoc = await getStatus({ signal: controller.signal });
      if (destroyed || activeController !== controller) {
        return;
      }
      renderStatus(statusDoc);
      if (userTriggered) {
        toast(t("toast.refreshed"), { tone: "info", duration: 2500 });
      }
    } catch (error) {
      if (destroyed || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        // Handled globally by the session-ended overlay.
        return;
      }
      renderError();
    } finally {
      if (activeController === controller) {
        activeController = null;
        if (eventDuringRead && !destroyed) {
          eventDuringRead = false;
          loadStatus({ reason: "event" }); // what happened meanwhile may not be in the answer that just came
        }
      }
      if (userTriggered && !destroyed) {
        refreshBtn.disabled = false;
        refreshBtn.removeAttribute("aria-busy");
      }
    }
  }

  function startPolling() {
    stopPolling();
    pollTimer = window.setInterval(() => {
      if (!destroyed && document.visibilityState === "visible") {
        loadStatus({ reason: "poll" });
      }
    }, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (pollTimer !== null) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function onVisibilityChange() {
    if (destroyed) {
      return;
    }
    if (document.visibilityState === "visible") {
      loadStatus({ reason: "visible" });
      startPolling();
    } else {
      stopPolling();
    }
  }

  document.addEventListener("visibilitychange", onVisibilityChange);
  renderLoading();
  loadStatus({ userTriggered: false });
  startPolling();

  return {
    element: container,
    refresh() {
      return loadStatus({ userTriggered: false });
    },
    destroy() {
      destroyed = true;
      stopPolling();
      document.removeEventListener("visibilitychange", onVisibilityChange);
      if (typeof unsubAlerts === "function") {
        unsubAlerts();
        unsubAlerts = null;
      }
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
      if (upkeepController) {
        upkeepController.abort();
        upkeepController = null;
      }
      if (activeOnboardingDialog) {
        activeOnboardingDialog.close();
        activeOnboardingDialog = null;
      }
    },
  };
}
