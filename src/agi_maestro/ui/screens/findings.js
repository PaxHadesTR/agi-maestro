/**
 * Cross-project Findings screen (/ui/findings) (docs/gui-design.md, ADR 0018).
 *
 * Builds a filterable list across projects from each project's latest run's findings
 * (GET /api/v1/projects + GET /api/v1/findings?run_id=). Every row links to its finding
 * detail page (/ui/findings/<finding_id>).
 */

import { ApiError, getFindings, getProjects } from "../api.js";
import { button } from "../components/button.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { skeleton } from "../components/skeleton.js";
import {
  evidenceClassBadge,
  findingSeverityBadge,
  findingStatusBadge,
} from "../components/status-badges.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import { formatNumber, formatPercent, formatTime, t } from "../i18n.js";
import {
  buildCrossProjectFindings,
  extractFindingsFacets,
  filterFindings,
  isFindingToDecide,
  mapFindingsDocument,
  mapProjectsDocument,
  severityRank,
} from "../models/findings.js";
import { bindRouteLink } from "../router.js";

async function fetchAllRunFindings(runId, signal) {
  const all = [];
  let offset = 0;
  while (offset !== null) {
    const page = mapFindingsDocument(
      await getFindings({ runId, limit: 50, offset }, { signal })
    );
    all.push(...page.findings);
    offset = page.nextOffset;
  }
  return all;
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

function statusOptionLabel(statusKey) {
  switch (statusKey) {
    case "APPLY":
      return t("findingStatus.apply");
    case "DEFERRED":
      return t("findingStatus.deferred");
    case "DISMISSED":
      return t("findingStatus.dismissed");
    case "SKIPPED":
      return t("findingStatus.skipped");
    case "SUPPRESSED":
      return t("findingStatus.suppressed");
    case "FIXED":
      return t("findingStatus.fixed");
    case "REJECTED":
      return t("findingStatus.rejected");
    case "STALE":
      return t("findingStatus.stale");
    case "VERIFIED":
      return t("findingStatus.verified");
    case "PARTIAL":
      return t("findingStatus.partial");
    case "UNVERIFIABLE":
      return t("findingStatus.unverifiable");
    case "CANDIDATE":
      return t("findingStatus.candidate");
    default:
      return t("findingStatus.open");
  }
}

function severityOptionLabel(severity) {
  switch (severity) {
    case "CRITICAL":
      return t("severity.critical");
    case "HIGH":
      return t("severity.high");
    case "MEDIUM":
      return t("severity.medium");
    default:
      return t("severity.low");
  }
}

/**
 * Mount the cross-project Findings screen.
 *
 * @param {{
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   eventBus?: any,
 *   onFindingsCountUpdate?: (count: number) => void,
 * }} context
 */
export function renderFindings(context) {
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
    project: "",
    severity: "",
    status: "",
    check: "",
    query: "",
  };

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let allFindings = null;

  // Persistent filter toolbar so inputs keep focus across updates.
  const filterBar = document.createElement("div");
  filterBar.className = "agm-filter-bar";

  const projectFilter = buildSelect("agm-findings-project", t("findings.filterProject"), (val) => {
    filters.project = val;
    renderTable();
  });
  const severityFilter = buildSelect("agm-findings-severity", t("findings.filterSeverity"), (val) => {
    filters.severity = val;
    renderTable();
  });
  const statusFilter = buildSelect("agm-findings-status", t("findings.filterStatus"), (val) => {
    filters.status = val;
    renderTable();
  });
  const checkFilter = buildSelect("agm-findings-check", t("findings.filterCheck"), (val) => {
    filters.check = val;
    renderTable();
  });

  const searchWrap = document.createElement("div");
  searchWrap.className = "agm-filter-field agm-filter-field--search";
  const searchLabel = document.createElement("label");
  searchLabel.className = "agm-field-label";
  searchLabel.htmlFor = "agm-findings-search";
  searchLabel.textContent = t("findings.filterSearch");
  const searchInput = document.createElement("input");
  searchInput.id = "agm-findings-search";
  searchInput.type = "search";
  searchInput.className = "agm-input";
  searchInput.placeholder = t("findings.filterSearchPlaceholder");
  searchInput.addEventListener("input", () => {
    filters.query = searchInput.value;
    renderTable();
  });
  searchWrap.appendChild(searchLabel);
  searchWrap.appendChild(searchInput);

  const clearBtn = button(t("findings.clearFilters"), {
    kind: "ghost",
    onClick: () => {
      filters.project = "";
      filters.severity = "";
      filters.status = "";
      filters.check = "";
      filters.query = "";
      projectFilter.select.value = "";
      severityFilter.select.value = "";
      statusFilter.select.value = "";
      checkFilter.select.value = "";
      searchInput.value = "";
      renderTable();
    },
  });
  const clearWrap = document.createElement("div");
  clearWrap.className = "agm-filter-actions";
  clearWrap.appendChild(clearBtn);

  filterBar.appendChild(projectFilter.wrap);
  filterBar.appendChild(severityFilter.wrap);
  filterBar.appendChild(statusFilter.wrap);
  filterBar.appendChild(checkFilter.wrap);
  filterBar.appendChild(searchWrap);
  filterBar.appendChild(clearWrap);

  const errorSlot = document.createElement("div");
  const contentSlot = document.createElement("div");
  contentSlot.className = "agm-section";

  container.appendChild(errorSlot);
  container.appendChild(filterBar);
  container.appendChild(contentSlot);

  function hasActiveFilter() {
    return Boolean(
      filters.project || filters.severity || filters.status || filters.check || filters.query.trim()
    );
  }

  function updateFacets() {
    if (!allFindings) {
      return;
    }
    const facets = extractFindingsFacets(allFindings);
    syncSelectOptions(
      projectFilter.select,
      t("findings.filterAll"),
      facets.projects.map((p) => ({ value: p.key, label: p.name })),
      filters.project
    );
    syncSelectOptions(
      severityFilter.select,
      t("findings.filterAll"),
      facets.severities.map((s) => ({ value: s, label: severityOptionLabel(s) })),
      filters.severity
    );
    syncSelectOptions(
      statusFilter.select,
      t("findings.filterAll"),
      facets.statuses.map((s) => ({ value: s, label: statusOptionLabel(s) })),
      filters.status
    );
    syncSelectOptions(
      checkFilter.select,
      t("findings.filterAll"),
      facets.checks.map((c) => ({ value: c, label: c })),
      filters.check
    );
  }

  function renderTable() {
    clearBtn.classList.toggle("agm-hidden", !hasActiveFilter());
    if (!allFindings) {
      return;
    }
    if (allFindings.length === 0) {
      contentSlot.replaceChildren(
        empty(t("findings.emptyTitle"), t("findings.emptyBody"), null, { iconName: "bug" })
      );
      return;
    }

    const filtered = filterFindings(allFindings, filters);
    if (filtered.length === 0) {
      const resetBtn = button(t("findings.clearFilters"), {
        kind: "secondary",
        onClick: () => clearBtn.click(),
      });
      contentSlot.replaceChildren(
        empty(t("findings.noMatchesTitle"), t("findings.noMatchesBody"), resetBtn, { iconName: "bug" })
      );
      return;
    }

    const columns = [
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
          const link = document.createElement("a");
          link.className = "agm-table-link agm-truncate";
          link.textContent = row.title || row.findingId;
          bindRouteLink(link, row.href);
          stack.appendChild(link);
          if (row.location) {
            const loc = document.createElement("span");
            loc.className = "agm-list-meta agm-mono agm-truncate";
            loc.textContent = row.location;
            stack.appendChild(loc);
          }
          return stack;
        },
      },
      {
        key: "projectName",
        label: t("findings.colProject"),
        sortable: true,
        render: (row) => {
          const link = document.createElement("a");
          link.className = "agm-table-link";
          link.textContent = row.projectName;
          bindRouteLink(link, `/ui/projects/${encodeURIComponent(row.projectKey)}`);
          return link;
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
        key: "statusKey",
        label: t("findings.colStatus"),
        sortable: true,
        render: (row) => findingStatusBadge(row.lifecycle, row.verificationStatus, row.activeDecision),
      },
      {
        key: "learnedRank",
        label: t("findings.colLearnedRank"),
        numeric: true,
        sortable: true,
        sortValue: (row) => (row.learnedRank && typeof row.learnedRank.score === "number" ? row.learnedRank.score : null),
        render: (row) =>
          row.learnedRank && typeof row.learnedRank.score === "number"
            ? formatPercent(row.learnedRank.score, { isFraction: true })
            : "—",
      },
    ];

    const countText = filtered.length === allFindings.length
      ? t("table.rowCount", { count: formatNumber(filtered.length) })
      : t("findings.filteredCount", {
          shown: formatNumber(filtered.length),
          total: formatNumber(allFindings.length),
        });

    contentSlot.replaceChildren(
      table(columns, filtered, {
        ariaLabel: t("nav.findings"),
        caption: t("nav.findings"),
        stickyHeader: true,
        countText,
      })
    );
  }

  function renderPartialWarning(failedProjects) {
    const banner = document.createElement("div");
    banner.className = "agm-banner agm-banner--warning";
    banner.setAttribute("role", "status");
    banner.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    content.textContent = failedProjects.length === 1
      ? t("findings.partialLoadWarningOne", { project: failedProjects[0] })
      : t("findings.partialLoadWarning", { projects: failedProjects.join(", ") });
    banner.appendChild(content);
    errorSlot.replaceChildren(banner);
  }

  function renderError() {
    errorSlot.replaceChildren(
      errorBanner(t("findings.loadErrorTitle"), t("findings.loadErrorBody"), () =>
        load({ userTriggered: true })
      )
    );
    if (!allFindings) {
      contentSlot.replaceChildren();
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
      const projectsModel = mapProjectsDocument(
        await getProjects({ signal: controller.signal })
      );

      const findingsByProject = new Map();
      const failedProjects = [];
      await Promise.all(
        projectsModel.projects.map(async (project) => {
          if (!project.latestRun || !project.latestRun.id) {
            findingsByProject.set(project.projectKey, []);
            return;
          }
          try {
            const items = await fetchAllRunFindings(project.latestRun.id, controller.signal);
            findingsByProject.set(project.projectKey, items);
          } catch (error) {
            if (error && error.name === "AbortError") {
              throw error;
            }
            if (error instanceof ApiError && error.status === 401) {
              throw error;
            }
            findingsByProject.set(project.projectKey, []);
            failedProjects.push(project.displayName || project.projectKey);
          }
        })
      );

      if (destroyed || activeController !== controller) {
        return;
      }

      if (failedProjects.length > 0) {
        renderPartialWarning(failedProjects);
      } else {
        errorSlot.replaceChildren();
      }
      allFindings = buildCrossProjectFindings(projectsModel.projects, findingsByProject);
      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(new Date()) });
      updateFacets();
      renderTable();

      if (typeof context.onFindingsCountUpdate === "function") {
        const undecided = allFindings.filter(isFindingToDecide).length;
        context.onFindingsCountUpdate(undecided);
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

  contentSlot.replaceChildren(skeleton({ rows: 6, label: t("findings.loading") }));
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
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
    },
  };
}
