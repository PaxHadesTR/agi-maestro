/**
 * Usage and quota dashboard screen (/ui/usage) (docs/gui-design.md, ADR 0018).
 *
 * Reads GET /api/v1/usage?period=&by= with period (today, 7d, 30d, month) and
 * group-by (project, kind, pool, model) switches:
 * - Metric cards (requests, total tokens, input/output tokens, cost)
 * - Horizontal SVG bar chart (<rect> widths set via setAttribute)
 * - Sortable breakdown table
 * - Quota windows rendered as meters with forecasts and reserves
 */

import { ApiError, getUsage, refreshUsageQuota } from "../api.js";
import { badge } from "../components/badge.js";
import { horizontalBarChart } from "../components/bar-chart.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { metric, metricRow } from "../components/metric.js";
import { skeleton } from "../components/skeleton.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import {
  formatCurrencyUsd,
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
  formatForecastReason,
  formatGroupLabel,
  formatPoolHeadline,
  formatReserveState,
  formatWindowName,
  mapUsageDocument,
  USAGE_GROUP_BYS,
  USAGE_PERIODS,
} from "../models/usage.js";

function segmentedControl(items, activeValue, ariaLabel, onSelect) {
  const group = document.createElement("div");
  group.className = "agm-segmented";
  group.setAttribute("role", "group");
  group.setAttribute("aria-label", ariaLabel);

  for (const item of items) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "agm-segmented-btn";
    btn.textContent = item.label;
    btn.setAttribute("aria-pressed", item.value === activeValue ? "true" : "false");
    btn.addEventListener("click", () => {
      if (item.value !== activeValue) {
        onSelect(item.value);
      }
    });
    group.appendChild(btn);
  }
  return group;
}

function periodLabel(period) {
  switch (period) {
    case "today":
      return t("usage.periodToday");
    case "7d":
      return t("usage.period7d");
    case "30d":
      return t("usage.period30d");
    case "month":
      return t("usage.periodMonth");
    default:
      return period;
  }
}

function groupByLabel(groupBy) {
  switch (groupBy) {
    case "project":
      return t("usage.byProject");
    case "kind":
      return t("usage.byKind");
    case "pool":
      return t("usage.byPool");
    case "model":
      return t("usage.byModel");
    default:
      return groupBy;
  }
}

export function renderQuotaMeter(win) {
  const item = document.createElement("div");
  item.className = "agm-meter-card";

  const head = document.createElement("div");
  head.className = "agm-meter-head";

  const headline = formatPoolHeadline(win, t);

  const titleWrap = document.createElement("div");
  titleWrap.className = "agm-meter-title-group";
  const poolEl = document.createElement("strong");
  poolEl.textContent = headline.displayName || win.pool;
  titleWrap.appendChild(poolEl);
  if (
    headline.providerLabel &&
    headline.providerLabel.toLowerCase() !== (headline.displayName || "").toLowerCase()
  ) {
    const providerEl = document.createElement("span");
    providerEl.className = "agm-meter-provider";
    providerEl.textContent = `· ${headline.providerLabel}`;
    titleWrap.appendChild(providerEl);
  }
  if (win.window) {
    const winTag = document.createElement("span");
    winTag.className = "agm-project-key";
    winTag.textContent = formatWindowName(win.window, t, hasTranslation);
    titleWrap.appendChild(winTag);
  }
  head.appendChild(titleWrap);

  const pct = win.percentLeft;
  let tone = "neutral";
  if (pct !== null) {
    if (pct <= 10 || win.forecast.exhausted) {
      tone = "danger";
    } else if (pct <= 25 || win.forecast.beforeReset) {
      tone = "warning";
    } else {
      tone = "success";
    }
  }

  let pctBadge;
  if (pct !== null) {
    pctBadge = badge(t("usage.percentLeft", { pct: formatPercent(pct) }), {
      tone,
      icon: tone === "danger" ? "alert-triangle" : tone === "warning" ? "alert-circle" : "check",
    });
  } else if (win.expired) {
    // The window that was read has ended: its number is gone, but nothing is unknown.
    pctBadge = badge(t("usage.resetBadge"), { tone: "neutral", icon: "refresh" });
  } else {
    pctBadge = badge(t("health.unknown"), { tone: "neutral", icon: "info-circle" });
  }
  head.appendChild(pctBadge);
  if (win.stale) {
    // A reading the Engine should have replaced: the value is shown, but never as the current one.
    const staleBadge = badge(t("usage.staleBadge"), {
      tone: "warning",
      icon: "alert-circle",
      className: "agm-meter-stale",
    });
    staleBadge.title = t("usage.staleInfo");
    head.appendChild(staleBadge);
  }
  item.appendChild(head);

  const clamped = pct !== null ? Math.max(0, Math.min(100, pct)) : 0;
  const track = document.createElement("div");
  track.className = "agm-meter-track";
  track.setAttribute("role", "meter");
  const meterLabel = headline.fullLabel || win.pool;
  track.setAttribute("aria-label", win.window ? `${meterLabel} (${win.window})` : meterLabel);
  track.setAttribute("aria-valuemin", "0");
  track.setAttribute("aria-valuemax", "100");
  if (pct !== null) {
    track.setAttribute("aria-valuenow", String(Math.round(clamped)));
  }

  const fill = document.createElement("div");
  fill.className = `agm-meter-fill agm-meter-fill--${tone}`;
  fill.style.setProperty("--meter-pct", `${clamped}%`);
  track.appendChild(fill);
  item.appendChild(track);

  const meta = document.createElement("div");
  meta.className = "agm-meter-meta";

  if (win.resetAt) {
    const resetSpan = document.createElement("span");
    resetSpan.textContent = t("usage.quotaResetsAt", { time: formatDateTime(win.resetAt) });
    meta.appendChild(resetSpan);
  }

  // How old the reading is: a percentage without its age looks current even when it is days old.
  const readSpan = document.createElement("span");
  readSpan.className = "agm-meter-read-at";
  readSpan.textContent = win.readAt
    ? t("usage.readAt", { time: formatRelativeTime(win.readAt) })
    : t("usage.readAtUnknown");
  if (win.readAt) {
    readSpan.title = formatDateTime(win.readAt);
  }
  meta.appendChild(readSpan);

  if (win.forecast.status === "known") {
    const fcSpan = document.createElement("span");
    if (win.forecast.exhausted) {
      fcSpan.textContent = t("usage.forecastExhausted");
    } else if (win.forecast.secondsLeft !== null) {
      fcSpan.textContent = t("usage.forecastTimeLeft", {
        duration: formatDuration(win.forecast.secondsLeft),
      });
    }
    meta.appendChild(fcSpan);
  } else if (win.forecast.reason && (pct !== null || win.expired)) {
    // A window that reset is not unreadable: its reason is the fact, and it is shown here rather than in the
    // unreadable block below.
    const reasonSpan = document.createElement("span");
    reasonSpan.textContent = formatForecastReason(win.forecast, t, hasTranslation);
    meta.appendChild(reasonSpan);
  }

  if (win.reserve && win.reserve.percent !== null) {
    const resTone = win.reserve.state === "active" ? "warning" : "info";
    meta.appendChild(
      badge(
        t("usage.reserveBadge", {
          pct: formatPercent(win.reserve.percent),
          state: formatReserveState(win.reserve.state, t),
        }),
        { tone: resTone, icon: "lock" }
      )
    );
  }

  // How many calls the window holds, measured from its samples (ADR 0023 §3): the number the small-pool rule reads —
  // a pool far below the largest pool of its own backend is not a worker. An unmeasured window shows nothing.
  if (win.capacity && win.capacity.callsPerWindow !== null) {
    const capacityBadge = badge(
      t("usage.callsPerWindow", { count: formatNumber(Math.round(win.capacity.callsPerWindow)) }),
      { tone: "info", icon: "chart-bar" }
    );
    capacityBadge.title = win.capacity.detail || "";
    meta.appendChild(capacityBadge);
  }

  item.appendChild(meta);

  if (pct === null && !win.expired) {
    const unreadable = document.createElement("div");
    unreadable.className = "agm-meter-unreadable";
    unreadable.title = t("usage.quotaUnreadableInfo");
    unreadable.appendChild(icon("info-circle", { size: 16 }));
    const infoText = document.createElement("span");
    infoText.textContent = t("usage.quotaUnreadableInfo");
    unreadable.appendChild(infoText);
    item.appendChild(unreadable);

    if (win.forecast.reason) {
      const detailLine = document.createElement("p");
      detailLine.className = "agm-api-detail";
      const detailLabel = document.createElement("span");
      detailLabel.className = "agm-api-detail-label";
      detailLabel.textContent = `${t("common.detail")}: `;
      detailLine.appendChild(detailLabel);
      detailLine.appendChild(document.createTextNode(formatForecastReason(win.forecast, t, hasTranslation)));
      item.appendChild(detailLine);
    }
  }

  return item;
}

/**
 * Mount the Usage and quota dashboard screen.
 *
 * @param {{setHeaderActions: (nodes: HTMLElement[]) => void, eventBus?: any}} context
 */
export function renderUsage(context) {
  const container = document.createElement("div");
  container.className = "agm-section";

  const updatedLabel = document.createElement("span");
  updatedLabel.className = "agm-section-meta";
  const refreshBtn = button(t("common.refresh"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => refresh({ userTriggered: true }),
  });
  context.setHeaderActions([updatedLabel, refreshBtn]);

  let period = "today";
  let groupBy = "project";
  let chartMetric = "requests";
  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let lastModel = null;

  const controlsSlot = document.createElement("div");
  const errorSlot = document.createElement("div");
  const contentSlot = document.createElement("div");
  contentSlot.className = "agm-section";

  container.appendChild(controlsSlot);
  container.appendChild(errorSlot);
  container.appendChild(contentSlot);

  function renderControls() {
    const bar = document.createElement("div");
    bar.className = "agm-usage-controls";

    const periodGroup = document.createElement("div");
    periodGroup.className = "agm-usage-control-group";
    const periodCap = document.createElement("span");
    periodCap.className = "agm-field-label";
    periodCap.textContent = t("usage.periodLabel");
    periodGroup.appendChild(periodCap);
    periodGroup.appendChild(
      segmentedControl(
        USAGE_PERIODS.map((p) => ({ value: p, label: periodLabel(p) })),
        period,
        t("usage.periodLabel"),
        (next) => {
          period = next;
          renderControls();
          load({ userTriggered: false });
        }
      )
    );

    const byGroup = document.createElement("div");
    byGroup.className = "agm-usage-control-group";
    const byCap = document.createElement("span");
    byCap.className = "agm-field-label";
    byCap.textContent = t("usage.groupByLabel");
    byGroup.appendChild(byCap);
    byGroup.appendChild(
      segmentedControl(
        USAGE_GROUP_BYS.map((g) => ({ value: g, label: groupByLabel(g) })),
        groupBy,
        t("usage.groupByLabel"),
        (next) => {
          groupBy = next;
          renderControls();
          load({ userTriggered: false });
        }
      )
    );

    bar.appendChild(periodGroup);
    bar.appendChild(byGroup);
    controlsSlot.replaceChildren(bar);
  }

  function chartValue(group) {
    if (chartMetric === "totalTokens") {
      return { value: group.totalTokens, formatted: formatNumber(group.totalTokens) };
    }
    if (chartMetric === "costUsd") {
      return { value: group.costUsd, formatted: formatCurrencyUsd(group.costUsd) };
    }
    return { value: group.requests, formatted: formatNumber(group.requests) };
  }

  function renderDashboard(model) {
    const sections = [];

    if (model.period.cutToDays !== null) {
      const notice = document.createElement("div");
      notice.className = "agm-banner agm-banner--info";
      notice.appendChild(icon("info-circle", { size: 16 }));
      const content = document.createElement("div");
      content.className = "agm-banner-content";
      content.textContent = t("usage.retentionCutNotice", {
        days: formatNumber(model.period.cutToDays),
      });
      notice.appendChild(content);
      sections.push(notice);
    }

    // Summary metric cards.
    sections.push(
      metricRow([
        metric(t("usage.metricRequests"), formatNumber(model.totals.requests)),
        metric(t("usage.metricTotalTokens"), formatNumber(model.totals.totalTokens)),
        metric(t("usage.metricInputTokens"), formatNumber(model.totals.inputTokens)),
        metric(t("usage.metricOutputTokens"), formatNumber(model.totals.outputTokens)),
        metric(t("usage.metricCost"), formatCurrencyUsd(model.totals.costUsd)),
      ])
    );

    // Chart + Breakdown table.
    const breakdownSection = document.createElement("section");
    breakdownSection.className = "agm-section";

    const head = document.createElement("div");
    head.className = "agm-section-head";
    const heading = document.createElement("h2");
    heading.textContent = t("usage.breakdownHeading", { by: groupByLabel(model.groupBy) });
    head.appendChild(heading);

    head.appendChild(
      segmentedControl(
        [
          { value: "requests", label: t("usage.colRequests") },
          { value: "totalTokens", label: t("usage.colTotalTokens") },
          { value: "costUsd", label: t("usage.colCost") },
        ],
        chartMetric,
        t("usage.chartMetricLabel"),
        (next) => {
          chartMetric = next;
          if (lastModel) {
            renderDashboard(lastModel);
          }
        }
      )
    );
    breakdownSection.appendChild(head);

    if (model.groups.length === 0) {
      breakdownSection.appendChild(
        empty(t("usage.emptyTitle"), t("usage.emptyBody"), null, { iconName: "chart-bar" })
      );
    } else {
      const chartItems = model.groups.map((g) => {
        const metricVal = chartValue(g);
        return {
          label: formatGroupLabel(model.groupBy, g.key, t),
          value: metricVal.value,
          formattedValue: metricVal.formatted,
        };
      });
      breakdownSection.appendChild(
        card(
          horizontalBarChart(chartItems, {
            ariaLabel: t("usage.chartLabel"),
          }),
          { tag: "div" }
        )
      );

      const columns = [
        {
          key: "key",
          label: groupByLabel(model.groupBy),
          mono: model.groupBy !== "pool" && model.groupBy !== "kind",
          sortable: true,
          sortValue: (r) => formatGroupLabel(model.groupBy, r.key, t),
          render: (r) => formatGroupLabel(model.groupBy, r.key, t),
        },
        {
          key: "requests",
          label: t("usage.colRequests"),
          numeric: true,
          sortable: true,
          render: (r) => formatNumber(r.requests),
        },
        {
          key: "inputTokens",
          label: t("usage.colInputTokens"),
          numeric: true,
          sortable: true,
          render: (r) => formatNumber(r.inputTokens),
        },
        {
          key: "outputTokens",
          label: t("usage.colOutputTokens"),
          numeric: true,
          sortable: true,
          render: (r) => formatNumber(r.outputTokens),
        },
        {
          key: "totalTokens",
          label: t("usage.colTotalTokens"),
          numeric: true,
          sortable: true,
          render: (r) => formatNumber(r.totalTokens),
        },
        {
          key: "costUsd",
          label: t("usage.colCost"),
          numeric: true,
          sortable: true,
          render: (r) => formatCurrencyUsd(r.costUsd),
        },
      ];

      breakdownSection.appendChild(
        table(columns, model.groups, {
          ariaLabel: t("usage.breakdownHeading", { by: groupByLabel(model.groupBy) }),
          stickyHeader: true,
        })
      );
    }
    sections.push(breakdownSection);

    // Quota windows as meters.
    const quotaSection = document.createElement("section");
    quotaSection.className = "agm-section";
    const quotaHead = document.createElement("div");
    quotaHead.className = "agm-section-head";
    const quotaTitle = document.createElement("h2");
    quotaTitle.textContent = t("usage.quotaHeading");
    quotaHead.appendChild(quotaTitle);
    quotaSection.appendChild(quotaHead);

    if (model.quota.windows.length === 0) {
      quotaSection.appendChild(
        empty(t("usage.quotaEmptyTitle"), t("usage.quotaEmptyBody"), null, {
          iconName: "chart-bar",
        })
      );
    } else {
      const grid = document.createElement("div");
      grid.className = "agm-meter-grid";
      for (const win of model.quota.windows) {
        grid.appendChild(renderQuotaMeter(win));
      }
      quotaSection.appendChild(grid);
    }
    sections.push(quotaSection);

    contentSlot.replaceChildren(...sections);
  }

  function renderError() {
    errorSlot.replaceChildren(
      errorBanner(t("usage.loadErrorTitle"), t("usage.loadErrorBody"), () =>
        load({ userTriggered: true })
      )
    );
    if (!lastModel) {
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
      const rawUsage = await getUsage({ period, by: groupBy }, { signal: controller.signal });
      if (destroyed || activeController !== controller) {
        return;
      }

      errorSlot.replaceChildren();
      lastModel = mapUsageDocument(rawUsage);
      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(new Date()) });
      renderDashboard(lastModel);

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

  /**
   * The header's "Yenile" button: ask the server to re-read the quotas now, then reload the document.
   *
   * The re-read is what makes the reading current: without it the screen would show the sample the last discovery
   * left, however old it is. A re-read that fails is reported and the document is still reloaded, so the screen
   * never goes blank because a reader could not answer.
   */
  async function refresh({ userTriggered = false } = {}) {
    if (destroyed) {
      return;
    }
    if (userTriggered) {
      refreshBtn.disabled = true;
      refreshBtn.setAttribute("aria-busy", "true");
    }
    try {
      const result = await refreshUsageQuota();
      if (destroyed) {
        return;
      }
      if (userTriggered && result && typeof result.written === "number") {
        toast(t("usage.quotaRefreshed", { count: formatNumber(result.written) }), {
          tone: result.errors && result.errors.length ? "warning" : "info",
          duration: 2500,
        });
      }
    } catch (error) {
      if (destroyed || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      if (userTriggered) {
        toast(t("usage.quotaRefreshFailed"), { tone: "warning", duration: 3500 });
      }
    }
    await load({ userTriggered });
  }

  renderControls();
  contentSlot.replaceChildren(skeleton({ metrics: 4, rows: 4, label: t("usage.loading") }));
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
