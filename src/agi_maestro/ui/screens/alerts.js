/**
 * Full-page Alerts screen (/ui/alerts) (docs/gui-design.md, ADR 0018).
 *
 * Displays the same grouped, expandable alerts list as the header bell popover
 * with full-page room and summary counts.
 */

import { renderAlertList } from "../components/alert-list.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { metric, metricRow } from "../components/metric.js";
import { formatNumber, formatTime, t } from "../i18n.js";
import { ALERTS_KEYS } from "../models/alerts.js";
import { navigate } from "../router.js";

/**
 * Mount the full-page Alerts screen.
 *
 * @param {{
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   alertsStore: any,
 *   isAdvisorConfigured?: () => boolean,
 *   onAdvisorStateChange?: (fn: () => void) => () => void,
 *   onAskAdvisor?: (alert: any) => void,
 *   onRunOperation?: (alert: any, operation: any) => void,
 * }} context
 */
export function renderAlerts(context) {
  const alertsStore = context.alertsStore;
  const container = document.createElement("div");
  container.className = "agm-section";

  const updatedLabel = document.createElement("span");
  updatedLabel.className = "agm-section-meta";

  const refreshBtn = button(t("common.refresh"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => {
      alertsStore.refresh({ userTriggered: true });
    },
  });

  context.setHeaderActions([updatedLabel, refreshBtn]);

  const metricsSlot = document.createElement("div");
  const listSlot = document.createElement("div");

  const alertList = renderAlertList({
    variant: "page",
    isAdvisorConfigured: context.isAdvisorConfigured,
    onRetry: () => alertsStore.refresh({ userTriggered: false }),
    onDismiss: (item) => alertsStore.dismiss(item.id),
    onRestore: (item) => alertsStore.restore(item.id),
    onNavigate: (path) => navigate(path),
    onAskAdvisor: (item) => {
      if (typeof context.onAskAdvisor === "function") {
        context.onAskAdvisor(item);
      }
    },
    onRunOperation:
      typeof context.onRunOperation === "function"
        ? (item, operation) => context.onRunOperation(item, operation)
        : undefined,
  });

  listSlot.appendChild(card(alertList.element, { className: "agm-alerts-page-card", tag: "div" }));
  container.appendChild(metricsSlot);
  container.appendChild(listSlot);

  let destroyed = false;

  function renderMetrics(counts) {
    const err = counts ? counts[ALERTS_KEYS.counts.error] || 0 : 0;
    const warn = counts ? counts[ALERTS_KEYS.counts.warning] || 0 : 0;
    const info = counts ? counts[ALERTS_KEYS.counts.info] || 0 : 0;
    metricsSlot.replaceChildren(
      metricRow([
        metric(t("alerts.groupError"), formatNumber(err), {
          tone: err > 0 ? "danger" : "neutral",
        }),
        metric(t("alerts.groupWarning"), formatNumber(warn), {
          tone: warn > 0 ? "warning" : "neutral",
        }),
        metric(t("alerts.groupInfo"), formatNumber(info), {
          tone: info > 0 ? "info" : "neutral",
        }),
      ])
    );
  }

  const unsubStore = alertsStore.subscribe((state) => {
    if (destroyed) {
      return;
    }
    if (state.updatedAt) {
      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(state.updatedAt) });
    }
    renderMetrics(state.counts);
    alertList.update(state);
  });

  let unsubAdvisor = null;
  if (typeof context.onAdvisorStateChange === "function") {
    unsubAdvisor = context.onAdvisorStateChange(() => {
      if (!destroyed) {
        alertList.update(alertsStore.getState());
      }
    });
  }

  return {
    element: container,
    refresh() {
      return alertsStore.refresh({ userTriggered: false });
    },
    destroy() {
      destroyed = true;
      unsubStore();
      if (typeof unsubAdvisor === "function") {
        unsubAdvisor();
        unsubAdvisor = null;
      }
    },
  };
}
