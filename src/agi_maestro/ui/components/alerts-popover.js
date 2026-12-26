/**
 * Header alerts bell, badge, right-aligned 420px focus-trapped popover,
 * and shared visibility-aware + SSE alerts store (docs/gui-design.md, ADR 0018).
 *
 * - Bell badge shows error count (danger) or, when none, warning count (warning);
 *   no badge when only infos exist.
 * - Refreshed every 30s while the tab is visible and on job events from the SSE bus.
 * - Popover is right-aligned under the bell, 420px wide, scrollable, focus-trapped,
 *   and closes on Escape or outside click, with a footer link to /ui/alerts.
 */

import { ApiError, dismissAlert, getAlerts, onSessionEnded, restoreAlert } from "../api.js";
import { formatNumber, t } from "../i18n.js";
import {
  ALERTS_POLL_MS,
  mapAlertsDocument,
  selectAlertBadge,
} from "../models/alerts.js";
import { bindRouteLink, navigate } from "../router.js";
import { renderAlertList } from "./alert-list.js";
import { button } from "./button.js";
import { icon } from "./icon.js";
import { createLiveRefresh } from "./live-refresh.js";
import { toast } from "./toast.js";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

/**
 * Shared alerts store owned by the shell so the header bell, left nav badge,
 * Overview card, and /ui/alerts stay synchronized with one 30s/SSE feed.
 *
 * @param {{eventBus?: any}} [options]
 */
export function createAlertsStore(options = {}) {
  const listeners = new Set();
  let destroyed = false;
  let activeController = null;

  let state = {
    alerts: [],
    counts: { error: 0, warning: 0, info: 0 },
    generatedAt: null,
    loading: true,
    error: false,
    updatedAt: null,
  };

  function emit() {
    const snapshot = {
      ...state,
      counts: { ...state.counts },
      alerts: state.alerts.slice(),
    };
    for (const listener of listeners) {
      listener(snapshot);
    }
  }

  async function refresh({ userTriggered = false } = {}) {
    if (destroyed) {
      return;
    }
    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;

    try {
      const raw = await getAlerts({ signal: controller.signal });
      if (destroyed || activeController !== controller) {
        return;
      }
      const mapped = mapAlertsDocument(raw);
      state = {
        alerts: mapped.alerts,
        counts: mapped.counts,
        generatedAt: mapped.generatedAt,
        loading: false,
        error: false,
        updatedAt: new Date(),
      };
      emit();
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
      state = {
        ...state,
        loading: false,
        error: true,
      };
      emit();
    } finally {
      if (activeController === controller) {
        activeController = null;
      }
    }
  }

  async function dismiss(alertId) {
    if (destroyed || !alertId) {
      return;
    }
    try {
      await dismissAlert(alertId);
      if (destroyed) {
        return;
      }
      toast(t("alerts.dismissedToast"), { tone: "info", duration: 2500 });
      await refresh();
    } catch (error) {
      if (destroyed || (error instanceof ApiError && error.status === 401)) {
        return;
      }
      toast(t("alerts.dismissFailed"), { tone: "danger" });
    }
  }

  async function restore(alertId) {
    if (destroyed || !alertId) {
      return;
    }
    try {
      await restoreAlert(alertId);
      if (destroyed) {
        return;
      }
      toast(t("alerts.restoredToast"), { tone: "info", duration: 2500 });
      await refresh();
    } catch (error) {
      if (destroyed || (error instanceof ApiError && error.status === 401)) {
        return;
      }
      toast(t("alerts.restoreFailed"), { tone: "danger" });
    }
  }

  const live = createLiveRefresh(() => refresh(), {
    intervalMs: ALERTS_POLL_MS,
    eventBus: options.eventBus || null,
    eventTypes: ["job"],
    streamOnlyWhenConnected: false,
  });

  refresh();

  return {
    getState() {
      return {
        ...state,
        counts: { ...state.counts },
        alerts: state.alerts.slice(),
      };
    },
    subscribe(listener) {
      listeners.add(listener);
      listener(this.getState());
      return () => listeners.delete(listener);
    },
    refresh,
    dismiss,
    restore,
    destroy() {
      destroyed = true;
      live.destroy();
      if (activeController) {
        activeController.abort();
        activeController = null;
      }
      listeners.clear();
    },
  };
}

/**
 * Render the header bell button and its right-aligned 420px focus-trapped popover.
 *
 * @param {{
 *   alertsStore: any,
 *   isAdvisorConfigured?: () => boolean,
 *   onAdvisorStateChange?: (fn: () => void) => () => void,
 *   onAskAdvisor?: (alert: any) => void,
 *   onRunOperation?: (alert: any, operation: any) => void,
 * }} options
 */
export function renderAlertsBell(options) {
  const alertsStore = options.alertsStore;
  const isAdvisorConfigured =
    typeof options.isAdvisorConfigured === "function"
      ? options.isAdvisorConfigured
      : () => true;
  const onAskAdvisor =
    typeof options.onAskAdvisor === "function" ? options.onAskAdvisor : () => {};
  const onRunOperation =
    typeof options.onRunOperation === "function" ? options.onRunOperation : null;

  let isOpen = false;
  let destroyed = false;

  const wrap = document.createElement("div");
  wrap.className = "agm-alert-bell-wrap";

  const bellBtn = document.createElement("button");
  bellBtn.type = "button";
  bellBtn.className = "agm-btn agm-btn--ghost agm-alert-bell-btn";
  bellBtn.setAttribute("aria-label", t("alerts.bellLabel"));
  bellBtn.setAttribute("aria-haspopup", "dialog");
  bellBtn.setAttribute("aria-expanded", "false");
  bellBtn.setAttribute("aria-controls", "agm-alerts-popover");
  bellBtn.title = t("alerts.bellLabel");

  bellBtn.appendChild(icon("bell", { size: 20 }));

  const badgeEl = document.createElement("span");
  badgeEl.className = "agm-alert-bell-badge agm-hidden";
  badgeEl.setAttribute("aria-hidden", "true");
  bellBtn.appendChild(badgeEl);

  wrap.appendChild(bellBtn);

  // Right-aligned 420px popover
  const popover = document.createElement("div");
  popover.id = "agm-alerts-popover";
  popover.className = "agm-alerts-popover agm-hidden";
  popover.setAttribute("role", "dialog");
  popover.setAttribute("aria-modal", "true");
  popover.setAttribute("aria-label", t("alerts.popoverLabel"));
  popover.tabIndex = -1;

  const popoverHead = document.createElement("div");
  popoverHead.className = "agm-alerts-popover-head";

  const popoverTitle = document.createElement("h2");
  popoverTitle.className = "agm-alerts-popover-title";
  popoverTitle.textContent = t("alerts.title");
  popoverHead.appendChild(popoverTitle);

  const popoverHeadActions = document.createElement("div");
  popoverHeadActions.className = "agm-alerts-popover-actions";

  const refreshBtn = button(t("common.refresh"), {
    kind: "ghost",
    iconName: "refresh",
    iconOnly: true,
    ariaLabel: t("common.refresh"),
    title: t("common.refresh"),
    onClick: () => {
      alertsStore.refresh({ userTriggered: true });
    },
  });

  const closeBtn = button(t("common.close"), {
    kind: "ghost",
    iconName: "x",
    iconOnly: true,
    ariaLabel: t("common.close"),
    title: t("common.close"),
    onClick: () => {
      setOpen(false, { restoreFocus: true });
    },
  });

  popoverHeadActions.appendChild(refreshBtn);
  popoverHeadActions.appendChild(closeBtn);
  popoverHead.appendChild(popoverHeadActions);
  popover.appendChild(popoverHead);

  const popoverBody = document.createElement("div");
  popoverBody.className = "agm-alerts-popover-body";

  const alertList = renderAlertList({
    variant: "popover",
    isAdvisorConfigured,
    onRetry: () => alertsStore.refresh({ userTriggered: false }),
    onDismiss: (item) => alertsStore.dismiss(item.id),
    onRestore: (item) => alertsStore.restore(item.id),
    onNavigate: (path) => {
      setOpen(false, { restoreFocus: false });
      navigate(path);
    },
    onAskAdvisor: (item) => {
      setOpen(false, { restoreFocus: false });
      onAskAdvisor(item);
    },
    onRunOperation: onRunOperation
      ? (item, operation) => {
          setOpen(false, { restoreFocus: false });
          onRunOperation(item, operation);
        }
      : undefined,
  });
  popoverBody.appendChild(alertList.element);
  popover.appendChild(popoverBody);

  const popoverFoot = document.createElement("div");
  popoverFoot.className = "agm-alerts-popover-foot";

  const allLink = document.createElement("a");
  allLink.className = "agm-alerts-all-link";
  allLink.textContent = t("alerts.allAlerts");
  bindRouteLink(allLink, "/ui/alerts");
  allLink.addEventListener("click", () => {
    setOpen(false, { restoreFocus: false });
  });
  popoverFoot.appendChild(allLink);
  popover.appendChild(popoverFoot);

  wrap.appendChild(popover);

  function focusables() {
    return Array.from(popover.querySelectorAll(FOCUSABLE_SELECTOR)).filter(
      (el) => el.offsetParent !== null || el === document.activeElement
    );
  }

  function onDocumentKeyDown(event) {
    if (!isOpen) {
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      setOpen(false, { restoreFocus: true });
      return;
    }
    if (event.key !== "Tab") {
      return;
    }
    const items = focusables();
    if (items.length === 0) {
      event.preventDefault();
      popover.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey) {
      if (document.activeElement === first || !popover.contains(document.activeElement)) {
        event.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !popover.contains(document.activeElement)) {
      event.preventDefault();
      first.focus();
    }
  }

  function onDocumentPointerDown(event) {
    if (!isOpen) {
      return;
    }
    if (!wrap.contains(event.target)) {
      setOpen(false, { restoreFocus: false });
    }
  }

  function setOpen(nextOpen, { restoreFocus = false } = {}) {
    const value = Boolean(nextOpen);
    if (isOpen === value) {
      return;
    }
    isOpen = value;
    bellBtn.setAttribute("aria-expanded", isOpen ? "true" : "false");
    popover.classList.toggle("agm-hidden", !isOpen);

    if (isOpen) {
      alertList.update(alertsStore.getState());
      document.addEventListener("keydown", onDocumentKeyDown, true);
      document.addEventListener("pointerdown", onDocumentPointerDown);
      const items = focusables();
      if (items.length > 0) {
        items[0].focus();
      } else {
        popover.focus();
      }
    } else {
      document.removeEventListener("keydown", onDocumentKeyDown, true);
      document.removeEventListener("pointerdown", onDocumentPointerDown);
      if (restoreFocus && !destroyed) {
        bellBtn.focus();
      }
    }
  }

  bellBtn.addEventListener("click", () => {
    setOpen(!isOpen, { restoreFocus: false });
  });

  function updateBadge(counts) {
    const badgeInfo = selectAlertBadge(counts);
    badgeEl.className = "agm-alert-bell-badge";
    if (badgeInfo.count > 0 && badgeInfo.tone) {
      badgeEl.classList.add(`agm-alert-bell-badge--${badgeInfo.tone}`);
      badgeEl.textContent = formatNumber(badgeInfo.count);
      const label =
        badgeInfo.severity === "error"
          ? t("alerts.bellLabelErrors", { count: formatNumber(badgeInfo.count) })
          : t("alerts.bellLabelWarnings", { count: formatNumber(badgeInfo.count) });
      bellBtn.setAttribute("aria-label", label);
      bellBtn.title = label;
    } else {
      badgeEl.classList.add("agm-hidden");
      badgeEl.textContent = "";
      bellBtn.setAttribute("aria-label", t("alerts.bellLabel"));
      bellBtn.title = t("alerts.bellLabel");
    }
  }

  const unsubStore = alertsStore.subscribe((nextState) => {
    if (destroyed) {
      return;
    }
    updateBadge(nextState.counts);
    alertList.update(nextState);
  });

  let unsubAdvisor = null;
  if (typeof options.onAdvisorStateChange === "function") {
    unsubAdvisor = options.onAdvisorStateChange(() => {
      if (!destroyed && isOpen) {
        alertList.update(alertsStore.getState());
      }
    });
  }

  // The sign-in overlay covers the shell, so a popover left open behind it would trap the keyboard again on return.
  const unsubSessionEnded = onSessionEnded(() => {
    if (!destroyed) {
      setOpen(false, { restoreFocus: false });
    }
  });

  return {
    element: wrap,
    close() {
      setOpen(false, { restoreFocus: false });
    },
    destroy() {
      destroyed = true;
      setOpen(false, { restoreFocus: false });
      unsubStore();
      if (typeof unsubAdvisor === "function") {
        unsubAdvisor();
        unsubAdvisor = null;
      }
      unsubSessionEnded();
    },
  };
}
