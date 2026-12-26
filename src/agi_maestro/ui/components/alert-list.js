/**
 * Shared grouped alert list component used by both the header bell popover
 * and the full-page /ui/alerts screen (docs/gui-design.md, ADR 0018).
 *
 * Groups alerts by Error / Warning / Info, localizes title/detail/remedy by code
 * with params (falling back to server English text), shows server detail as a
 * muted Detail/Ayrıntı line, provides copyable commands (never executed), Go,
 * Ask the advisor (or link to Settings when unconfigured), Dismiss/Restore,
 * and a "Show dismissed" toggle at the bottom.
 */

import {
  formatDateTime,
  formatNumber,
  formatPercent,
  formatRelativeTime,
  hasTranslation,
  t,
} from "../i18n.js";
import {
  alertSeverityMeta,
  alertSubjectLabel,
  groupAlertsBySeverity,
  resolveAlertCopy,
  ALERT_SEVERITIES,
} from "../models/alerts.js";
import { isQuotaSpendingOperation } from "../models/decisions.js";
import { badge } from "./badge.js";
import { button } from "./button.js";
import { formatDecisionTitle } from "./decision-dialog.js";
import { empty } from "./empty.js";
import { errorBanner } from "./error-banner.js";
import { icon } from "./icon.js";
import { toast } from "./toast.js";

let nextAlertDomId = 1;

async function copyAlertCommand(command) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(command);
      toast(t("alerts.commandCopied"), { tone: "success", duration: 2500 });
      return;
    }
  } catch {
    // Fall through to failure toast.
  }
  toast(t("alerts.commandCopyFailed"), { tone: "danger" });
}

function buildApiDetailLine(text) {
  const p = document.createElement("p");
  p.className = "agm-api-detail";
  const label = document.createElement("span");
  label.className = "agm-api-detail-label";
  label.textContent = `${t("common.detail")}: `;
  p.appendChild(label);
  p.appendChild(document.createTextNode(text));
  return p;
}

function buildCommandLine(command) {
  const wrap = document.createElement("div");
  wrap.className = "agm-command-line agm-alert-command-line";

  const codeEl = document.createElement("code");
  codeEl.className = "agm-command-code agm-mono";
  codeEl.textContent = command;

  const copyBtn = button(t("alerts.copyCommand"), {
    kind: "ghost",
    iconName: "copy",
    iconOnly: true,
    ariaLabel: t("alerts.copyCommand"),
    title: t("alerts.copyCommand"),
    onClick: () => {
      copyAlertCommand(command);
    },
  });

  wrap.appendChild(codeEl);
  wrap.appendChild(copyBtn);
  return wrap;
}

/**
 * Render an interactive grouped alert list.
 *
 * @param {{
 *   variant?: "popover"|"page",
 *   isAdvisorConfigured?: () => boolean,
 *   onRetry?: () => void,
 *   onDismiss?: (alert: any) => Promise<void>,
 *   onRestore?: (alert: any) => Promise<void>,
 *   onNavigate?: (path: string) => void,
 *   onAskAdvisor?: (alert: any) => void,
 *   onRunOperation?: (alert: any, operation: {family: string, payload: Record<string, any>, label: string}) => void,
 * }} options
 * @returns {{element: HTMLDivElement, update: (state: any) => void}}
 */
export function renderAlertList(options = {}) {
  const variant = options.variant === "popover" ? "popover" : "page";
  const isAdvisorConfigured =
    typeof options.isAdvisorConfigured === "function"
      ? options.isAdvisorConfigured
      : () => true;
  const onRetry = typeof options.onRetry === "function" ? options.onRetry : () => {};
  const onDismiss = typeof options.onDismiss === "function" ? options.onDismiss : async () => {};
  const onRestore = typeof options.onRestore === "function" ? options.onRestore : async () => {};
  const onNavigate = typeof options.onNavigate === "function" ? options.onNavigate : () => {};
  const onAskAdvisor =
    typeof options.onAskAdvisor === "function" ? options.onAskAdvisor : () => {};
  const onRunOperation =
    typeof options.onRunOperation === "function" ? options.onRunOperation : null;

  const expandedIds = new Set();
  const busyIds = new Set();
  let showDismissed = false;
  let lastState = { alerts: [], counts: { error: 0, warning: 0, info: 0 }, loading: true, error: false };

  const root = document.createElement("div");
  root.className = `agm-alert-list agm-alert-list--${variant}`;

  const helpers = {
    translate: t,
    hasTranslation,
    formatDateTime,
    formatNumber,
    formatPercent,
  };

  async function handleDismissToggle(item) {
    if (!item || !item.id || busyIds.has(item.id)) {
      return;
    }
    busyIds.add(item.id);
    render();
    try {
      if (item.dismissed) {
        await onRestore(item);
      } else {
        await onDismiss(item);
      }
    } finally {
      busyIds.delete(item.id);
      render();
    }
  }

  function buildAlertItem(item) {
    const meta = alertSeverityMeta(item.severity);
    const copy = resolveAlertCopy(item, helpers);
    const expanded = expandedIds.has(item.id);
    const isBusy = busyIds.has(item.id);
    const bodyId = `agm-alert-body-${nextAlertDomId++}`;

    const li = document.createElement("li");
    li.className = `agm-alert-item agm-alert-item--${item.severity}${item.dismissed ? " agm-alert-item--dismissed" : ""}`;

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "agm-alert-item-toggle";
    toggleBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
    toggleBtn.setAttribute("aria-controls", bodyId);
    toggleBtn.dataset.focusKey = `${item.id}:toggle`;
    toggleBtn.addEventListener("click", () => {
      if (expandedIds.has(item.id)) {
        expandedIds.delete(item.id);
      } else {
        expandedIds.add(item.id);
      }
      render();
    });

    const sevIcon = document.createElement("span");
    sevIcon.className = `agm-alert-severity-icon agm-alert-severity-icon--${meta.tone}`;
    sevIcon.setAttribute("aria-hidden", "true");
    sevIcon.appendChild(icon(meta.icon, { size: 16 }));

    const srSeverity = document.createElement("span");
    srSeverity.className = "agm-sr-only";
    srSeverity.textContent = `${t(meta.labelKey)}: `;

    const summaryCol = document.createElement("div");
    summaryCol.className = "agm-alert-item-summary";

    const titleEl = document.createElement("div");
    titleEl.className = "agm-alert-item-title";
    titleEl.appendChild(srSeverity);
    titleEl.appendChild(document.createTextNode(copy.title));
    summaryCol.appendChild(titleEl);

    const metaRow = document.createElement("div");
    metaRow.className = "agm-alert-item-meta";

    if (item.subject && item.subject.label) {
      const subjectEl = document.createElement("span");
      subjectEl.className = "agm-alert-item-subject agm-mono";
      subjectEl.textContent = alertSubjectLabel(item, t);
      metaRow.appendChild(subjectEl);
    }

    if (item.since) {
      const timeEl = document.createElement("span");
      timeEl.className = "agm-alert-item-time";
      timeEl.textContent = formatRelativeTime(item.since);
      const exactTime = formatDateTime(item.since);
      if (exactTime) {
        timeEl.title = exactTime;
      }
      metaRow.appendChild(timeEl);
    }

    if (item.dismissed) {
      metaRow.appendChild(badge(t("alerts.dismissedBadge"), { tone: "neutral", icon: "x" }));
    }

    summaryCol.appendChild(metaRow);

    const chevron = document.createElement("span");
    chevron.className = "agm-alert-item-chevron";
    chevron.setAttribute("aria-hidden", "true");
    chevron.appendChild(icon(expanded ? "chevron-down" : "chevron-right", { size: 16 }));

    toggleBtn.appendChild(sevIcon);
    toggleBtn.appendChild(summaryCol);
    toggleBtn.appendChild(chevron);
    li.appendChild(toggleBtn);

    const body = document.createElement("div");
    body.id = bodyId;
    body.className = expanded ? "agm-alert-item-body" : "agm-alert-item-body agm-hidden";

    if (expanded) {
      if (copy.detail) {
        const detailP = document.createElement("p");
        detailP.className = "agm-alert-detail";
        detailP.textContent = copy.detail;
        body.appendChild(detailP);
      }

      if (copy.serverDetail) {
        body.appendChild(buildApiDetailLine(copy.serverDetail));
      }

      if (copy.remedy || (item.remedy && item.remedy.command)) {
        const remedyBox = document.createElement("div");
        remedyBox.className = "agm-alert-remedy";

        if (copy.remedy) {
          const remedyLabel = document.createElement("div");
          remedyLabel.className = "agm-alert-remedy-label";
          remedyLabel.textContent = t("alerts.remedyHeading");
          remedyBox.appendChild(remedyLabel);

          const remedyP = document.createElement("p");
          remedyP.className = "agm-alert-remedy-text";
          remedyP.textContent = copy.remedy;
          remedyBox.appendChild(remedyP);
        }

        if (item.remedy && item.remedy.command) {
          remedyBox.appendChild(buildCommandLine(item.remedy.command));
        }

        body.appendChild(remedyBox);
      }

      const actionsRow = document.createElement("div");
      actionsRow.className = "agm-alert-item-actions";

      const remedyOp = item.remedy && item.remedy.operation ? item.remedy.operation : null;
      if (remedyOp && remedyOp.family && onRunOperation) {
        const opLabel = remedyOp.label || formatDecisionTitle(remedyOp.family, remedyOp.payload, null);
        const opIcon = isQuotaSpendingOperation(remedyOp.family, remedyOp.payload) ? "lock" : "check";
        const opBtn = button(opLabel, {
          kind: "primary",
          iconName: opIcon,
          className: "agm-alert-operation-btn",
          onClick: () => {
            onRunOperation(item, remedyOp);
          },
        });
        opBtn.dataset.focusKey = `${item.id}:operation`;
        actionsRow.appendChild(opBtn);
      }

      if (item.remedy && item.remedy.screen) {
        const goBtn = button(t("alerts.go"), {
          kind: "secondary",
          iconName: "chevron-right",
          onClick: () => {
            onNavigate(item.remedy.screen);
          },
        });
        goBtn.dataset.focusKey = `${item.id}:go`;
        actionsRow.appendChild(goBtn);
      }

      if (isAdvisorConfigured()) {
        const askBtn = button(t("alerts.askAdvisor"), {
          kind: "secondary",
          iconName: "message-circle",
          onClick: () => {
            onAskAdvisor(item);
          },
        });
        askBtn.dataset.focusKey = `${item.id}:advisor`;
        actionsRow.appendChild(askBtn);
      } else {
        const settingsBtn = button(t("alerts.noAdvisorGoSettings"), {
          kind: "ghost",
          iconName: "settings",
          onClick: () => {
            onNavigate("/ui/settings");
          },
        });
        settingsBtn.dataset.focusKey = `${item.id}:advisor-settings`;
        actionsRow.appendChild(settingsBtn);
      }

      const dismissBtn = button(item.dismissed ? t("alerts.restore") : t("alerts.dismiss"), {
        kind: "ghost",
        iconName: item.dismissed ? "refresh" : "x",
        busy: isBusy,
        onClick: () => {
          handleDismissToggle(item);
        },
      });
      dismissBtn.dataset.focusKey = `${item.id}:dismiss`;
      actionsRow.appendChild(dismissBtn);

      body.appendChild(actionsRow);
    }

    li.appendChild(body);
    return li;
  }

  function render() {
    // Every render rebuilds the rows, so the focused control is remembered by its key and focused again afterwards.
    const focusKey = readFocusedKey();
    root.replaceChildren();
    buildContent();
    if (focusKey) {
      focusByKey(focusKey);
    }
  }

  function readFocusedKey() {
    const active = document.activeElement;
    if (!(active instanceof HTMLElement) || !root.contains(active)) {
      return null;
    }
    return active.dataset.focusKey || null;
  }

  function focusByKey(focusKey) {
    const candidates = root.querySelectorAll("[data-focus-key]");
    for (const candidate of candidates) {
      if (candidate instanceof HTMLElement && candidate.dataset.focusKey === focusKey) {
        candidate.focus();
        return;
      }
    }
  }

  function buildContent() {
    if (lastState.loading && (!lastState.alerts || lastState.alerts.length === 0)) {
      const loadingBox = document.createElement("div");
      loadingBox.className = "agm-loading-box";
      loadingBox.textContent = t("alerts.loading");
      root.appendChild(loadingBox);
      return;
    }

    if (lastState.error) {
      root.appendChild(
        errorBanner(t("alerts.loadErrorTitle"), t("alerts.loadErrorBody"), () => {
          onRetry();
        })
      );
      if (!lastState.alerts || lastState.alerts.length === 0) {
        return;
      }
    }

    const grouped = groupAlertsBySeverity(lastState.alerts || [], {
      includeDismissed: showDismissed,
    });

    if (grouped.visibleCount === 0) {
      const emptyBody =
        grouped.dismissedCount > 0
          ? t("alerts.emptyWithDismissedBody", { count: formatNumber(grouped.dismissedCount) })
          : t("alerts.emptyBody");
      root.appendChild(empty(t("alerts.emptyTitle"), emptyBody, null, { iconName: "check" }));
    } else {
      const groupsWrap = document.createElement("div");
      groupsWrap.className = "agm-alert-groups";

      for (const sev of ALERT_SEVERITIES) {
        const items = grouped.groups[sev];
        if (!items || items.length === 0) {
          continue;
        }
        const meta = alertSeverityMeta(sev);
        const groupSection = document.createElement("section");
        groupSection.className = "agm-alert-group";

        const groupHead = document.createElement("div");
        groupHead.className = "agm-alert-group-head";

        const groupTitle = document.createElement("h3");
        groupTitle.className = "agm-alert-group-title";
        groupTitle.textContent = t(meta.groupKey);
        groupHead.appendChild(groupTitle);
        groupHead.appendChild(
          badge(formatNumber(items.length), { tone: meta.tone, icon: meta.icon })
        );
        groupSection.appendChild(groupHead);

        const listEl = document.createElement("ul");
        listEl.className = "agm-alert-items";
        for (const item of items) {
          listEl.appendChild(buildAlertItem(item));
        }
        groupSection.appendChild(listEl);
        groupsWrap.appendChild(groupSection);
      }

      root.appendChild(groupsWrap);
    }

    // Bottom toggle: "Show dismissed" / "Gizlenenleri göster"
    const toggleRow = document.createElement("div");
    toggleRow.className = "agm-alert-dismissed-row";

    const toggleLabel = document.createElement("label");
    toggleLabel.className = "agm-alert-dismissed-toggle";

    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.className = "agm-checkbox";
    checkbox.checked = showDismissed;
    checkbox.dataset.focusKey = "show-dismissed:toggle";
    checkbox.addEventListener("change", () => {
      showDismissed = checkbox.checked;
      render();
    });

    const toggleText = document.createElement("span");
    toggleText.textContent =
      grouped.dismissedCount > 0
        ? t("alerts.showDismissedCount", { count: formatNumber(grouped.dismissedCount) })
        : t("alerts.showDismissed");

    toggleLabel.appendChild(checkbox);
    toggleLabel.appendChild(toggleText);
    toggleRow.appendChild(toggleLabel);
    root.appendChild(toggleRow);
  }

  return {
    element: root,
    update(nextState) {
      if (nextState && typeof nextState === "object") {
        lastState = nextState;
      }
      render();
    },
  };
}
