/**
 * Engine and tools screen (/ui/engine) (docs/gui-design.md, ADR 0018).
 *
 * Displays:
 * - Engine status and autostart metadata (GET /api/v1/status engine)
 * - Container runtime and pinned tools with image presence, holder state,
 *   effective mode, version, and shortened image pin (full value in title)
 *   (GET /api/v1/tools)
 * - Pinned tool assets with verification status (present / missing)
 * - Maintenance runs when carried by the status document (omitted otherwise)
 * - "API token'ını yenile" (`engine.rotate_token`), whose confirmation names the file the
 *   new token is written to and says that it is never shown here (ADR 0019 §2.4)
 */

import { ApiError, getStatus, getTools } from "../api.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { openDecisionDialog } from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { metric, metricRow } from "../components/metric.js";
import { skeleton } from "../components/skeleton.js";
import { jobStateBadge } from "../components/status-badges.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import { formatDateTime, formatDuration, formatNumber, formatTime, hasTranslation, t } from "../i18n.js";
import {
  DECISION_FAMILIES,
  buildEngineInstallPayload,
  buildEngineRestartPayload,
  buildEngineRotateTokenPayload,
  buildEngineStopPayload,
  buildEngineUninstallPayload,
  buildMaintenanceBackupPayload,
  buildMaintenanceIntegrityCheckPayload,
  buildMaintenancePrunePayload,
  buildMaintenanceRecoverPayload,
  buildMaintenanceVerifyBackupPayload,
  buildNotifyTestPayload,
  buildScheduleRunAllPayload,
  buildToolsPullPayload,
  extractDecisionJobId,
  extractDecisionNextStep,
} from "../models/decisions.js";
import {
  AUTOSTART_MECHANISM_KEYS,
  TASK_RESULT_KEYS,
  collectMissingAssets,
  collectMissingToolNames,
  formatShortDigest,
  formatResultFields,
  formatShortImagePin,
  hasMissingToolsOrAssets,
  mapEnginePageStatus,
  mapToolsDocument,
} from "../models/engine.js";
import { bindRouteLink } from "../router.js";

/** How long one answer of the container runtime stands before a refresh asks it again. */
const TOOLS_REFRESH_MS = 60000;

/** How soon the screen asks again while the platform has not said whether the Engine starts at login. */
const RECHECK_MS = 1500;

function factChip(labelText, valueText, mono = false) {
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

function toolModeBadge(mode) {
  switch (String(mode || "").toLowerCase()) {
    case "container":
      return badge(t("engine.modeContainer"), { tone: "success", icon: "check" });
    case "path":
      return badge(t("engine.modePath"), { tone: "info", icon: "info-circle" });
    default:
      return badge(t("engine.modeNotAvailable"), { tone: "warning", icon: "alert-circle" });
  }
}

function imagePresenceBadge(imagePresent) {
  if (imagePresent === true) {
    return badge(t("engine.statusPresent"), { tone: "success", icon: "check" });
  }
  if (imagePresent === false) {
    return badge(t("engine.statusMissing"), { tone: "warning", icon: "alert-triangle" });
  }
  return badge(t("common.unknown"), { tone: "neutral", icon: "info-circle" });
}

function holderBadge(holder) {
  switch (String(holder || "").toLowerCase()) {
    case "ok":
      return badge(t("engine.statusVerified"), { tone: "success", icon: "check" });
    case "stale":
      return badge(t("engine.holderStale"), { tone: "warning", icon: "alert-triangle" });
    case "missing":
      return badge(t("engine.statusMissing"), { tone: "neutral", icon: "x" });
    default:
      return badge(t("common.unknown"), { tone: "neutral", icon: "info-circle" });
  }
}

export function renderEngineStatusSection(
  engineStatus,
  {
    onRestart,
    onStop,
    onRotateToken,
    onInstallAutostart,
    onUninstallAutostart,
    shortcutChecked = false,
    onShortcutChange,
  } = {}
) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("engine.statusHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const engine = engineStatus.engine;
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
    facts.appendChild(factChip(t("overview.engineVersion"), engine.version, true));
  }
  if (engine && engine.pid !== null) {
    facts.appendChild(factChip(t("overview.enginePid"), String(engine.pid), true));
  }
  if (engine && engine.apiPort !== null) {
    facts.appendChild(factChip(t("overview.enginePort"), `127.0.0.1:${engine.apiPort}`, true));
  }
  if (engine && engine.uptimeSeconds !== null) {
    facts.appendChild(factChip(t("overview.engineUptime"), formatDuration(engine.uptimeSeconds)));
  } else if (engine && engine.startedAt) {
    facts.appendChild(factChip(t("overview.engineStartedAt"), formatDateTime(engine.startedAt)));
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
  ]);

  const cardChildren = [summaryBar, metrics];

  // Autostart metadata (from status.engine.autostart when reported).
  const autoBox = document.createElement("div");
  autoBox.className = "agm-detail-block";
  const autoHeading = document.createElement("h3");
  autoHeading.textContent = t("engine.autostartHeading");
  autoBox.appendChild(autoHeading);

  const autostart = engineStatus.autostart;
  if (autostart && autostart.checking) {
    const note = document.createElement("p");
    note.className = "agm-api-detail";
    note.textContent = t("engine.autostartChecking");
    autoBox.appendChild(note);
  } else if (autostart && autostart.otherInstallation) {
    // A computer has one login entry: this one starts another installation, so there is nothing to remove here.
    const note = document.createElement("p");
    note.className = "agm-api-detail";
    note.textContent = t("engine.autostartOther");
    autoBox.appendChild(note);
  } else if (autostart) {
    const dl = document.createElement("dl");
    dl.className = "agm-kv-list agm-kv-list--compact";
    const statusBadges = document.createElement("div");
    statusBadges.className = "agm-inline-badges";
    // A probe that could not answer carries probeFailed: the screen then says "unknown" instead of reading the
    // missing facts as "not installed" and "disabled", and the probe's reason never reaches it.
    if (autostart.probeFailed) {
      statusBadges.appendChild(badge(t("common.unknown"), { tone: "neutral", icon: "info-circle" }));
    } else {
      statusBadges.appendChild(
        autostart.installed
          ? badge(t("engine.autostartInstalled"), { tone: "success", icon: "check" })
          : badge(t("engine.autostartNotInstalled"), { tone: "neutral", icon: "x" })
      );
      if (autostart.enabled === true) {
        statusBadges.appendChild(badge(t("status.enabled"), { tone: "success", icon: "check" }));
      } else if (autostart.enabled === false) {
        statusBadges.appendChild(badge(t("status.disabled"), { tone: "neutral", icon: "x" }));
      } else if (autostart.installed) {
        statusBadges.appendChild(badge(t("common.unknown"), { tone: "neutral", icon: "info-circle" }));
      }
    }
    dl.appendChild(kvRow(t("projectDetail.colStatus"), statusBadges));
    if (autostart.mechanism) {
      const mechanismKey = AUTOSTART_MECHANISM_KEYS[autostart.mechanism];
      dl.appendChild(
        kvRow(t("engine.autostartMechanism"), mechanismKey ? t(mechanismKey) : autostart.mechanism)
      );
    }
    if (autostart.lastResult !== null) {
      const resultKey = TASK_RESULT_KEYS[autostart.lastResult];
      dl.appendChild(
        kvRow(
          t("engine.autostartLastResult"),
          resultKey ? t(resultKey) : t("engine.taskResult.other", { code: autostart.lastResult })
        )
      );
    }
    autoBox.appendChild(dl);
  } else {
    const note = document.createElement("p");
    note.className = "agm-api-detail";
    note.textContent = t("engine.autostartNotReported");
    autoBox.appendChild(note);
  }

  const autoActions = document.createElement("div");
  autoActions.className = "agm-autostart-actions";
  if (autostart && autostart.checking) {
    // Neither installing nor removing makes sense before the platform has answered.
  } else if (autostart && autostart.installed && !autostart.otherInstallation) {
    autoActions.appendChild(
      button(t("engine.actionAutostartUninstall"), {
        kind: "danger",
        iconName: "trash",
        onClick: () => {
          if (typeof onUninstallAutostart === "function") {
            onUninstallAutostart();
          }
        },
      })
    );
  } else {
    const shortcutLabel = document.createElement("label");
    shortcutLabel.className = "agm-checkbox-inline";
    shortcutLabel.htmlFor = "agm-autostart-shortcut-checkbox";

    const shortcutInput = document.createElement("input");
    shortcutInput.id = "agm-autostart-shortcut-checkbox";
    shortcutInput.type = "checkbox";
    shortcutInput.checked = Boolean(shortcutChecked);
    shortcutInput.addEventListener("change", () => {
      if (typeof onShortcutChange === "function") {
        onShortcutChange(shortcutInput.checked);
      }
    });

    const shortcutText = document.createElement("span");
    shortcutText.textContent = t("engine.autostartShortcutCheckbox");

    shortcutLabel.appendChild(shortcutInput);
    shortcutLabel.appendChild(shortcutText);
    autoActions.appendChild(shortcutLabel);

    autoActions.appendChild(
      button(t("engine.actionAutostartInstall"), {
        kind: "secondary",
        iconName: "download",
        onClick: () => {
          if (typeof onInstallAutostart === "function") {
            onInstallAutostart(shortcutInput.checked);
          }
        },
      })
    );
  }
  autoBox.appendChild(autoActions);

  cardChildren.push(autoBox);

  const controlRow = document.createElement("div");
  controlRow.className = "agm-engine-control-actions";
  controlRow.setAttribute("role", "group");
  controlRow.setAttribute("aria-label", t("engine.controlActionsLabel"));
  controlRow.appendChild(
    button(t("engine.actionRestart"), {
      kind: "secondary",
      iconName: "refresh",
      onClick: () => {
        if (typeof onRestart === "function") {
          onRestart();
        }
      },
    })
  );
  controlRow.appendChild(
    button(t("engine.actionStop"), {
      kind: "danger",
      iconName: "square",
      onClick: () => {
        if (typeof onStop === "function") {
          onStop();
        }
      },
    })
  );
  cardChildren.push(controlRow);

  // The API token: rotating it writes a new one to the file the confirmation names, and the GUI never shows it.
  const tokenBox = document.createElement("div");
  tokenBox.className = "agm-engine-token-block";
  const tokenHeading = document.createElement("h3");
  tokenHeading.textContent = t("engine.tokenBlockHeading");
  tokenBox.appendChild(tokenHeading);
  const tokenDesc = document.createElement("p");
  tokenDesc.className = "agm-section-meta";
  tokenDesc.textContent = t("engine.tokenBlockDesc");
  tokenBox.appendChild(tokenDesc);
  const tokenActions = document.createElement("div");
  tokenActions.className = "agm-engine-token-actions";
  tokenActions.appendChild(
    button(t("engine.actionRotateToken"), {
      kind: "secondary",
      iconName: "lock",
      onClick: () => {
        if (typeof onRotateToken === "function") {
          onRotateToken();
        }
      },
    })
  );
  tokenBox.appendChild(tokenActions);
  cardChildren.push(tokenBox);

  section.appendChild(card(cardChildren, { className: "agm-engine-card", tag: "div" }));
  return section;
}

function renderToolsSection(
  toolsModel,
  { failed = false, onRetry, onPullTool, onPullAllMissing } = {}
) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("engine.toolsHeading");
  head.appendChild(heading);
  if (!toolsModel) {
    // The container runtime has not answered yet: the rest of the screen does not wait for it.
    section.appendChild(head);
    section.appendChild(
      failed
        ? errorBanner(t("engine.toolsErrorTitle"), t("engine.toolsErrorBody"), onRetry)
        : skeleton({ rows: 4, label: t("engine.toolsLoading") })
    );
    return section;
  }
  if (hasMissingToolsOrAssets(toolsModel)) {
    head.appendChild(
      button(t("engine.actionPullAllMissing"), {
        kind: "primary",
        iconName: "download",
        onClick: () => {
          if (typeof onPullAllMissing === "function") {
            onPullAllMissing();
          }
        },
      })
    );
  }
  section.appendChild(head);

  const runtime = toolsModel.runtime;
  const rtBar = document.createElement("div");
  rtBar.className = "agm-engine-summary";

  const rtLeft = document.createElement("div");
  rtLeft.className = "agm-engine-status-group";
  const rtLabel = document.createElement("span");
  rtLabel.className = "agm-engine-fact-label";
  rtLabel.textContent = t("engine.runtimeLabel");
  rtLeft.appendChild(rtLabel);
  rtLeft.appendChild(
    runtime.available
      ? badge(t("engine.runtimeAvailable"), { tone: "success", icon: "check" })
      : badge(t("engine.runtimeUnavailable"), { tone: "warning", icon: "alert-triangle" })
  );

  const rtFacts = document.createElement("div");
  rtFacts.className = "agm-engine-facts";
  if (runtime.command.length > 0) {
    rtFacts.appendChild(factChip(t("engine.runtimeCommand"), runtime.command.join(" "), true));
  }
  if (runtime.serverVersion) {
    rtFacts.appendChild(factChip(t("overview.engineVersion"), runtime.serverVersion, true));
  }

  rtBar.appendChild(rtLeft);
  rtBar.appendChild(rtFacts);
  section.appendChild(card(rtBar, { tag: "div" }));

  if (toolsModel.tools.length === 0) {
    section.appendChild(
      empty(t("engine.toolsEmptyTitle"), t("engine.toolsEmptyBody"), null, { iconName: "server" })
    );
    return section;
  }

  const columns = [
    {
      key: "name",
      label: t("engine.colTool"),
      sortable: true,
      render: (row) => {
        const stack = document.createElement("div");
        stack.className = "agm-cell-stack";
        const nameSpan = document.createElement("span");
        nameSpan.className = "agm-mono agm-engine-fact-value";
        nameSpan.textContent = row.name;
        stack.appendChild(nameSpan);
        if (row.optional || row.containerOnly) {
          const flags = document.createElement("div");
          flags.className = "agm-inline-badges";
          if (row.optional) {
            flags.appendChild(badge(t("engine.flagOptional"), { tone: "neutral", icon: "info-circle" }));
          }
          if (row.containerOnly) {
            flags.appendChild(badge(t("engine.flagContainerOnly"), { tone: "info", icon: "lock" }));
          }
          stack.appendChild(flags);
        }
        return stack;
      },
    },
    {
      key: "mode",
      label: t("engine.colMode"),
      sortable: true,
      render: (row) => toolModeBadge(row.mode),
    },
    {
      key: "imagePresent",
      label: t("engine.colImageStatus"),
      sortable: true,
      sortValue: (row) => (row.imagePresent === true ? 0 : row.imagePresent === false ? 1 : 2),
      render: (row) => imagePresenceBadge(row.imagePresent),
    },
    {
      key: "holder",
      label: t("engine.colHolder"),
      sortable: true,
      render: (row) => holderBadge(row.holder),
    },
    {
      key: "version",
      label: t("overview.engineVersion"),
      mono: true,
      sortable: true,
      render: (row) => {
        const stack = document.createElement("div");
        stack.className = "agm-cell-stack";
        const effective = document.createElement("span");
        effective.className = "agm-mono";
        effective.textContent = row.version || "—";
        stack.appendChild(effective);
        if (row.pinnedVersion && row.pinnedVersion !== row.version) {
          const pinned = document.createElement("span");
          pinned.className = "agm-list-meta agm-mono";
          pinned.textContent = t("engine.pinnedVersion", { version: row.pinnedVersion });
          stack.appendChild(pinned);
        }
        return stack;
      },
    },
    {
      key: "image",
      label: t("engine.colImagePin"),
      mono: true,
      title: (row) => row.image || "",
      render: (row) => {
        const span = document.createElement("span");
        span.className = "agm-mono";
        span.textContent = formatShortImagePin(row.image) || "—";
        if (row.image) {
          span.title = row.image;
        }
        return span;
      },
    },
    {
      key: "reason",
      label: t("common.detail"),
      wrap: true,
      render: (row) => row.reason || "—",
    },
    {
      key: "actions",
      label: t("settings.colActions"),
      render: (row) => {
        const hasMissingAssets =
          Array.isArray(row.assets) && row.assets.some((asset) => asset && !asset.present);
        if (row.imagePresent !== false && !hasMissingAssets) {
          return "—";
        }
        return button(t("engine.actionPullItem"), {
          kind: "secondary",
          iconName: "download",
          onClick: () => {
            if (typeof onPullTool === "function") {
              onPullTool(row);
            }
          },
        });
      },
    },
  ];

  section.appendChild(
    table(columns, toolsModel.tools, {
      ariaLabel: t("engine.toolsHeading"),
      caption: t("engine.toolsHeading"),
      stickyHeader: true,
    })
  );

  return section;
}

function renderAssetsSection(toolsModel, { onPullAsset } = {}) {
  if (!toolsModel.assets || toolsModel.assets.length === 0) {
    return null;
  }

  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("engine.assetsHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const columns = [
    { key: "toolName", label: t("engine.colTool"), mono: true, sortable: true },
    {
      key: "name",
      label: t("engine.colAsset"),
      mono: true,
      sortable: true,
      render: (row) => `${row.name} ${row.version}`.trim(),
    },
    { key: "kind", label: t("jobs.colKind"), mono: true, sortable: true },
    {
      key: "platform",
      label: t("engine.colPlatform"),
      mono: true,
      render: (row) => row.platform || "—",
    },
    {
      key: "present",
      label: t("projectDetail.colStatus"),
      sortable: true,
      sortValue: (row) => (row.present ? 0 : 1),
      render: (row) =>
        row.present
          ? badge(t("engine.statusVerified"), { tone: "success", icon: "check" })
          : badge(t("engine.statusMissing"), { tone: "warning", icon: "alert-triangle" }),
    },
    {
      key: "sha256",
      label: t("engine.colSha256"),
      mono: true,
      title: (row) => row.sha256 || "",
      render: (row) => {
        const span = document.createElement("span");
        span.className = "agm-mono";
        span.textContent = formatShortDigest(row.sha256) || "—";
        if (row.sha256) {
          span.title = row.sha256;
        }
        return span;
      },
    },
    {
      key: "reason",
      label: t("common.detail"),
      wrap: true,
      render: (row) => row.reason || "—",
    },
    {
      key: "actions",
      label: t("settings.colActions"),
      render: (row) => {
        if (row.present) {
          return "—";
        }
        return button(t("engine.actionPullItem"), {
          kind: "secondary",
          iconName: "download",
          onClick: () => {
            if (typeof onPullAsset === "function") {
              onPullAsset(row);
            }
          },
        });
      },
    },
  ];

  section.appendChild(
    table(columns, toolsModel.assets, {
      ariaLabel: t("engine.assetsHeading"),
      caption: t("engine.assetsHeading"),
      stickyHeader: false,
    })
  );

  return section;
}

const RESULT_HELPERS = { translate: t, hasTranslation, formatNumber };

function formatMaintenanceCounts(counts) {
  return formatResultFields(counts, RESULT_HELPERS) || "—";
}

function summarizeOperationResult(response) {
  const nextStep = extractDecisionNextStep(response);
  if (nextStep) {
    return nextStep;
  }
  const result =
    response && response.result && typeof response.result === "object" ? response.result : null;
  return formatResultFields(result, RESULT_HELPERS);
}

function renderMaintenanceActionsSection({
  onBackup,
  onIntegrityCheck,
  onPruneDryRun,
  onPruneApply,
  onNotifyTest,
  onRunAllSchedules,
  onRecover,
  onVerifyBackup,
  pruneDryRunResult,
  onDismissPruneDryRun,
  lastActionNote,
  onDismissLastActionNote,
}) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("engine.maintenanceCardHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const desc = document.createElement("p");
  desc.className = "agm-section-meta";
  desc.textContent = t("engine.maintenanceCardDesc");

  const btnRow = document.createElement("div");
  btnRow.className = "agm-maintenance-actions";
  btnRow.setAttribute("role", "group");
  btnRow.setAttribute("aria-label", t("engine.maintenanceCardHeading"));

  btnRow.appendChild(
    button(t("engine.actionBackup"), {
      kind: "secondary",
      iconName: "download",
      onClick: onBackup,
    })
  );
  btnRow.appendChild(
    button(t("engine.actionIntegrityCheck"), {
      kind: "secondary",
      iconName: "list-check",
      onClick: onIntegrityCheck,
    })
  );
  btnRow.appendChild(
    button(t("engine.actionPrune"), {
      kind: "secondary",
      iconName: "trash",
      onClick: onPruneDryRun,
    })
  );
  btnRow.appendChild(
    button(t("engine.actionNotifyTest"), {
      kind: "secondary",
      iconName: "bell",
      onClick: onNotifyTest,
    })
  );
  btnRow.appendChild(
    button(t("engine.actionRunAllSchedules"), {
      kind: "secondary",
      iconName: "refresh",
      onClick: onRunAllSchedules,
    })
  );
  btnRow.appendChild(
    button(t("engine.actionRecover"), {
      kind: "secondary",
      iconName: "list-check",
      onClick: onRecover,
    })
  );
  btnRow.appendChild(
    button(t("engine.actionVerifyBackup"), {
      kind: "secondary",
      iconName: "check",
      onClick: onVerifyBackup,
    })
  );

  const cardChildren = [desc, btnRow];

  if (pruneDryRunResult) {
    const callout = document.createElement("div");
    callout.className = "agm-banner agm-banner--warning agm-maintenance-callout";
    callout.setAttribute("role", "status");
    callout.setAttribute("aria-live", "polite");
    callout.appendChild(icon("info-circle", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("engine.pruneDryRunDoneTitle");
    content.appendChild(title);

    const summary = document.createElement("div");
    summary.className = "agm-next-step-text";
    summary.textContent = pruneDryRunResult.summary || t("engine.pruneDryRunDoneBody");
    content.appendChild(summary);

    const calloutActions = document.createElement("div");
    calloutActions.className = "agm-maintenance-callout-actions";
    calloutActions.appendChild(
      button(t("engine.actionPruneApply"), {
        kind: "primary",
        iconName: "trash",
        onClick: onPruneApply,
      })
    );
    calloutActions.appendChild(
      button(t("common.close"), {
        kind: "ghost",
        onClick: onDismissPruneDryRun,
      })
    );
    content.appendChild(calloutActions);
    callout.appendChild(content);
    cardChildren.push(callout);
  }

  if (lastActionNote) {
    const callout = document.createElement("div");
    callout.className = "agm-banner agm-banner--success agm-next-step-callout";
    callout.setAttribute("role", "status");
    callout.setAttribute("aria-live", "polite");
    callout.appendChild(icon("check", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = lastActionNote.title;
    content.appendChild(title);
    if (lastActionNote.summary) {
      const text = document.createElement("div");
      text.className = "agm-next-step-text";
      text.textContent = lastActionNote.summary;
      content.appendChild(text);
    }
    callout.appendChild(content);

    callout.appendChild(
      button(t("common.close"), {
        kind: "ghost",
        iconName: "x",
        iconOnly: true,
        ariaLabel: t("common.close"),
        title: t("common.close"),
        onClick: onDismissLastActionNote,
      })
    );
    cardChildren.push(callout);
  }

  section.appendChild(card(cardChildren, { className: "agm-maintenance-card", tag: "div" }));
  return section;
}

function renderMaintenanceSection(maintenanceRuns) {
  if (!Array.isArray(maintenanceRuns)) {
    return null;
  }

  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("engine.maintenanceHeading");
  head.appendChild(heading);
  section.appendChild(head);

  if (maintenanceRuns.length === 0) {
    section.appendChild(
      empty(t("engine.maintenanceEmptyTitle"), t("engine.maintenanceEmptyBody"), null, {
        iconName: "refresh",
      })
    );
    return section;
  }

  const columns = [
    {
      key: "jobId",
      label: t("jobs.colJobId"),
      mono: true,
      render: (row) => {
        if (!row.jobId) {
          return "—";
        }
        const link = document.createElement("a");
        link.className = "agm-table-link agm-mono";
        link.textContent = row.jobId;
        bindRouteLink(link, `/ui/jobs/${encodeURIComponent(row.jobId)}`);
        return link;
      },
    },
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
    {
      key: "counts",
      label: t("engine.colCounts"),
      wrap: true,
      render: (row) => formatMaintenanceCounts(row.counts),
    },
  ];

  section.appendChild(
    table(columns, maintenanceRuns, {
      ariaLabel: t("engine.maintenanceHeading"),
      caption: t("engine.maintenanceHeading"),
      stickyHeader: false,
    })
  );
  return section;
}

/**
 * Mount the Engine and tools screen.
 *
 * @param {{
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   onStatusUpdate?: (statusDoc: any) => void,
 *   onEngineRestarting?: () => void,
 *   onEngineStopped?: () => void,
 *   eventBus?: any,
 * }} context
 */
export function renderEngine(context) {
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
  let toolsController = null;
  let toolsReadAt = 0;
  let toolsFailed = false;
  let toolsModelRead = null;
  let recheckTimer = 0;
  let activeDecisionDialog = null;
  let state = null;
  let pruneDryRunResult = null;
  let lastActionNote = null;
  let shortcutChecked = false;

  function openMaintenanceOperation(family, payload, { onAfterCommit } = {}) {
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family,
      payload,
      onCommitted: (response) => {
        if (destroyed) {
          return;
        }
        if (typeof onAfterCommit === "function") {
          onAfterCommit(response);
        }
        renderView();
        load({ userTriggered: false });
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openEngineControlOperation(family, payload, onCommittedTransition) {
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family,
      payload,
      onCommitted: () => {
        if (destroyed) {
          return;
        }
        if (typeof onCommittedTransition === "function") {
          onCommittedTransition();
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function renderView() {
    if (!state) {
      return;
    }
    const sections = [
      renderEngineStatusSection(state.engineStatus, {
        onRestart: () =>
          openEngineControlOperation(
            DECISION_FAMILIES.ENGINE_RESTART,
            buildEngineRestartPayload(),
            context.onEngineRestarting
          ),
        onStop: () =>
          openEngineControlOperation(
            DECISION_FAMILIES.ENGINE_STOP,
            buildEngineStopPayload(),
            context.onEngineStopped
          ),
        onRotateToken: () =>
          openMaintenanceOperation(
            DECISION_FAMILIES.ENGINE_ROTATE_TOKEN,
            buildEngineRotateTokenPayload(),
            {
              onAfterCommit: () => {
                // The new token is never part of an answer, so the note is fixed and names no value.
                lastActionNote = {
                  title: t("decisions.family.engineRotateToken"),
                  summary: t("engine.tokenRotatedNote"),
                };
              },
            }
          ),
        shortcutChecked,
        onShortcutChange: (checked) => {
          shortcutChecked = Boolean(checked);
        },
        onInstallAutostart: (shortcut) =>
          openMaintenanceOperation(
            DECISION_FAMILIES.ENGINE_INSTALL,
            buildEngineInstallPayload({ shortcut: Boolean(shortcut) }),
            {
              onAfterCommit: (response) => {
                lastActionNote = {
                  title: t("decisions.family.engineInstall"),
                  summary: summarizeOperationResult(response),
                };
              },
            }
          ),
        onUninstallAutostart: () =>
          openEngineControlOperation(
            DECISION_FAMILIES.ENGINE_UNINSTALL,
            buildEngineUninstallPayload(),
            context.onEngineStopped
          ),
      }),
      renderMaintenanceActionsSection({
        onBackup: () =>
          openMaintenanceOperation(
            DECISION_FAMILIES.MAINTENANCE_BACKUP,
            buildMaintenanceBackupPayload(),
            {
              onAfterCommit: (response) => {
                lastActionNote = {
                  title: t("decisions.family.maintenanceBackup"),
                  summary: summarizeOperationResult(response),
                };
              },
            }
          ),
        onIntegrityCheck: () =>
          openMaintenanceOperation(
            DECISION_FAMILIES.MAINTENANCE_INTEGRITY_CHECK,
            buildMaintenanceIntegrityCheckPayload(),
            {
              onAfterCommit: (response) => {
                lastActionNote = {
                  title: t("decisions.family.maintenanceIntegrityCheck"),
                  summary: summarizeOperationResult(response),
                };
              },
            }
          ),
        onPruneDryRun: () =>
          openMaintenanceOperation(
            DECISION_FAMILIES.MAINTENANCE_PRUNE,
            buildMaintenancePrunePayload(true),
            {
              onAfterCommit: (response) => {
                pruneDryRunResult = {
                  summary: summarizeOperationResult(response),
                };
              },
            }
          ),
        onPruneApply: () =>
          openMaintenanceOperation(
            DECISION_FAMILIES.MAINTENANCE_PRUNE,
            buildMaintenancePrunePayload(false),
            {
              onAfterCommit: (response) => {
                pruneDryRunResult = null;
                lastActionNote = {
                  title: t("decisions.titleMaintenancePruneApply"),
                  summary: summarizeOperationResult(response),
                };
              },
            }
          ),
        onNotifyTest: () =>
          openMaintenanceOperation(DECISION_FAMILIES.NOTIFY_TEST, buildNotifyTestPayload(), {
            onAfterCommit: (response) => {
              lastActionNote = {
                title: t("decisions.family.notifyTest"),
                summary: summarizeOperationResult(response),
              };
            },
          }),
        onRunAllSchedules: () =>
          openMaintenanceOperation(
            DECISION_FAMILIES.SCHEDULE_RUN_ALL,
            buildScheduleRunAllPayload(),
            {
              onAfterCommit: (response) => {
                lastActionNote = {
                  title: t("decisions.family.scheduleRunAll"),
                  summary: summarizeOperationResult(response),
                };
              },
            }
          ),
        onRecover: () =>
          openMaintenanceOperation(
            DECISION_FAMILIES.MAINTENANCE_RECOVER,
            buildMaintenanceRecoverPayload(),
            {
              onAfterCommit: (response) => {
                lastActionNote = {
                  title: t("decisions.family.maintenanceRecover"),
                  summary: summarizeOperationResult(response),
                };
              },
            }
          ),
        onVerifyBackup: () =>
          openMaintenanceOperation(
            DECISION_FAMILIES.MAINTENANCE_VERIFY_BACKUP,
            buildMaintenanceVerifyBackupPayload(),
            {
              onAfterCommit: (response) => {
                lastActionNote = {
                  title: t("decisions.family.maintenanceVerifyBackup"),
                  summary: summarizeOperationResult(response),
                };
              },
            }
          ),
        pruneDryRunResult,
        onDismissPruneDryRun: () => {
          pruneDryRunResult = null;
          renderView();
        },
        lastActionNote,
        onDismissLastActionNote: () => {
          lastActionNote = null;
          renderView();
        },
      }),
      renderToolsSection(state.toolsModel, {
        failed: toolsFailed,
        onRetry: () => loadTools({ force: true }),
        onPullTool: (row) => {
          const hasMissingAssets =
            Array.isArray(row.assets) && row.assets.some((asset) => asset && !asset.present);
          openMaintenanceOperation(
            DECISION_FAMILIES.TOOLS_PULL,
            buildToolsPullPayload({
              tools: [row.name],
              assets: hasMissingAssets ? true : undefined,
            }),
            {
              onAfterCommit: (response) => {
                const jobId = extractDecisionJobId(response);
                lastActionNote = {
                  title: t("decisions.family.toolsPull"),
                  summary:
                    summarizeOperationResult(response) ||
                    (jobId ? t("engine.pullQueuedJob", { jobId }) : ""),
                };
              },
            }
          );
        },
        onPullAllMissing: () => {
          const missingTools = collectMissingToolNames(state.toolsModel);
          const missingAssets = collectMissingAssets(state.toolsModel);
          openMaintenanceOperation(
            DECISION_FAMILIES.TOOLS_PULL,
            buildToolsPullPayload({
              tools: missingTools.length > 0 ? missingTools : null,
              assets: missingAssets.length > 0 ? true : undefined,
            }),
            {
              onAfterCommit: (response) => {
                const jobId = extractDecisionJobId(response);
                lastActionNote = {
                  title: t("decisions.family.toolsPull"),
                  summary:
                    summarizeOperationResult(response) ||
                    (jobId ? t("engine.pullQueuedJob", { jobId }) : ""),
                };
              },
            }
          );
        },
      }),
    ];
    const assetsSec = state.toolsModel && renderAssetsSection(state.toolsModel, {
      onPullAsset: (row) => {
        openMaintenanceOperation(
          DECISION_FAMILIES.TOOLS_PULL,
          buildToolsPullPayload({
            tools: row.toolName ? [row.toolName] : null,
            assets: true,
          }),
          {
            onAfterCommit: (response) => {
              const jobId = extractDecisionJobId(response);
              lastActionNote = {
                title: t("decisions.family.toolsPull"),
                summary:
                  summarizeOperationResult(response) ||
                  (jobId ? t("engine.pullQueuedJob", { jobId }) : ""),
              };
            },
          }
        );
      },
    });
    if (assetsSec) {
      sections.push(assetsSec);
    }
    const maintSec = renderMaintenanceSection(state.engineStatus.maintenanceRuns);
    if (maintSec) {
      sections.push(maintSec);
    }
    container.replaceChildren(...sections);
  }

  function renderError() {
    const banner = errorBanner(
      t("engine.loadErrorTitle"),
      t("engine.loadErrorBody"),
      () => load({ userTriggered: true })
    );
    if (state) {
      renderView();
      container.prepend(banner);
    } else {
      container.replaceChildren(banner);
    }
  }

  // The tools are asked apart from the Engine's state: the container runtime can take seconds to answer, so the rest of
  // the screen does not wait for it, and a refresh that comes while it is asked, or soon after, leaves it alone.
  async function loadTools({ force = false } = {}) {
    const fresh = toolsController !== null || Date.now() - toolsReadAt < TOOLS_REFRESH_MS;
    if (destroyed || (fresh && !force)) {
      return;
    }
    if (toolsController) {
      toolsController.abort();
    }
    const controller = new AbortController();
    toolsController = controller;
    try {
      const toolsRaw = await getTools({ signal: controller.signal });
      if (destroyed || toolsController !== controller) {
        return;
      }
      toolsModelRead = mapToolsDocument(toolsRaw);
      toolsFailed = false;
    } catch (error) {
      if (destroyed || toolsController !== controller || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      toolsFailed = true;
    }
    toolsController = null;
    toolsReadAt = Date.now();
    if (state) {
      state = { ...state, toolsModel: toolsModelRead };
      renderView();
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
      loadTools({ force: userTriggered });
      const statusRaw = await getStatus({ signal: controller.signal });

      if (destroyed || activeController !== controller) {
        return;
      }

      if (typeof context.onStatusUpdate === "function") {
        context.onStatusUpdate(statusRaw);
      }

      state = {
        engineStatus: mapEnginePageStatus(statusRaw),
        toolsModel: toolsModelRead,
      };
      window.clearTimeout(recheckTimer);
      if (state.engineStatus.autostart && state.engineStatus.autostart.checking) {
        recheckTimer = window.setTimeout(() => load({ userTriggered: false }), RECHECK_MS);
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

  container.replaceChildren(skeleton({ metrics: 3, rows: 6, label: t("engine.loading") }));
  load({ userTriggered: false });

  const live = createLiveRefresh((reason) => load({ reason }), {
    eventBus: context.eventBus,
    eventTypes: ["job"],
  });
  // A finished download is what changes the tools: it is shown at once, not at the next slow read.
  const unsubPulls = context.eventBus
    ? context.eventBus.subscribe((frame) => {
        const row = frame && frame.event === "job" ? frame.data : null;
        if (row && row.kind === "tools_pull" && row.state === "SUCCEEDED") {
          loadTools({ force: true });
        }
      })
    : null;

  return {
    element: container,
    refresh() {
      return load({ userTriggered: false });
    },
    destroy() {
      destroyed = true;
      live.destroy();
      window.clearTimeout(recheckTimer);
      if (unsubPulls) {
        unsubPulls();
      }
      if (toolsController) {
        toolsController.abort();
        toolsController = null;
      }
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
