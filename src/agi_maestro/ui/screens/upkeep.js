/**
 * Upkeep screen (/ui/upkeep) (ADR 0025, docs/gui-design.md).
 *
 * Displays:
 * - Automatic upkeep switch (`config.set` for `upkeep.enabled`), 7-day counts, and last check
 * - Program version & update card (current, available, mode, check/install buttons, blockers, last result)
 * - "Needs you" card with alerts whose remedy belongs to upkeep
 * - Learned settings card (readable label, value/default with units, reason, Reset)
 * - Latest advisor review card when present
 * - Journal of upkeep actions (icon by kind, localized sentence, when, decided by, before -> after, result, Undo)
 */

import { ApiError, getUpkeep } from "../api.js";
import { renderAlertList } from "../components/alert-list.js";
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
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import {
  formatDateTime,
  formatNumber,
  formatRelativeTime,
  formatTime,
  hasTranslation,
  t,
} from "../i18n.js";
import {
  DECISION_FAMILIES,
  buildConfigResetPayload,
  buildConfigSetPayload,
  buildUpdateCheckPayload,
  buildUpdateInstallPayload,
  buildUpkeepRunPayload,
  buildUpkeepUndoPayload,
} from "../models/decisions.js";
import {
  UPDATE_MODES,
  actionRowIcon,
  actionKindLabelKey,
  actionStatusMeta,
  decidedByLabelKey,
  formatActionBeforeAfter,
  formatSettingValueWithUnit,
  formatShortCommit,
  formatUpkeepActionSentence,
  learnedReason,
  showsBeforeAfter,
  mapUpkeepDocument,
  resolveSettingLabel,
  selectUpkeepAlerts,
  updateLastResultMeta,
  updateModeLabelKey,
  updateSourceLabelKey,
  updateStatusMeta,
} from "../models/upkeep.js";
import { navigate } from "../router.js";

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

async function copyCommandText(command) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(command);
      toast(t("upkeep.commandCopied"), { tone: "success", duration: 2500 });
      return;
    }
  } catch {
    // Fall through to failure toast.
  }
  toast(t("upkeep.commandCopyFailed"), { tone: "danger" });
}

function buildInfoBanner({ tone, iconName, titleText, bodyText }) {
  const banner = document.createElement("div");
  banner.className = `agm-banner agm-banner--${tone}`;
  banner.setAttribute("role", tone === "danger" ? "alert" : "status");
  banner.appendChild(icon(iconName, { size: 16 }));

  const content = document.createElement("div");
  content.className = "agm-banner-content";
  const title = document.createElement("div");
  title.className = "agm-banner-title";
  title.textContent = titleText;
  content.appendChild(title);

  if (bodyText) {
    const body = document.createElement("div");
    body.textContent = bodyText;
    content.appendChild(body);
  }
  banner.appendChild(content);
  return banner;
}

function renderSummarySection(model, { onToggleEnabled }) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const toggleId = "agm-upkeep-enabled-switch";
  const switchWrap = document.createElement("div");
  switchWrap.className = "agm-toggle-field agm-toggle-field--inline agm-upkeep-switch";

  const info = document.createElement("div");
  info.className = "agm-toggle-info";
  const label = document.createElement("label");
  label.className = "agm-field-label";
  label.htmlFor = toggleId;
  label.textContent = t("upkeep.switchLabel");
  info.appendChild(label);

  const help = document.createElement("div");
  help.className = "agm-field-help";
  help.textContent = t("upkeep.switchHelp");
  info.appendChild(help);

  const controlWrap = document.createElement("label");
  controlWrap.className = "agm-toggle";
  controlWrap.htmlFor = toggleId;

  const input = document.createElement("input");
  input.id = toggleId;
  input.type = "checkbox";
  input.className = "agm-toggle-input";
  input.setAttribute("role", "switch");
  input.checked = Boolean(model.enabled);

  const track = document.createElement("span");
  track.className = "agm-toggle-track";
  track.setAttribute("aria-hidden", "true");
  const thumb = document.createElement("span");
  thumb.className = "agm-toggle-thumb";
  track.appendChild(thumb);

  const stateText = document.createElement("span");
  stateText.className = "agm-toggle-state";
  stateText.textContent = model.enabled ? t("upkeep.switchOn") : t("upkeep.switchOff");

  input.addEventListener("change", () => {
    const requested = input.checked;
    // Revert visual state until the decision dialog is confirmed and committed.
    input.checked = Boolean(model.enabled);
    stateText.textContent = model.enabled ? t("upkeep.switchOn") : t("upkeep.switchOff");
    if (typeof onToggleEnabled === "function") {
      onToggleEnabled(requested);
    }
  });

  controlWrap.appendChild(input);
  controlWrap.appendChild(track);
  controlWrap.appendChild(stateText);
  switchWrap.appendChild(info);
  switchWrap.appendChild(controlWrap);

  const lastCheckValue = model.lastCheck
    ? formatRelativeTime(model.lastCheck)
    : t("upkeep.lastCheckNever");

  const metrics = metricRow([
    metric(t("upkeep.metricActions7d"), formatNumber(model.counts.last7Days)),
    metric(t("upkeep.metricFailed7d"), formatNumber(model.counts.failedLast7Days), {
      tone: model.counts.failedLast7Days > 0 ? "danger" : "neutral",
    }),
    metric(t("upkeep.metricLearned"), formatNumber(model.learned.length)),
    metric(t("upkeep.lastCheckLabel"), lastCheckValue),
  ]);

  const cardChildren = [switchWrap, metrics];

  if (!model.enabled) {
    cardChildren.push(
      buildInfoBanner({
        tone: "warning",
        iconName: "alert-circle",
        titleText: t("upkeep.disabledBannerTitle"),
        bodyText: t("upkeep.disabledBannerBody"),
      })
    );
  }

  section.appendChild(card(cardChildren, { className: "agm-upkeep-summary-card", tag: "div" }));
  return section;
}

function renderUpdateSection(
  update,
  { updateRunning, selectedMode, onModeSelectChange, onSaveMode, onCheckUpdate, onInstallUpdate }
) {
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-upkeep-update-heading");

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.id = "agm-upkeep-update-heading";
  heading.textContent = t("upkeep.updateHeading");
  head.appendChild(heading);

  const statusMeta = updateStatusMeta(update.status);
  head.appendChild(badge(t(statusMeta.labelKey), { tone: statusMeta.tone, icon: statusMeta.icon }));
  section.appendChild(head);

  const cardChildren = [];

  if (updateRunning) {
    cardChildren.push(
      buildInfoBanner({
        tone: "accent",
        iconName: "refresh",
        titleText: t("upkeep.updateRunningTitle"),
        bodyText: t("upkeep.updateRunningBody"),
      })
    );
  }

  if (
    !updateRunning &&
    update.lastResult &&
    (update.lastResult.status === "FAILED" || update.lastResult.status === "ROLLED_BACK")
  ) {
    cardChildren.push(
      buildInfoBanner({
        tone: update.lastResult.status === "FAILED" ? "danger" : "warning",
        iconName: "alert-triangle",
        titleText: t("upkeep.updateFailedBannerTitle"),
        bodyText: t("upkeep.updateFailedBannerBody"),
      })
    );
  }

  const dl = document.createElement("dl");
  dl.className = "agm-kv-list agm-kv-list--compact";

  const currentParts = [];
  if (update.current.version) {
    currentParts.push(update.current.version);
  }
  if (update.current.commit) {
    currentParts.push(`(${formatShortCommit(update.current.commit)})`);
  }
  dl.appendChild(
    kvRow(
      t("upkeep.updateCurrentLabel"),
      currentParts.length > 0 ? currentParts.join(" ") : t("common.unknown"),
      true
    )
  );
  dl.appendChild(kvRow(t("upkeep.updateSourceLabel"), t(updateSourceLabelKey(update.current.source))));

  if (update.available) {
    const availParts = [];
    if (update.available.version) {
      availParts.push(update.available.version);
    } else if (update.available.tag) {
      availParts.push(update.available.tag);
    }
    if (update.available.commit) {
      availParts.push(`(${formatShortCommit(update.available.commit)})`);
    }
    dl.appendChild(
      kvRow(
        t("upkeep.updateAvailableLabel"),
        availParts.length > 0 ? availParts.join(" ") : t("common.unknown"),
        true
      )
    );
  }

  if (update.checkedAt) {
    const checkedNode = document.createElement("span");
    checkedNode.textContent = formatRelativeTime(update.checkedAt);
    const exact = formatDateTime(update.checkedAt);
    if (exact) {
      checkedNode.title = exact;
    }
    dl.appendChild(kvRow(t("upkeep.updateCheckedAtLabel"), checkedNode));
  }

  cardChildren.push(dl);

  if (update.reason) {
    // A check that found no answer says why; the badge alone leaves the reader guessing.
    const reasonLine = document.createElement("p");
    reasonLine.className = "agm-api-detail";
    reasonLine.textContent = update.reason;
    cardChildren.push(reasonLine);
  }

  // Update mode selector (notify / auto / off) -> config.set update.mode
  const modeRow = document.createElement("div");
  modeRow.className = "agm-upkeep-mode-row";

  const modeField = document.createElement("div");
  modeField.className = "agm-upkeep-mode-field";
  const modeLabel = document.createElement("label");
  modeLabel.className = "agm-field-label";
  modeLabel.htmlFor = "agm-upkeep-update-mode";
  modeLabel.textContent = t("upkeep.updateModeLabel");
  modeField.appendChild(modeLabel);

  const modeSelect = document.createElement("select");
  modeSelect.id = "agm-upkeep-update-mode";
  modeSelect.className = "agm-input agm-select";
  for (const modeValue of UPDATE_MODES) {
    const opt = document.createElement("option");
    opt.value = modeValue;
    opt.textContent = t(updateModeLabelKey(modeValue));
    if (modeValue === selectedMode) {
      opt.selected = true;
    }
    modeSelect.appendChild(opt);
  }
  modeSelect.addEventListener("change", () => {
    if (typeof onModeSelectChange === "function") {
      onModeSelectChange(modeSelect.value);
    }
  });
  modeField.appendChild(modeSelect);

  const modeHelp = document.createElement("div");
  modeHelp.className = "agm-field-help";
  modeHelp.textContent = t("upkeep.updateModeHelp");
  modeField.appendChild(modeHelp);

  modeRow.appendChild(modeField);

  if (selectedMode !== update.mode) {
    modeRow.appendChild(
      button(t("upkeep.updateModeSave"), {
        kind: "secondary",
        iconName: "check",
        onClick: () => {
          if (typeof onSaveMode === "function") {
            onSaveMode(selectedMode);
          }
        },
      })
    );
  }
  cardChildren.push(modeRow);

  // Actions: Check now + Install update (when available or blocked)
  const actionsRow = document.createElement("div");
  actionsRow.className = "agm-upkeep-update-actions";

  actionsRow.appendChild(
    button(t("upkeep.actionCheckUpdate"), {
      kind: "secondary",
      iconName: "refresh",
      disabled: Boolean(updateRunning),
      onClick: () => {
        if (typeof onCheckUpdate === "function") {
          onCheckUpdate();
        }
      },
    })
  );

  const hasAvailable = Boolean(update.available) || update.status === "AVAILABLE" || update.status === "BLOCKED";
  if (hasAvailable) {
    const installDisabled = Boolean(updateRunning) || !update.canInstall;
    actionsRow.appendChild(
      button(t("upkeep.actionInstallUpdate"), {
        kind: "primary",
        iconName: "download",
        disabled: installDisabled,
        onClick: () => {
          if (typeof onInstallUpdate === "function") {
            onInstallUpdate();
          }
        },
      })
    );
    if (!update.canInstall && !updateRunning) {
      const reasonSpan = document.createElement("span");
      reasonSpan.className = "agm-field-help";
      reasonSpan.textContent = t("upkeep.installDisabledBlocked");
      actionsRow.appendChild(reasonSpan);
    }
  }
  cardChildren.push(actionsRow);

  // Blockers list
  if (update.blockers.length > 0) {
    const blockersBox = document.createElement("div");
    blockersBox.className = "agm-upkeep-blockers";
    const blockersHeading = document.createElement("h3");
    blockersHeading.className = "agm-upkeep-subhead";
    blockersHeading.textContent = t("upkeep.updateBlockersHeading");
    blockersBox.appendChild(blockersHeading);

    const ul = document.createElement("ul");
    ul.className = "agm-upkeep-blockers-list";
    for (const blocker of update.blockers) {
      const li = document.createElement("li");
      li.textContent = blocker;
      ul.appendChild(li);
    }
    blockersBox.appendChild(ul);
    cardChildren.push(blockersBox);
  }

  // Copyable terminal command
  if (update.command) {
    const cmdWrap = document.createElement("div");
    cmdWrap.className = "agm-upkeep-command-wrap";
    const cmdLabel = document.createElement("div");
    cmdLabel.className = "agm-field-label";
    cmdLabel.textContent = t("upkeep.updateCommandLabel");
    cmdWrap.appendChild(cmdLabel);

    const cmdLine = document.createElement("div");
    cmdLine.className = "agm-command-line";
    const codeEl = document.createElement("code");
    codeEl.className = "agm-command-code agm-mono";
    codeEl.textContent = update.command;
    const copyBtn = button(t("upkeep.copyCommand"), {
      kind: "ghost",
      iconName: "copy",
      iconOnly: true,
      ariaLabel: t("upkeep.copyCommand"),
      title: t("upkeep.copyCommand"),
      onClick: () => copyCommandText(update.command),
    });
    cmdLine.appendChild(codeEl);
    cmdLine.appendChild(copyBtn);
    cmdWrap.appendChild(cmdLine);
    cardChildren.push(cmdWrap);
  }

  // Last update result
  if (update.lastResult) {
    const resBox = document.createElement("div");
    resBox.className = "agm-upkeep-last-result";
    const resHead = document.createElement("div");
    resHead.className = "agm-upkeep-last-result-head";
    const resHeading = document.createElement("h3");
    resHeading.className = "agm-upkeep-subhead";
    resHeading.textContent = t("upkeep.lastResultHeading");
    resHead.appendChild(resHeading);

    const resMeta = updateLastResultMeta(update.lastResult.status);
    resHead.appendChild(badge(t(resMeta.labelKey), { tone: resMeta.tone, icon: resMeta.icon }));
    resBox.appendChild(resHead);

    const metaParts = [];
    if (update.lastResult.fromVersion && update.lastResult.toVersion) {
      metaParts.push(
        t("upkeep.lastResultVersionRange", {
          from: update.lastResult.fromVersion,
          to: update.lastResult.toVersion,
        })
      );
    }
    if (update.lastResult.finishedAt) {
      metaParts.push(formatDateTime(update.lastResult.finishedAt));
    }
    if (metaParts.length > 0) {
      const metaP = document.createElement("p");
      metaP.className = "agm-section-meta agm-mono";
      metaP.textContent = metaParts.join(" · ");
      resBox.appendChild(metaP);
    }
    if (update.lastResult.message) {
      const msgP = document.createElement("p");
      msgP.className = "agm-api-detail";
      msgP.textContent = update.lastResult.message;
      resBox.appendChild(msgP);
    }
    cardChildren.push(resBox);
  }

  section.appendChild(card(cardChildren, { className: "agm-upkeep-update-card", tag: "div" }));
  return section;
}

function renderNeedsYouSection(alertListElement, upkeepAlerts) {
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-upkeep-needs-you-heading");

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.id = "agm-upkeep-needs-you-heading";
  heading.textContent = t("upkeep.needsYouHeading");
  head.appendChild(heading);
  section.appendChild(head);

  if (upkeepAlerts.length === 0) {
    const emptyLine = document.createElement("div");
    emptyLine.className = "agm-overview-alerts-empty";
    emptyLine.appendChild(icon("check", { size: 16 }));
    const text = document.createElement("span");
    text.textContent = t("upkeep.needsYouEmpty");
    emptyLine.appendChild(text);
    section.appendChild(card(emptyLine, { className: "agm-upkeep-needs-card", tag: "div" }));
    return section;
  }

  section.appendChild(card(alertListElement, { className: "agm-upkeep-needs-card", tag: "div" }));
  return section;
}

function renderLearnedSection(learned, { onResetSetting }) {
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-upkeep-learned-heading");

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.id = "agm-upkeep-learned-heading";
  heading.textContent = t("upkeep.learnedHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const desc = document.createElement("p");
  desc.className = "agm-section-meta";
  desc.textContent = t("upkeep.learnedDesc");
  section.appendChild(desc);

  if (learned.length === 0) {
    const emptyLine = document.createElement("div");
    emptyLine.className = "agm-overview-alerts-empty";
    emptyLine.appendChild(icon("info-circle", { size: 16 }));
    const text = document.createElement("span");
    text.textContent = t("upkeep.learnedEmpty");
    emptyLine.appendChild(text);
    section.appendChild(card(emptyLine, { tag: "div" }));
    return section;
  }

  const helpers = { translate: t, hasTranslation, formatNumber };

  const columns = [
    {
      key: "key",
      label: t("upkeep.learnedColSetting"),
      wrap: true,
      render: (row) => {
        const stack = document.createElement("div");
        stack.className = "agm-cell-stack";
        const labelSpan = document.createElement("span");
        labelSpan.textContent = resolveSettingLabel(row.key, helpers);
        stack.appendChild(labelSpan);
        const keySpan = document.createElement("span");
        keySpan.className = "agm-list-meta agm-mono";
        keySpan.textContent = row.key;
        stack.appendChild(keySpan);
        const reason = learnedReason(row, helpers);
        if (reason) {
          const reasonSpan = document.createElement("span");
          reasonSpan.className = "agm-list-meta agm-upkeep-learned-reason";
          reasonSpan.textContent = reason;
          stack.appendChild(reasonSpan);
        }
        return stack;
      },
    },
    {
      key: "value",
      label: t("upkeep.learnedColValue"),
      mono: true,
      render: (row) => formatSettingValueWithUnit(row.key, row.value, helpers),
    },
    {
      key: "defaultValue",
      label: t("upkeep.learnedColDefault"),
      mono: true,
      render: (row) => formatSettingValueWithUnit(row.key, row.defaultValue, helpers),
    },
    {
      key: "decidedBy",
      label: t("upkeep.learnedColDecidedBy"),
      render: (row) => {
        const stack = document.createElement("div");
        stack.className = "agm-cell-stack";
        stack.appendChild(badge(t(decidedByLabelKey(row.decidedBy)), { tone: "info", icon: "info-circle" }));
        if (row.setAt) {
          const timeSpan = document.createElement("span");
          timeSpan.className = "agm-list-meta";
          timeSpan.textContent = formatRelativeTime(row.setAt);
          const exact = formatDateTime(row.setAt);
          if (exact) {
            timeSpan.title = exact;
          }
          stack.appendChild(timeSpan);
        }
        return stack;
      },
    },
    {
      key: "actions",
      label: t("upkeep.learnedColActions"),
      render: (row) =>
        button(t("upkeep.actionResetSetting"), {
          kind: "secondary",
          iconName: "refresh",
          onClick: () => {
            if (typeof onResetSetting === "function") {
              onResetSetting(row);
            }
          },
        }),
    },
  ];

  section.appendChild(
    table(columns, learned, {
      ariaLabel: t("upkeep.learnedHeading"),
      caption: t("upkeep.learnedHeading"),
      stickyHeader: false,
    })
  );
  return section;
}

function renderReviewSection(review) {
  if (!review) {
    return null;
  }
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-upkeep-review-heading");

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.id = "agm-upkeep-review-heading";
  heading.textContent = t("upkeep.reviewHeading");
  head.appendChild(heading);

  const meta = actionStatusMeta(review.status);
  head.appendChild(badge(t(meta.labelKey), { tone: meta.tone, icon: meta.icon }));
  section.appendChild(head);

  const children = [];
  const metaParts = [
    t("upkeep.reviewSummaryCounts", {
      accepted: formatNumber(review.accepted.length),
      dropped: formatNumber(review.dropped.length),
    }),
  ];
  if (review.at) {
    metaParts.push(formatDateTime(review.at));
  }
  const metaLine = document.createElement("p");
  metaLine.className = "agm-section-meta";
  metaLine.textContent = metaParts.join(" · ");
  children.push(metaLine);

  if (review.notes) {
    const notesP = document.createElement("p");
    notesP.className = "agm-upkeep-review-notes";
    notesP.textContent = review.notes;
    children.push(notesP);
  }

  section.appendChild(card(children, { className: "agm-upkeep-review-card", tag: "div" }));
  return section;
}

function renderJournalSection(actions, { onUndoAction }) {
  const section = document.createElement("section");
  section.className = "agm-section";
  section.setAttribute("aria-labelledby", "agm-upkeep-journal-heading");

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.id = "agm-upkeep-journal-heading";
  heading.textContent = t("upkeep.journalHeading");
  head.appendChild(heading);
  section.appendChild(head);

  if (actions.length === 0) {
    section.appendChild(
      empty(t("upkeep.journalEmptyTitle"), t("upkeep.journalEmptyBody"), null, {
        iconName: "check",
      })
    );
    return section;
  }

  const helpers = { translate: t, hasTranslation, formatNumber };
  const ul = document.createElement("ul");
  ul.className = "agm-upkeep-journal";
  ul.setAttribute("aria-label", t("upkeep.journalHeading"));

  for (const action of actions) {
    const li = document.createElement("li");
    li.className = "agm-upkeep-journal-row";

    const iconWrap = document.createElement("span");
    iconWrap.className = "agm-upkeep-journal-icon";
    iconWrap.setAttribute("aria-hidden", "true");
    iconWrap.appendChild(icon(actionRowIcon(action), { size: 16 }));
    li.appendChild(iconWrap);

    const body = document.createElement("div");
    body.className = "agm-upkeep-journal-body";

    const sentence = document.createElement("div");
    sentence.className = "agm-upkeep-journal-sentence";
    sentence.textContent = formatUpkeepActionSentence(action, helpers);
    body.appendChild(sentence);

    const metaRow = document.createElement("div");
    metaRow.className = "agm-upkeep-journal-meta";

    const kindBadge = badge(t(actionKindLabelKey(action.kind)), { tone: "neutral" });
    metaRow.appendChild(kindBadge);

    const decidedSpan = document.createElement("span");
    decidedSpan.className = "agm-list-meta";
    decidedSpan.textContent = t(decidedByLabelKey(action.decidedBy));
    metaRow.appendChild(decidedSpan);

    const beforeAfter = showsBeforeAfter(action) ? formatActionBeforeAfter(action, helpers) : "";
    if (beforeAfter) {
      const diffSpan = document.createElement("span");
      diffSpan.className = "agm-list-meta agm-mono";
      diffSpan.textContent = beforeAfter;
      metaRow.appendChild(diffSpan);
    }

    if (action.createdAt) {
      const timeSpan = document.createElement("span");
      timeSpan.className = "agm-list-meta";
      timeSpan.textContent = formatRelativeTime(action.createdAt);
      const exact = formatDateTime(action.createdAt);
      if (exact) {
        timeSpan.title = exact;
      }
      metaRow.appendChild(timeSpan);
    }

    body.appendChild(metaRow);

    if (action.error) {
      const errP = document.createElement("p");
      errP.className = "agm-api-detail agm-upkeep-journal-error";
      errP.textContent = action.error;
      body.appendChild(errP);
    }

    li.appendChild(body);

    const trailing = document.createElement("div");
    trailing.className = "agm-upkeep-journal-trailing";
    const stMeta = actionStatusMeta(action.status);
    trailing.appendChild(badge(t(stMeta.labelKey), { tone: stMeta.tone, icon: stMeta.icon }));

    if (action.canUndo) {
      trailing.appendChild(
        button(t("upkeep.actionUndo"), {
          kind: "ghost",
          iconName: "refresh",
          onClick: () => {
            if (typeof onUndoAction === "function") {
              onUndoAction(action);
            }
          },
        })
      );
    }

    li.appendChild(trailing);
    ul.appendChild(li);
  }

  section.appendChild(ul);
  return section;
}

/**
 * Mount the Upkeep screen (/ui/upkeep).
 *
 * @param {{
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   alertsStore?: any,
 *   isAdvisorConfigured?: () => boolean,
 *   onAdvisorStateChange?: (fn: any) => () => void,
 *   onAskAdvisor?: (alert: any) => void,
 *   onRunOperation?: (alert: any, operation: any) => void,
 *   onEngineRestarting?: () => void,
 *   eventBus?: any,
 * }} context
 */
export function renderUpkeep(context) {
  const container = document.createElement("div");
  container.className = "agm-section";

  const updatedLabel = document.createElement("span");
  updatedLabel.className = "agm-section-meta";

  const runNowBtn = button(t("upkeep.actionRunNow"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => {
      openOperation(DECISION_FAMILIES.UPKEEP_RUN, buildUpkeepRunPayload(), {
        onAfterCommit: () => {
          toast(t("upkeep.runQueuedToast"), { tone: "success", duration: 3000 });
        },
      });
    },
  });

  const refreshBtn = button(t("common.refresh"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => {
      load({ userTriggered: true });
      if (context.alertsStore && typeof context.alertsStore.refresh === "function") {
        context.alertsStore.refresh({ userTriggered: false });
      }
    },
  });

  context.setHeaderActions([updatedLabel, runNowBtn, refreshBtn]);

  let destroyed = false;
  let activeController = null;
  let eventDuringRead = false;
  let activeDecisionDialog = null;
  let model = null;
  let notAvailable = false;
  let updateRunning = false;
  let selectedUpdateMode = null;
  let latestAlertsState = {
    alerts: [],
    counts: { error: 0, warning: 0, info: 0 },
    loading: false,
    error: false,
  };

  const alertList = renderAlertList({
    variant: "page",
    isAdvisorConfigured: context.isAdvisorConfigured,
    onRetry: () => {
      if (context.alertsStore && typeof context.alertsStore.refresh === "function") {
        context.alertsStore.refresh({ userTriggered: true });
      }
    },
    onDismiss: async (item) => {
      if (context.alertsStore && typeof context.alertsStore.dismiss === "function") {
        await context.alertsStore.dismiss(item.id);
      }
    },
    onRestore: async (item) => {
      if (context.alertsStore && typeof context.alertsStore.restore === "function") {
        await context.alertsStore.restore(item.id);
      }
    },
    onNavigate: (path) => navigate(path),
    onAskAdvisor: (item) => {
      if (typeof context.onAskAdvisor === "function") {
        context.onAskAdvisor(item);
      }
    },
    onRunOperation: (item, operation) => {
      if (typeof context.onRunOperation === "function") {
        context.onRunOperation(item, operation);
      }
    },
  });

  function filteredAlertsState() {
    const filtered = selectUpkeepAlerts(latestAlertsState.alerts);
    return {
      ...latestAlertsState,
      alerts: filtered,
    };
  }

  function openOperation(family, payload, { onAfterCommit } = {}) {
    if (destroyed) {
      return;
    }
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
        if (family === DECISION_FAMILIES.UPDATE_INSTALL) {
          updateRunning = true;
          renderView();
          if (typeof context.onEngineRestarting === "function") {
            context.onEngineRestarting();
          }
          return;
        }
        load({ userTriggered: false });
        if (context.alertsStore && typeof context.alertsStore.refresh === "function") {
          context.alertsStore.refresh({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function renderView() {
    if (destroyed) {
      return;
    }
    if (notAvailable) {
      runNowBtn.disabled = true;
      container.replaceChildren(
        empty(t("upkeep.notAvailableTitle"), t("upkeep.notAvailableBody"), null, {
          iconName: "info-circle",
        })
      );
      return;
    }
    if (!model) {
      return;
    }
    runNowBtn.disabled = false;

    const upkeepAlerts = selectUpkeepAlerts(latestAlertsState.alerts);
    alertList.update(filteredAlertsState());

    const activeMode = selectedUpdateMode || model.update.mode;
    const sections = [
      renderSummarySection(model, {
        onToggleEnabled: (nextEnabled) => {
          openOperation(
            DECISION_FAMILIES.CONFIG_SET,
            buildConfigSetPayload("upkeep.enabled", Boolean(nextEnabled))
          );
        },
      }),
      renderUpdateSection(model.update, {
        updateRunning,
        selectedMode: activeMode,
        onModeSelectChange: (nextMode) => {
          selectedUpdateMode = nextMode;
          renderView();
        },
        onSaveMode: (nextMode) => {
          openOperation(
            DECISION_FAMILIES.CONFIG_SET,
            buildConfigSetPayload("update.mode", nextMode),
            {
              onAfterCommit: () => {
                selectedUpdateMode = null;
              },
            }
          );
        },
        onCheckUpdate: () => {
          openOperation(DECISION_FAMILIES.UPDATE_CHECK, buildUpdateCheckPayload());
        },
        onInstallUpdate: () => {
          openOperation(DECISION_FAMILIES.UPDATE_INSTALL, buildUpdateInstallPayload());
        },
      }),
      renderNeedsYouSection(alertList.element, upkeepAlerts),
      renderLearnedSection(model.learned, {
        onResetSetting: (row) => {
          if (row.actionId) {
            openOperation(DECISION_FAMILIES.UPKEEP_UNDO, buildUpkeepUndoPayload(row.actionId));
          } else {
            openOperation(DECISION_FAMILIES.CONFIG_RESET, buildConfigResetPayload(row.key));
          }
        },
      }),
    ];

    const reviewSec = renderReviewSection(model.review);
    if (reviewSec) {
      sections.push(reviewSec);
    }

    sections.push(
      renderJournalSection(model.actions, {
        onUndoAction: (action) => {
          openOperation(DECISION_FAMILIES.UPKEEP_UNDO, buildUpkeepUndoPayload(action.actionId));
        },
      })
    );

    container.replaceChildren(...sections);
  }

  function renderError() {
    const banner = errorBanner(
      t("upkeep.loadErrorTitle"),
      t("upkeep.loadErrorBody"),
      () => load({ userTriggered: true })
    );
    if (model) {
      renderView();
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
      const raw = await getUpkeep({}, { signal: controller.signal });
      if (destroyed || activeController !== controller) {
        return;
      }
      notAvailable = false;
      model = mapUpkeepDocument(raw);
      if (userTriggered) {
        // A manual refresh is the owner asking for the file's own answer, so an unsaved choice goes with it. A
        // background refresh (a job event, the router's own reload) leaves it: the select is still the owner's.
        selectedUpdateMode = null;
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
      if (error instanceof ApiError && error.status === 404) {
        notAvailable = true;
        model = null;
        renderView();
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

  let unsubAlerts = null;
  if (context.alertsStore && typeof context.alertsStore.subscribe === "function") {
    unsubAlerts = context.alertsStore.subscribe((state) => {
      if (destroyed) {
        return;
      }
      latestAlertsState = state;
      if (model) {
        renderView();
      }
    });
  }

  let unsubAdvisor = null;
  if (typeof context.onAdvisorStateChange === "function") {
    unsubAdvisor = context.onAdvisorStateChange(() => {
      if (!destroyed && model) {
        alertList.update(filteredAlertsState());
      }
    });
  }

  container.replaceChildren(skeleton({ metrics: 4, rows: 5, label: t("upkeep.loading") }));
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
      if (typeof unsubAlerts === "function") {
        unsubAlerts();
        unsubAlerts = null;
      }
      if (typeof unsubAdvisor === "function") {
        unsubAdvisor();
        unsubAdvisor = null;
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
