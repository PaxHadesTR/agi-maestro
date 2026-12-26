/**
 * Models and agents screen (/ui/models) (docs/gui-design.md, ADR 0018).
 *
 * Displays:
 * - Routing table and health (GET /api/v1/models)
 * - Catalogue and measurements (GET /api/v1/models)
 * - Configured advisor and latest discovery snapshot (GET /api/v1/agents)
 */

import { ApiError, getAgents, getModels, getProjects, getStatus } from "../api.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import {
  openDecisionDialog,
  openModelDispatchDialog,
  openModelMeasureDialog,
  openModelProbeDialog,
  openModelResearchDialog,
  openModelSyncDialog,
} from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { icon } from "../components/icon.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { skeleton } from "../components/skeleton.js";
import {
  eligibilityBadge,
  routingHealthBadge,
} from "../components/status-badges.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import {
  formatCurrencyUsd,
  formatDateTime,
  formatNumber,
  formatPercent,
  formatTime,
  t,
} from "../i18n.js";
import {
  DECISION_FAMILIES,
  buildModelsEvidencePayload,
  buildModelsProposePayload,
  buildModelsReviewPayload,
  buildModelsSetupPayload,
  buildRoutingAutoApprovePayload,
  buildRoutingDeactivatePayload,
  buildRoutingPinsSetPayload,
  buildRoutingProposalApprovePayload,
  buildRoutingProposalRejectPayload,
  buildRoutingRestorePayload,
  buildRoutingTableApplyPayload,
  extractDecisionJobId,
  extractDecisionNextStep,
  ROUTING_TIERS,
} from "../models/decisions.js";
import {
  collectResearchModelLines,
  collectSelectableCatalogueModels,
  extractStatusAutoApprove,
  initialRoutingEditTable,
  mapAgentsDocument,
  mapModelsDocument,
  routingCandidatesToAdd,
  routingEditChanges,
  routingEditPins,
  selectDefaultUnmeasuredModels,
} from "../models/models.js";
import { mapProjectsDocument } from "../models/projects.js";
import { bindRouteLink, navigate } from "../router.js";

function apiDetailLine(text) {
  const p = document.createElement("p");
  p.className = "agm-api-detail";
  const label = document.createElement("span");
  label.className = "agm-api-detail-label";
  label.textContent = `${t("common.detail")}: `;
  p.appendChild(label);
  p.appendChild(document.createTextNode(text));
  return p;
}

function localizedAdvisorNote(adv) {
  if (!adv.backend) {
    return t("models.advisorNotSetBody");
  }
  if (adv.candidate) {
    return "";
  }
  const lower = String(adv.reason || "").toLowerCase();
  if (lower.includes("no discovery snapshot")) {
    return t("models.advisorNoSnapshotBody");
  }
  if (lower.includes("not in the discovery snapshot")) {
    return t("models.advisorNotInSnapshotBody", { backend: adv.backend });
  }
  if (lower.includes("not installed")) {
    return t("models.advisorNotInstalledBody", { backend: adv.backend });
  }
  if (lower.includes("not logged in")) {
    return t("models.advisorNotLoggedInBody", { backend: adv.backend });
  }
  if (lower.includes("offers no model")) {
    return t("models.advisorNoModelBody", { backend: adv.backend });
  }
  if (lower.includes("no advisor support") || lower.includes("cannot be the advisor")) {
    return t("models.advisorUnsupportedBody", { backend: adv.backend });
  }
  return t("models.advisorUnavailableBody");
}

function kvFact(labelText, valueNode, mono = false) {
  const span = document.createElement("span");
  span.className = "agm-engine-fact";
  const label = document.createElement("span");
  label.className = "agm-engine-fact-label";
  label.textContent = `${labelText}:`;
  const val = document.createElement("span");
  val.className = mono ? "agm-engine-fact-value agm-mono" : "agm-engine-fact-value";
  if (valueNode instanceof Node) {
    val.appendChild(valueNode);
  } else {
    val.textContent = String(valueNode);
  }
  span.appendChild(label);
  span.appendChild(val);
  return span;
}

function routingVersionStatusBadge(status) {
  switch (String(status || "").toUpperCase()) {
    case "ACTIVE":
      return badge(t("models.versionStatusActive"), { tone: "success", icon: "check" });
    case "SUPERSEDED":
      return badge(t("models.versionStatusSuperseded"), { tone: "neutral", icon: "info-circle" });
    case "PROPOSED":
      return badge(t("models.versionStatusProposed"), { tone: "accent", icon: "alert-circle" });
    case "REJECTED":
      return badge(t("models.versionStatusRejected"), { tone: "danger", icon: "x" });
    case "WITHDRAWN":
      return badge(t("models.versionStatusWithdrawn"), { tone: "neutral", icon: "x" });
    default:
      return badge(String(status || t("common.unknown")), { tone: "neutral", icon: "info-circle" });
  }
}

function renderAutoApproveSwitch(autoApproveState, onToggleAutoApprove) {
  const enabled = Boolean(autoApproveState && autoApproveState.enabled);
  const toggleId = "agm-routing-auto-approve-switch";

  const wrap = document.createElement("div");
  wrap.className = "agm-toggle-field agm-toggle-field--inline agm-routing-auto-approve";

  const info = document.createElement("div");
  info.className = "agm-toggle-info";
  const label = document.createElement("label");
  label.className = "agm-field-label";
  label.htmlFor = toggleId;
  label.textContent = t("models.autoApproveLabel");
  info.appendChild(label);

  const help = document.createElement("div");
  help.className = "agm-field-help";
  help.textContent = t("models.autoApproveHelp");
  info.appendChild(help);

  const controlWrap = document.createElement("label");
  controlWrap.className = "agm-toggle";
  controlWrap.htmlFor = toggleId;

  const input = document.createElement("input");
  input.id = toggleId;
  input.type = "checkbox";
  input.className = "agm-toggle-input";
  input.setAttribute("role", "switch");
  input.checked = enabled;

  const track = document.createElement("span");
  track.className = "agm-toggle-track";
  track.setAttribute("aria-hidden", "true");
  const thumb = document.createElement("span");
  thumb.className = "agm-toggle-thumb";
  track.appendChild(thumb);

  const stateText = document.createElement("span");
  stateText.className = "agm-toggle-state";
  stateText.textContent = enabled ? t("models.autoApproveOn") : t("models.autoApproveOff");

  input.addEventListener("change", () => {
    const requested = input.checked;
    // Revert visual state until the critical decision dialog is confirmed and committed.
    input.checked = enabled;
    stateText.textContent = enabled ? t("models.autoApproveOn") : t("models.autoApproveOff");
    if (typeof onToggleAutoApprove === "function") {
      onToggleAutoApprove(requested);
    }
  });

  controlWrap.appendChild(input);
  controlWrap.appendChild(track);
  controlWrap.appendChild(stateText);

  wrap.appendChild(info);
  wrap.appendChild(controlWrap);
  return wrap;
}

function renderPendingProposalCard(proposal, { onApprove, onReject }) {
  const head = document.createElement("div");
  head.className = "agm-routing-proposal-head";

  const titleGroup = document.createElement("div");
  titleGroup.className = "agm-inline-badges";
  const title = document.createElement("h3");
  title.className = "agm-routing-proposal-title";
  title.textContent = t("models.pendingProposalTitle");
  titleGroup.appendChild(title);
  titleGroup.appendChild(
    badge(t("models.proposalPending"), { tone: "accent", icon: "info-circle" })
  );
  head.appendChild(titleGroup);

  const facts = document.createElement("div");
  facts.className = "agm-engine-facts";
  facts.appendChild(kvFact(t("models.colVersion"), proposal.versionId, true));
  if (proposal.baseVersion) {
    facts.appendChild(kvFact(t("models.proposalBaseVersion"), proposal.baseVersion, true));
  }
  if (proposal.createdAt) {
    facts.appendChild(kvFact(t("jobDetail.createdAt"), formatDateTime(proposal.createdAt)));
  }

  const children = [head, facts];

  if (proposal.changes.length > 0) {
    const list = document.createElement("ul");
    list.className = "agm-routing-proposal-changes";
    for (const change of proposal.changes) {
      const li = document.createElement("li");
      li.className = "agm-routing-proposal-change";

      const tierEl = document.createElement("span");
      tierEl.className = "agm-routing-proposal-tier agm-mono";
      tierEl.textContent = change.tier || t("common.unknown");
      li.appendChild(tierEl);

      const diff = document.createElement("span");
      diff.className = "agm-decision-diff";

      const fromEl = document.createElement("span");
      fromEl.className = "agm-decision-diff-before agm-mono";
      fromEl.textContent = change.from.length > 0 ? change.from.join(", ") : t("common.none");
      diff.appendChild(fromEl);

      const arrow = document.createElement("span");
      arrow.className = "agm-decision-diff-arrow";
      arrow.setAttribute("aria-hidden", "true");
      arrow.textContent = "→";
      diff.appendChild(arrow);

      const toEl = document.createElement("span");
      toEl.className = "agm-decision-diff-after agm-mono";
      toEl.textContent = change.to.length > 0 ? change.to.join(", ") : t("common.none");
      diff.appendChild(toEl);

      li.appendChild(diff);
      list.appendChild(li);
    }
    children.push(list);
  } else {
    const assignmentEntries = Object.entries(proposal.assignments || {});
    if (assignmentEntries.length > 0) {
      const list = document.createElement("ul");
      list.className = "agm-routing-proposal-changes";
      for (const [tier, refs] of assignmentEntries) {
        const li = document.createElement("li");
        li.className = "agm-routing-proposal-change";
        const tierEl = document.createElement("span");
        tierEl.className = "agm-routing-proposal-tier agm-mono";
        tierEl.textContent = tier;
        li.appendChild(tierEl);
        const refsEl = document.createElement("span");
        refsEl.className = "agm-mono";
        refsEl.textContent = refs.join(", ") || "—";
        li.appendChild(refsEl);
        list.appendChild(li);
      }
      children.push(list);
    }
  }

  const actions = document.createElement("div");
  actions.className = "agm-routing-proposal-actions";
  actions.appendChild(
    button(t("models.proposalApprove"), {
      kind: "primary",
      iconName: "lock",
      onClick: () => {
        if (typeof onApprove === "function") {
          onApprove(proposal);
        }
      },
    })
  );
  actions.appendChild(
    button(t("models.proposalReject"), {
      kind: "secondary",
      iconName: "x",
      onClick: () => {
        if (typeof onReject === "function") {
          onReject(proposal);
        }
      },
    })
  );
  children.push(actions);

  return card(children, { className: "agm-routing-proposal-card", tag: "div" });
}

function reviewStatusBadge(status) {
  switch (String(status || "").toUpperCase()) {
    case "ACCEPTED":
      return badge(t("models.reviewStatusAccepted"), { tone: "success", icon: "check" });
    case "REJECTED":
      return badge(t("models.reviewStatusRejected"), { tone: "warning", icon: "alert-triangle" });
    case "FAILED":
      return badge(t("models.reviewStatusFailed"), { tone: "danger", icon: "x" });
    default:
      return badge(String(status || t("common.unknown")), { tone: "neutral", icon: "info-circle" });
  }
}

/**
 * The review's reasons are the program's own short sentences (`model_review.due`): each known one is said in the
 * owner's language with its model or CLI kept as written, and an unknown one is shown as it came.
 */
const REVIEW_REASON_PATTERNS = Object.freeze([
  [/^setup$/, "models.reviewReasonSetup"],
  [/^requested$/, "models.reviewReasonRequested"],
  [/^first review$/, "models.reviewReasonFirst"],
  [/^the last review gave no usable answer$/, "models.reviewReasonRetry"],
  [/^model added: (.+)$/, "models.reviewReasonAdded"],
  [/^model removed: (.+)$/, "models.reviewReasonRemoved"],
  [/^index changed: (.+)$/, "models.reviewReasonIndex"],
  [/^CLI updated: (.+)$/, "models.reviewReasonCli"],
  [/^(.+) now runs (.+)$/, "models.reviewReasonVersion"],
  [/^(.+) keeps failing$/, "models.reviewReasonFailing"],
]);

function reviewReasonText(reason) {
  for (const [pattern, key] of REVIEW_REASON_PATTERNS) {
    const match = pattern.exec(reason);
    if (match) {
      return t(key, { subject: match[1] || "", detail: match[2] || "" });
    }
  }
  return reason;
}

function renderReviewCard(review, { onReviewNow }) {
  const head = document.createElement("div");
  head.className = "agm-routing-proposal-head";

  const titleGroup = document.createElement("div");
  titleGroup.className = "agm-inline-badges";
  const title = document.createElement("h3");
  title.className = "agm-routing-proposal-title";
  title.textContent = t("models.reviewHeading");
  titleGroup.appendChild(title);
  if (review && review.status) {
    titleGroup.appendChild(reviewStatusBadge(review.status));
  }
  head.appendChild(titleGroup);

  head.appendChild(
    button(t("models.reviewNow"), {
      kind: "secondary",
      iconName: "refresh",
      onClick: () => {
        if (typeof onReviewNow === "function") {
          onReviewNow();
        }
      },
    })
  );

  const children = [head];
  if (!review) {
    const none = document.createElement("p");
    none.className = "agm-field-help";
    none.textContent = t("models.reviewEmptyBody");
    children.push(none);
    return card(children, { className: "agm-engine-card agm-model-review-card", tag: "div" });
  }

  const facts = document.createElement("div");
  facts.className = "agm-engine-facts";
  if (review.createdAt) {
    facts.appendChild(kvFact(t("models.reviewWhen"), formatDateTime(review.createdAt)));
  }
  if (review.reasons && review.reasons.length > 0) {
    facts.appendChild(kvFact(t("models.reviewReasons"), review.reasons.map(reviewReasonText).join(", ")));
  }
  const advisorModel = review.model || review.backend;
  if (advisorModel) {
    facts.appendChild(kvFact(t("models.reviewAdvisor"), advisorModel, true));
  }
  if (review.applied) {
    facts.appendChild(kvFact(t("models.reviewApplied"), review.applied, true));
  }
  children.push(facts);

  if (review.notes) {
    const notesLabel = document.createElement("div");
    notesLabel.className = "agm-field-label";
    notesLabel.textContent = t("models.reviewNotes");
    const notesBody = document.createElement("p");
    notesBody.className = "agm-field-help";
    notesBody.textContent = review.notes;
    children.push(notesLabel, notesBody);
  }

  if (review.error) {
    const errBody = document.createElement("p");
    errBody.className = "agm-field-help";
    errBody.textContent = review.error;
    children.push(errBody);
  }

  return card(children, { className: "agm-engine-card agm-model-review-card", tag: "div" });
}

function renderRoutingSection(modelsModel, handlers) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("models.routingHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const health = modelsModel.tableHealth;
  const rt = modelsModel.routingTable;

  const statusGroup = document.createElement("div");
  statusGroup.className = "agm-engine-status-group";
  statusGroup.appendChild(routingHealthBadge(health.status));
  if (modelsModel.hasProposal) {
    statusGroup.appendChild(
      badge(t("models.proposalPending"), { tone: "accent", icon: "info-circle" })
    );
  }

  const facts = document.createElement("div");
  facts.className = "agm-engine-facts";
  if (modelsModel.host) {
    facts.appendChild(kvFact(t("models.host"), modelsModel.host, true));
  }
  if (rt && rt.version) {
    facts.appendChild(kvFact(t("overview.engineVersion"), rt.version, true));
  }
  if (rt && rt.source) {
    facts.appendChild(kvFact(t("projectDetail.colSource"), rt.source));
  }
  if (rt && rt.approvedBy) {
    const approved = rt.approvedAt ? `${rt.approvedBy} (${formatDateTime(rt.approvedAt)})` : rt.approvedBy;
    facts.appendChild(kvFact(t("projectDetail.contextApprovedBy"), approved));
  }

  const summaryBar = document.createElement("div");
  summaryBar.className = "agm-engine-summary";
  summaryBar.appendChild(statusGroup);
  summaryBar.appendChild(facts);

  const cardChildren = [summaryBar];
  if (health.missingModels.length > 0) {
    const warn = document.createElement("div");
    warn.className = "agm-banner agm-banner--warning";
    warn.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("models.missingModelsTitle");
    const listText = document.createElement("div");
    listText.className = "agm-mono";
    listText.textContent = health.missingModels.join(", ");
    content.appendChild(title);
    content.appendChild(listText);
    warn.appendChild(content);
    cardChildren.push(warn);
  }

  const controlsRow = document.createElement("div");
  controlsRow.className = "agm-routing-controls";
  controlsRow.appendChild(
    renderAutoApproveSwitch(handlers.autoApproveState, handlers.onToggleAutoApprove)
  );
  if (rt && rt.version) {
    controlsRow.appendChild(
      button(t("models.deactivateTable"), {
        kind: "danger",
        iconName: "lock",
        onClick: () => {
          if (typeof handlers.onDeactivateTable === "function") {
            handlers.onDeactivateTable();
          }
        },
      })
    );
  }
  cardChildren.push(controlsRow);

  section.appendChild(card(cardChildren, { className: "agm-engine-card", tag: "div" }));

  section.appendChild(
    renderReviewCard(modelsModel.review, {
      onReviewNow: handlers.onReviewNow,
    })
  );

  if (modelsModel.proposal) {
    section.appendChild(
      renderPendingProposalCard(modelsModel.proposal, {
        onApprove: handlers.onApproveProposal,
        onReject: handlers.onRejectProposal,
      })
    );
  }

  if (health.tiers.length === 0) {
    const setupAction =
      typeof handlers.onSetup === "function"
        ? button(t("models.opSetup"), {
            kind: "primary",
            iconName: "cpu",
            onClick: () => handlers.onSetup(),
          })
        : null;
    section.appendChild(
      empty(t("models.routingEmptyTitle"), t("models.routingEmptyBody"), setupAction, {
        iconName: "cpu",
      })
    );
  } else {
    const columns = [
      { key: "tier", label: t("models.colTier"), mono: true, sortable: true },
      {
        key: "inCatalog",
        label: t("models.colCatalogState"),
        render: (row) => {
          if (row.policyViolation) {
            return badge(t("models.policyBlocked"), { tone: "danger", icon: "alert-triangle" });
          }
          if (row.inCatalog === true) {
            return badge(t("models.inCatalog"), { tone: "success", icon: "check" });
          }
          if (row.inCatalog === false) {
            return badge(t("models.missingFromCatalog"), { tone: "warning", icon: "alert-triangle" });
          }
          return badge(t("health.unknown"), { tone: "neutral", icon: "info-circle" });
        },
      },
      {
        key: "candidates",
        label: t("models.colCandidates"),
        wrap: true,
        render: (row) => {
          if (!row.candidates || row.candidates.length === 0) {
            return "—";
          }
          const list = document.createElement("ol");
          list.className = "agm-routing-candidate-list";
          for (const c of row.candidates) {
            const li = document.createElement("li");
            const refSpan = document.createElement("span");
            refSpan.className = "agm-mono";
            refSpan.textContent = c.ref;
            refSpan.title = c.family;
            li.appendChild(refSpan);
            if (c.advisorReason) {
              const reasonSpan = document.createElement("div");
              reasonSpan.className = "agm-field-help";
              reasonSpan.title = t("models.advisorReason");
              reasonSpan.textContent = c.advisorReason;
              li.appendChild(reasonSpan);
            }
            list.appendChild(li);
          }
          return list;
        },
      },
    ];

    section.appendChild(
      table(columns, health.tiers, {
        ariaLabel: t("models.routingHeading"),
        caption: t("models.routingHeading"),
        stickyHeader: false,
      })
    );
  }

  if (modelsModel.history.length > 0) {
    const histHeading = document.createElement("h3");
    histHeading.textContent = t("models.historyHeading");
    section.appendChild(histHeading);

    const historyColumns = [
      {
        key: "versionId",
        label: t("models.colVersion"),
        mono: true,
        sortable: true,
        title: (row) => row.versionId,
      },
      {
        key: "status",
        label: t("projectDetail.colStatus"),
        sortable: true,
        render: (row) => routingVersionStatusBadge(row.status),
      },
      {
        key: "decidedAt",
        label: t("models.colDecidedAt"),
        sortable: true,
        render: (row) =>
          row.decidedAt
            ? formatDateTime(row.decidedAt)
            : row.createdAt
              ? formatDateTime(row.createdAt)
              : "—",
      },
      {
        key: "decidedBy",
        label: t("models.colDecidedBy"),
        sortable: true,
        render: (row) => row.decidedBy || "—",
      },
      {
        key: "decisionNote",
        label: t("models.colNotes"),
        truncate: true,
        maxWidth: "320px",
        title: (row) => row.decisionNote || "",
        render: (row) => row.decisionNote || "—",
      },
      {
        key: "actions",
        label: t("projectDetail.colActions"),
        render: (row) => {
          if (row.status !== "SUPERSEDED" || !row.versionId) {
            return "—";
          }
          return button(t("models.restoreTable"), {
            kind: "secondary",
            iconName: "refresh",
            onClick: () => {
              if (typeof handlers.onRestoreVersion === "function") {
                handlers.onRestoreVersion(row);
              }
            },
          });
        },
      },
    ];

    section.appendChild(
      table(historyColumns, modelsModel.history, {
        ariaLabel: t("models.historyHeading"),
        stickyHeader: true,
      })
    );
  }

  return section;
}

function renderEditTableSection(state, handlers) {
  // The edit mode (ADR 0011 §11): each tier's candidates as an ordered list, a pin toggle per candidate, and the two
  // ways to save — as pins (persistent, the automatic ranking fills the rest) or as a table applied once (a manual
  // proposal approved in the same critical operation).
  const edit = state.models.routingCandidates || { snapshotTakenAt: null, candidates: [], pins: {}, error: null };
  const editTable = state.editTable || {};
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("models.editHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const desc = document.createElement("p");
  desc.className = "agm-section-meta";
  desc.textContent = t("models.editDesc");
  section.appendChild(desc);

  if (edit.error) {
    const warn = document.createElement("div");
    warn.className = "agm-banner agm-banner--warning";
    warn.appendChild(icon("alert-triangle", { size: 16 }));
    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = t("models.editPinsBrokenTitle");
    const text = document.createElement("div");
    text.className = "agm-mono";
    text.textContent = edit.error;
    content.appendChild(title);
    content.appendChild(text);
    warn.appendChild(content);
    section.appendChild(warn);
  }

  if (edit.candidates.length === 0) {
    section.appendChild(
      empty(t("models.editEmptyTitle"), t("models.editEmptyBody"), null, { iconName: "cpu" })
    );
    return section;
  }

  for (const tier of ROUTING_TIERS) {
    section.appendChild(renderEditTierCard(tier, editTable[tier] || [], edit, handlers));
  }

  const pinCount = ROUTING_TIERS.reduce(
    (total, tier) => total + (editTable[tier] || []).filter((entry) => entry.pinned).length,
    0
  );
  const changed = routingEditChanges(editTable, state.models.routingTable?.assignments || {});

  const actions = document.createElement("div");
  actions.className = "agm-model-ops-actions";
  actions.setAttribute("role", "group");
  actions.setAttribute("aria-label", t("models.editHeading"));

  const savePins = button(t("models.editSaveAsPins"), {
    kind: "primary",
    iconName: "lock",
    disabled: pinCount === 0,
    onClick: () => handlers.onSaveAsPins(routingEditPins(editTable)),
  });
  savePins.title = pinCount === 0 ? t("models.editNoPins") : t("models.editSaveAsPinsHelp");
  actions.appendChild(savePins);

  const applyOnce = button(t("models.editApplyOnce"), {
    kind: "secondary",
    iconName: "check",
    disabled: Object.keys(changed).length === 0,
    onClick: () => handlers.onApplyOnce(changed),
  });
  applyOnce.title =
    Object.keys(changed).length === 0 ? t("models.editNoChanges") : t("models.editApplyOnceHelp");
  actions.appendChild(applyOnce);

  actions.appendChild(
    button(t("models.editReset"), {
      kind: "ghost",
      iconName: "refresh",
      onClick: () => handlers.onResetEdit(),
    })
  );
  section.appendChild(card([actions], { className: "agm-model-ops-card", tag: "div" }));

  const note = document.createElement("p");
  note.className = "agm-field-help";
  note.textContent = t("models.editApplyOnceNote");
  section.appendChild(note);
  return section;
}

function renderEditTierCard(tier, entries, edit, handlers) {
  const wrap = document.createElement("div");
  wrap.className = "agm-engine-card";
  wrap.setAttribute("role", "group");
  wrap.setAttribute("aria-label", t("models.editTierLabel", { tier }));

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const title = document.createElement("h3");
  title.className = "agm-mono";
  title.textContent = tier;
  head.appendChild(title);
  const count = document.createElement("span");
  count.className = "agm-section-meta";
  count.textContent = t("models.editTierCount", { count: entries.length });
  head.appendChild(count);
  wrap.appendChild(head);

  if (entries.length === 0) {
    const emptyRow = document.createElement("p");
    emptyRow.className = "agm-field-help";
    emptyRow.textContent = t("models.editTierEmpty");
    wrap.appendChild(emptyRow);
  }

  const list = document.createElement("ol");
  list.className = "agm-routing-proposal-changes";
  list.setAttribute("aria-label", t("models.editTierLabel", { tier }));

  entries.forEach((entry, index) => {
    const candidate =
      edit.candidates.find((one) => one.ref.toLowerCase() === entry.ref.toLowerCase()) || null;
    const li = document.createElement("li");
    li.className = "agm-routing-proposal-change";

    const refEl = document.createElement("span");
    refEl.className = "agm-routing-proposal-tier agm-mono";
    refEl.textContent = entry.ref;
    li.appendChild(refEl);

    const facts = document.createElement("span");
    facts.className = "agm-inline-badges";
    facts.appendChild(badge(candidate && candidate.family ? candidate.family : t("models.editFamilyUnknown"), {
      tone: "neutral",
    }));
    if (candidate && candidate.index !== null) {
      facts.appendChild(
        badge(
          candidate.indexLevel === "line"
            ? t("models.editIndexLine", { index: candidate.index })
            : t("models.editIndex", { index: candidate.index }),
          { tone: "accent" }
        )
      );
    }
    if (candidate && candidate.latencySeconds !== null) {
      facts.appendChild(
        badge(
          t("models.editLatency", {
            seconds: formatNumber(candidate.latencySeconds, { maximumFractionDigits: 1 }),
          }),
          { tone: "neutral" }
        )
      );
    }
    if (candidate && candidate.quotaPercentLeft !== null) {
      facts.appendChild(
        badge(t("models.editQuotaLeft", { percent: candidate.quotaPercentLeft }), { tone: "info" })
      );
    }
    li.appendChild(facts);

    const controls = document.createElement("span");
    controls.className = "agm-inline-badges";

    const pinId = `agm-edit-pin-${tier}-${index}`;
    const pinLabel = document.createElement("label");
    pinLabel.className = "agm-toggle agm-toggle--inline";
    pinLabel.htmlFor = pinId;
    const pinInput = document.createElement("input");
    pinInput.id = pinId;
    pinInput.type = "checkbox";
    pinInput.className = "agm-toggle-input";
    pinInput.setAttribute("role", "switch");
    pinInput.checked = Boolean(entry.pinned);
    pinInput.setAttribute("aria-label", t("models.editPinToggle", { ref: entry.ref, tier }));
    pinInput.addEventListener("change", () => {
      handlers.onTogglePin(tier, entry.ref, pinInput.checked);
    });
    pinLabel.appendChild(pinInput);
    // The same switch as the other toggles of the GUI: without the track the state was not visible at all.
    const pinTrack = document.createElement("span");
    pinTrack.className = "agm-toggle-track";
    pinTrack.setAttribute("aria-hidden", "true");
    const pinThumb = document.createElement("span");
    pinThumb.className = "agm-toggle-thumb";
    pinTrack.appendChild(pinThumb);
    pinLabel.appendChild(pinTrack);
    const pinText = document.createElement("span");
    pinText.className = "agm-toggle-state";
    pinText.textContent = t("models.editPin");
    pinLabel.appendChild(pinText);
    controls.appendChild(pinLabel);

    controls.appendChild(
      button(t("models.editMoveUp"), {
        kind: "ghost",
        iconName: "chevron-up",
        iconOnly: true,
        disabled: index === 0,
        ariaLabel: t("models.editMoveUp"),
        title: t("models.editMoveUp"),
        onClick: () => handlers.onMove(tier, entry.ref, -1),
      })
    );
    controls.appendChild(
      button(t("models.editMoveDown"), {
        kind: "ghost",
        iconName: "chevron-down",
        iconOnly: true,
        disabled: index === entries.length - 1,
        ariaLabel: t("models.editMoveDown"),
        title: t("models.editMoveDown"),
        onClick: () => handlers.onMove(tier, entry.ref, 1),
      })
    );
    controls.appendChild(
      button(t("models.editRemove"), {
        kind: "ghost",
        iconName: "trash",
        iconOnly: true,
        ariaLabel: t("models.editRemove"),
        title: t("models.editRemove"),
        onClick: () => handlers.onRemove(tier, entry.ref),
      })
    );
    li.appendChild(controls);
    list.appendChild(li);
  });
  wrap.appendChild(list);

  const available = routingCandidatesToAdd(edit.candidates, entries);
  const addRow = document.createElement("div");
  addRow.className = "agm-inline-badges";
  const selectId = `agm-edit-add-${tier}`;
  const selectLabel = document.createElement("label");
  selectLabel.className = "agm-field-label";
  selectLabel.htmlFor = selectId;
  selectLabel.textContent = t("models.editAddLabel");
  addRow.appendChild(selectLabel);
  const select = document.createElement("select");
  select.id = selectId;
  select.className = "agm-input";
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = t("models.editAddPlaceholder");
  select.appendChild(placeholder);
  for (const candidate of available) {
    const option = document.createElement("option");
    option.value = candidate.ref;
    option.textContent = `${candidate.ref} · ${candidate.family || t("models.editFamilyUnknown")}`;
    select.appendChild(option);
  }
  addRow.appendChild(select);
  addRow.appendChild(
    button(t("models.editAdd"), {
      kind: "secondary",
      iconName: "plus",
      disabled: available.length === 0,
      onClick: () => {
        if (select.value) {
          handlers.onAdd(tier, select.value);
        }
      },
    })
  );
  wrap.appendChild(addRow);
  return wrap;
}

function renderModelOperationsSection({
  onSync,
  onMeasure,
  onProbe,
  onResearch,
  onEvidence,
  onSetup,
  onPropose,
  onDispatch,
  lastOpResult,
  onDismissResult,
}) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("models.operationsHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const desc = document.createElement("p");
  desc.className = "agm-section-meta";
  desc.textContent = t("models.operationsDesc");

  const btnRow = document.createElement("div");
  btnRow.className = "agm-model-ops-actions";
  btnRow.setAttribute("role", "group");
  btnRow.setAttribute("aria-label", t("models.operationsHeading"));

  btnRow.appendChild(
    button(t("models.opSync"), {
      kind: "secondary",
      iconName: "refresh",
      onClick: onSync,
    })
  );
  btnRow.appendChild(
    button(t("models.opMeasure"), {
      kind: "secondary",
      iconName: "cpu",
      onClick: onMeasure,
    })
  );
  btnRow.appendChild(
    button(t("models.opProbe"), {
      kind: "secondary",
      iconName: "list-check",
      onClick: onProbe,
    })
  );
  btnRow.appendChild(
    button(t("models.opResearch"), {
      kind: "secondary",
      iconName: "globe",
      onClick: onResearch,
    })
  );
  btnRow.appendChild(
    button(t("models.opEvidence"), {
      kind: "secondary",
      iconName: "download",
      onClick: onEvidence,
    })
  );
  btnRow.appendChild(
    button(t("models.opSetup"), {
      kind: "secondary",
      iconName: "settings",
      onClick: onSetup,
    })
  );
  btnRow.appendChild(
    button(t("models.opPropose"), {
      kind: "secondary",
      iconName: "check",
      onClick: onPropose,
    })
  );
  btnRow.appendChild(
    button(t("models.opDispatch"), {
      kind: "secondary",
      iconName: "send",
      onClick: onDispatch,
    })
  );

  const cardChildren = [desc, btnRow];

  if (lastOpResult) {
    const callout = document.createElement("div");
    callout.className = "agm-banner agm-banner--success agm-next-step-callout";
    callout.setAttribute("role", "status");
    callout.setAttribute("aria-live", "polite");
    callout.appendChild(icon("check", { size: 16 }));

    const content = document.createElement("div");
    content.className = "agm-banner-content";
    const title = document.createElement("div");
    title.className = "agm-banner-title";
    title.textContent = lastOpResult.title;
    content.appendChild(title);
    if (lastOpResult.summary) {
      const text = document.createElement("div");
      text.className = "agm-next-step-text";
      text.textContent = lastOpResult.summary;
      content.appendChild(text);
    }
    if (lastOpResult.jobId) {
      const linkRow = document.createElement("div");
      linkRow.className = "agm-delivery-job-link-row";
      const jobLink = document.createElement("a");
      jobLink.className = "agm-table-link";
      jobLink.textContent = `${t("models.openOperationJob")}: `;
      const jobCode = document.createElement("code");
      jobCode.className = "agm-mono";
      jobCode.textContent = lastOpResult.jobId;
      jobLink.appendChild(jobCode);
      bindRouteLink(jobLink, `/ui/jobs/${encodeURIComponent(lastOpResult.jobId)}`);
      linkRow.appendChild(jobLink);
      content.appendChild(linkRow);
    }
    callout.appendChild(content);

    callout.appendChild(
      button(t("common.close"), {
        kind: "ghost",
        iconName: "x",
        iconOnly: true,
        ariaLabel: t("common.close"),
        title: t("common.close"),
        onClick: onDismissResult,
      })
    );
    cardChildren.push(callout);
  }

  section.appendChild(card(cardChildren, { className: "agm-model-ops-card", tag: "div" }));
  return section;
}

function renderAdvisorAndDiscoverySection(agentsModel, handlers = {}) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("models.agentsHeading");
  head.appendChild(heading);
  if (agentsModel.snapshot && agentsModel.snapshot.takenAt) {
    const taken = document.createElement("span");
    taken.className = "agm-section-meta";
    taken.textContent = t("models.snapshotTakenAt", {
      time: formatDateTime(agentsModel.snapshot.takenAt),
    });
    head.appendChild(taken);
  }
  section.appendChild(head);

  // Advisor status card.
  const adv = agentsModel.advisor;
  const advGroup = document.createElement("div");
  advGroup.className = "agm-engine-status-group";
  const advTitle = document.createElement("strong");
  advTitle.textContent = t("models.advisorLabel");
  advGroup.appendChild(advTitle);
  if (!adv.backend) {
    advGroup.appendChild(badge(t("models.advisorNotSet"), { tone: "neutral", icon: "info-circle" }));
  } else if (adv.candidate) {
    advGroup.appendChild(badge(t("models.advisorReady"), { tone: "success", icon: "check" }));
  } else {
    advGroup.appendChild(
      badge(t("models.advisorUnavailable"), { tone: "warning", icon: "alert-triangle" })
    );
  }

  const advFacts = document.createElement("div");
  advFacts.className = "agm-engine-facts";
  if (adv.backend) {
    advFacts.appendChild(kvFact(t("models.colBackend"), adv.backend, true));
  }
  if (adv.model) {
    advFacts.appendChild(kvFact(t("runDetail.model"), adv.model, true));
  }
  if (adv.quota.length > 0) {
    const qText = adv.quota
      .map((q) =>
        q.percentLeft !== null
          ? `${q.pool}: ${formatPercent(q.percentLeft)}`
          : `${q.pool}: —`
      )
      .join(" · ");
    advFacts.appendChild(kvFact(t("models.advisorQuota"), qText));
  }

  const advSummary = document.createElement("div");
  advSummary.className = "agm-engine-summary";
  advSummary.appendChild(advGroup);
  advSummary.appendChild(advFacts);

  const advCardChildren = [advSummary];
  const advNote = localizedAdvisorNote(adv);
  if (advNote) {
    const noteEl = document.createElement("p");
    noteEl.className = "agm-advisor-note";
    noteEl.textContent = advNote;
    advCardChildren.push(noteEl);
  }
  if (adv.reason) {
    advCardChildren.push(apiDetailLine(adv.reason));
  }
  if (!adv.backend) {
    const advActions = document.createElement("div");
    advActions.className = "agm-rules-card-actions";
    advActions.appendChild(
      button(t("models.openAdvisorSettings"), {
        kind: "secondary",
        iconName: "settings",
        onClick: () => navigate("/ui/settings"),
      })
    );
    advCardChildren.push(advActions);
  }
  section.appendChild(card(advCardChildren, { className: "agm-engine-card", tag: "div" }));

  if (!agentsModel.snapshot) {
    const syncAction =
      typeof handlers.onSync === "function"
        ? button(t("models.opSync"), {
            kind: "secondary",
            iconName: "refresh",
            onClick: () => handlers.onSync(),
          })
        : null;
    section.appendChild(
      empty(
        t("models.discoveryEmptyTitle"),
        t("models.discoveryEmptyBody"),
        syncAction,
        { iconName: "cpu", detail: agentsModel.hint || null }
      )
    );
    return section;
  }

  // Discovered backends table.
  const backendCols = [
    { key: "backend", label: t("models.colBackend"), mono: true, sortable: true },
    {
      key: "installed",
      label: t("models.colInstalled"),
      sortable: true,
      sortValue: (row) => (row.installed ? 1 : 0),
      render: (row) =>
        row.installed
          ? badge(t("common.yes"), { tone: "success", icon: "check" })
          : badge(t("common.no"), { tone: "neutral", icon: "x" }),
    },
    {
      key: "loggedIn",
      label: t("models.colLoggedIn"),
      render: (row) => {
        if (row.loggedIn === true) {
          return badge(t("common.yes"), { tone: "success", icon: "check" });
        }
        if (row.loggedIn === false) {
          return badge(t("common.no"), { tone: "warning", icon: "alert-circle" });
        }
        return badge(t("health.unknown"), { tone: "neutral", icon: "info-circle" });
      },
    },
    { key: "version", label: t("overview.engineVersion"), mono: true },
    {
      key: "lastCheckedAt",
      label: t("models.colLastChecked"),
      render: (row) => (row.lastCheckedAt ? formatDateTime(row.lastCheckedAt) : "—"),
    },
    {
      key: "updatedFrom",
      label: t("models.colUpdatedFrom"),
      render: (row) =>
        row.updatedFrom ? t("models.updatedFromValue", { version: row.updatedFrom }) : "—",
    },
    { key: "plan", label: t("models.colPlan") },
    {
      key: "notes",
      label: t("models.colNotes"),
      truncate: true,
      maxWidth: "320px",
      title: (row) => row.notes.join(" · "),
      render: (row) => row.notes.join(" · ") || "—",
    },
  ];
  section.appendChild(
    table(backendCols, agentsModel.snapshot.backends, {
      ariaLabel: t("models.backendsHeading"),
      caption: t("models.backendsHeading"),
      stickyHeader: true,
    })
  );

  // Discovered models + eligibility table.
  if (agentsModel.snapshot.models.length > 0) {
    const discHeading = document.createElement("h3");
    discHeading.textContent = t("models.discoveredModelsHeading");
    section.appendChild(discHeading);

    const modelCols = [
      { key: "ref", label: t("models.colModelRef"), mono: true, sortable: true },
      { key: "family", label: t("models.colFamily"), sortable: true },
      { key: "quotaPool", label: t("usage.colPool"), sortable: true },
      {
        key: "contextTokens",
        label: t("models.colContext"),
        numeric: true,
        sortable: true,
        render: (row) => (row.contextTokens !== null ? formatNumber(row.contextTokens) : "—"),
      },
      {
        key: "priceIn",
        label: t("models.colPrice"),
        numeric: true,
        render: (row) =>
          row.priceIn !== null && row.priceOut !== null
            ? `${formatCurrencyUsd(row.priceIn)} / ${formatCurrencyUsd(row.priceOut)}`
            : "—",
      },
      {
        key: "eligibility",
        label: t("models.colEligibility"),
        title: (row) =>
          row.eligibility ? [row.eligibility.reason, row.eligibility.detail].filter(Boolean).join(": ") : "",
        render: (row) =>
          row.eligibility ? eligibilityBadge(row.eligibility.state) : badge(t("health.unknown"), { tone: "neutral", icon: "info-circle" }),
      },
    ];

    section.appendChild(
      table(modelCols, agentsModel.snapshot.models, {
        ariaLabel: t("models.discoveredModelsHeading"),
        stickyHeader: true,
      })
    );
  }

  return section;
}

function renderCatalogueSection(modelsModel) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("models.catalogHeading");
  head.appendChild(heading);

  const cat = modelsModel.catalog;
  if (cat && cat.lastCheckedAt) {
    const meta = document.createElement("span");
    meta.className = "agm-section-meta";
    meta.textContent = t("models.catalogCheckedAt", { time: formatDateTime(cat.lastCheckedAt) });
    head.appendChild(meta);
  }
  section.appendChild(head);

  if (!cat || cat.models.length === 0) {
    section.appendChild(
      empty(t("models.catalogEmptyTitle"), t("models.catalogEmptyBody"), null, {
        iconName: "cpu",
        detail: cat && cat.lastError ? cat.lastError : null,
      })
    );
    return section;
  }

  const columns = [
    {
      key: "displayModelName",
      label: t("models.colCatalogModel"),
      sortable: true,
      title: (row) => row.slug,
      render: (row) => {
        const stack = document.createElement("div");
        stack.className = "agm-cell-stack";
        const name = document.createElement("span");
        name.textContent = row.displayModelName;
        stack.appendChild(name);
        if (row.slug !== row.displayModelName) {
          const slug = document.createElement("span");
          slug.className = "agm-project-key";
          slug.textContent = row.slug;
          stack.appendChild(slug);
        }
        return stack;
      },
    },
    { key: "family", label: t("models.colFamily"), sortable: true },
    { key: "effort", label: t("models.colEffort"), sortable: true },
    {
      key: "tier",
      label: t("models.colTier"),
      mono: true,
      sortable: true,
      render: (row) => row.tier || "—",
    },
    {
      key: "dispatchAllowedByPolicy",
      label: t("models.colPolicy"),
      render: (row) =>
        row.dispatchAllowedByPolicy
          ? badge(t("models.policyAllowed"), { tone: "success", icon: "check" })
          : badge(t("models.policyBlocked"), { tone: "danger", icon: "alert-triangle" }),
    },
    {
      key: "probe",
      label: t("models.colProbe"),
      render: (row) => {
        if (!row.probe) {
          return "—";
        }
        const tone = row.probe.status === "PASSED" ? "success" : "warning";
        const scorePart = row.probe.score !== null ? ` (${formatNumber(row.probe.score, { maximumFractionDigits: 2 })})` : "";
        return badge(`${row.probe.status}${scorePart}`, {
          tone,
          icon: tone === "success" ? "check" : "alert-circle",
        });
      },
    },
    {
      key: "measurement",
      label: t("models.colMeasurement"),
      numeric: true,
      render: (row) => {
        if (!row.measurement) {
          return "—";
        }
        const find = row.measurement.findAccuracy !== null
          ? formatPercent(row.measurement.findAccuracy, { isFraction: true })
          : "—";
        const ver = row.measurement.verifyAccuracy !== null
          ? formatPercent(row.measurement.verifyAccuracy, { isFraction: true })
          : "—";
        return `${find} / ${ver}`;
      },
    },
  ];

  section.appendChild(
    table(columns, cat.models, {
      ariaLabel: t("models.catalogHeading"),
      caption: t("models.catalogHeading"),
      stickyHeader: true,
    })
  );
  return section;
}

/**
 * Mount the Models and agents screen.
 *
 * @param {{setHeaderActions: (nodes: HTMLElement[]) => void, eventBus?: any}} context
 */
export function renderModels(context) {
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
  let lastState = null;
  let activeDecisionDialog = null;
  let lastOpResult = null;
  // The edit mode's working table (ADR 0011 §11): per tier the ordered candidates, each marked pinned or not. It is
  // seeded from the active table and the pins on every load until the owner edits it, and then it is theirs to save.
  let editTable = {};
  let editDirty = false;

  function closeActiveDialog() {
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
  }

  function handleModelOperationCommitted(titleText, response) {
    if (destroyed) {
      return;
    }
    const jobId = extractDecisionJobId(response);
    const nextStep = extractDecisionNextStep(response);
    if (jobId || nextStep) {
      lastOpResult = {
        title: titleText,
        summary: nextStep || t("models.operationQueuedBody"),
        jobId,
      };
    }
    if (lastState) {
      renderContent(lastState);
    }
    load({ userTriggered: false });
  }

  /**
   * Open a routing decision dialog.
   *
   * `beforeReload` runs before the reload, so a dialog that changed the server's table can let `load` rebuild the
   * edit table from it instead of keeping the owner's stale copy.
   */
  function openRoutingDecision(dialogOptions, resultTitle = null, beforeReload = null) {
    closeActiveDialog();
    activeDecisionDialog = openDecisionDialog({
      ...dialogOptions,
      onCommitted: (response) => {
        if (typeof beforeReload === "function") {
          beforeReload();
        }
        if (resultTitle) {
          handleModelOperationCommitted(resultTitle, response);
        } else if (!destroyed) {
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openSyncOperationDialog() {
    closeActiveDialog();
    activeDecisionDialog = openModelSyncDialog({
      onCommitted: (response) =>
        handleModelOperationCommitted(t("decisions.family.modelsSync"), response),
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openMeasureOperationDialog() {
    closeActiveDialog();
    const selectable = lastState
      ? collectSelectableCatalogueModels(lastState.models, lastState.agents)
      : [];
    const defaultSelected = selectDefaultUnmeasuredModels(selectable);
    activeDecisionDialog = openModelMeasureDialog({
      models: selectable,
      defaultSelected,
      onCommitted: (response) =>
        handleModelOperationCommitted(t("decisions.family.modelsMeasure"), response),
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openProbeOperationDialog() {
    closeActiveDialog();
    const selectable = lastState
      ? collectSelectableCatalogueModels(lastState.models, lastState.agents)
      : [];
    activeDecisionDialog = openModelProbeDialog({
      models: selectable,
      onCommitted: (response) =>
        handleModelOperationCommitted(t("decisions.family.modelsProbe"), response),
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openResearchOperationDialog() {
    closeActiveDialog();
    const lines = lastState ? collectResearchModelLines(lastState.models, lastState.agents) : [];
    activeDecisionDialog = openModelResearchDialog({
      lines,
      onCommitted: (response) =>
        handleModelOperationCommitted(t("decisions.family.modelsResearch"), response),
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openEvidenceOperationDialog() {
    openRoutingDecision(
      {
        family: DECISION_FAMILIES.MODELS_EVIDENCE,
        payload: buildModelsEvidencePayload(),
      },
      t("decisions.family.modelsEvidence")
    );
  }

  function openSetupOperationDialog() {
    openRoutingDecision(
      {
        family: DECISION_FAMILIES.MODELS_SETUP,
        payload: buildModelsSetupPayload(),
      },
      t("decisions.family.modelsSetup")
    );
  }

  function openProposeOperationDialog() {
    openRoutingDecision(
      {
        family: DECISION_FAMILIES.MODELS_PROPOSE,
        payload: buildModelsProposePayload(),
      },
      t("decisions.family.modelsPropose")
    );
  }

  function openReviewOperationDialog() {
    openRoutingDecision(
      {
        family: DECISION_FAMILIES.MODELS_REVIEW,
        payload: buildModelsReviewPayload(),
      },
      t("decisions.family.modelsReview")
    );
  }

  function openDispatchOperationDialog() {
    closeActiveDialog();
    activeDecisionDialog = openModelDispatchDialog({
      projects: lastState ? lastState.projects : [],
      onCommitted: (response) =>
        handleModelOperationCommitted(t("decisions.family.modelsDispatch"), response),
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openApproveProposalDialog(proposal) {
    if (!proposal || !proposal.versionId) {
      return;
    }
    openRoutingDecision({
      family: DECISION_FAMILIES.ROUTING_PROPOSAL_APPROVE,
      payload: buildRoutingProposalApprovePayload(proposal.versionId),
    });
  }

  function openRejectProposalDialog(proposal) {
    if (!proposal || !proposal.versionId) {
      return;
    }
    openRoutingDecision({
      family: DECISION_FAMILIES.ROUTING_PROPOSAL_REJECT,
      payload: buildRoutingProposalRejectPayload(proposal.versionId),
      optionalNote: true,
      buildPayload: (note) => buildRoutingProposalRejectPayload(proposal.versionId, note),
    });
  }

  function openRestoreVersionDialog(entry) {
    if (!entry || !entry.versionId) {
      return;
    }
    openRoutingDecision({
      family: DECISION_FAMILIES.ROUTING_RESTORE,
      payload: buildRoutingRestorePayload(entry.versionId),
    });
  }

  function openDeactivateTableDialog() {
    openRoutingDecision({
      family: DECISION_FAMILIES.ROUTING_DEACTIVATE,
      payload: buildRoutingDeactivatePayload(),
    });
  }

  function openSaveAsPinsDialog(pins) {
    openRoutingDecision(
      {
        family: DECISION_FAMILIES.ROUTING_PINS_SET,
        payload: buildRoutingPinsSetPayload(pins),
      },
      null,
      () => {
        // The pins are the server's now: the reload rebuilds the edit table from them, not from this copy.
        editDirty = false;
      }
    );
  }

  function openApplyOnceDialog(changed) {
    if (!changed || Object.keys(changed).length === 0) {
      return;
    }
    openRoutingDecision(
      {
        family: DECISION_FAMILIES.ROUTING_TABLE_APPLY,
        payload: buildRoutingTableApplyPayload(changed),
      },
      null,
      () => {
        // The table is the server's now: the reload rebuilds the edit table from it, not from this copy.
        editDirty = false;
      }
    );
  }

  function mutateEdit(mutator) {
    mutator(editTable);
    editDirty = true;
    if (lastState) {
      lastState = { ...lastState, editTable };
      renderContent(lastState);
    }
  }

  const editHandlers = {
    onTogglePin(tier, ref, pinned) {
      mutateEdit((table) => {
        table[tier] = (table[tier] || []).map((entry) =>
          entry.ref === ref ? { ...entry, pinned: Boolean(pinned) } : entry
        );
      });
    },
    onMove(tier, ref, delta) {
      mutateEdit((table) => {
        const entries = [...(table[tier] || [])];
        const index = entries.findIndex((entry) => entry.ref === ref);
        const target = index + delta;
        if (index < 0 || target < 0 || target >= entries.length) {
          return;
        }
        const [moved] = entries.splice(index, 1);
        entries.splice(target, 0, moved);
        table[tier] = entries;
      });
    },
    onRemove(tier, ref) {
      mutateEdit((table) => {
        table[tier] = (table[tier] || []).filter((entry) => entry.ref !== ref);
      });
    },
    onAdd(tier, ref) {
      mutateEdit((table) => {
        const entries = [...(table[tier] || [])];
        if (entries.some((entry) => entry.ref.toLowerCase() === String(ref).toLowerCase())) {
          return;
        }
        entries.push({ ref: String(ref), pinned: false });
        table[tier] = entries;
      });
    },
    onResetEdit() {
      const models = lastState ? lastState.models : null;
      if (!models) {
        return;
      }
      editTable = initialRoutingEditTable(
        models.routingTable ? models.routingTable.assignments : {},
        models.routingCandidates ? models.routingCandidates.pins : {},
        ROUTING_TIERS
      );
      editDirty = false;
      if (lastState) {
        lastState = { ...lastState, editTable };
        renderContent(lastState);
      }
    },
    onSaveAsPins(pins) {
      openSaveAsPinsDialog(pins);
    },
    onApplyOnce(changed) {
      openApplyOnceDialog(changed);
    },
  };

  function openAutoApproveDialog(nextEnabled) {
    openRoutingDecision({
      family: DECISION_FAMILIES.ROUTING_AUTO_APPROVE,
      payload: buildRoutingAutoApprovePayload(nextEnabled ? "on" : "off"),
    });
  }

  function renderContent(state) {
    container.replaceChildren(
      renderRoutingSection(state.models, {
        autoApproveState: state.autoApprove,
        onApproveProposal: openApproveProposalDialog,
        onRejectProposal: openRejectProposalDialog,
        onRestoreVersion: openRestoreVersionDialog,
        onDeactivateTable: openDeactivateTableDialog,
        onToggleAutoApprove: openAutoApproveDialog,
        onReviewNow: openReviewOperationDialog,
        onSetup: openSetupOperationDialog,
      }),
      renderEditTableSection(state, editHandlers),
      renderModelOperationsSection({
        onSync: openSyncOperationDialog,
        onMeasure: openMeasureOperationDialog,
        onProbe: openProbeOperationDialog,
        onResearch: openResearchOperationDialog,
        onEvidence: openEvidenceOperationDialog,
        onSetup: openSetupOperationDialog,
        onPropose: openProposeOperationDialog,
        onDispatch: openDispatchOperationDialog,
        lastOpResult,
        onDismissResult: () => {
          lastOpResult = null;
          if (lastState) {
            renderContent(lastState);
          }
        },
      }),
      renderAdvisorAndDiscoverySection(state.agents, {
        onSync: openSyncOperationDialog,
      }),
      renderCatalogueSection(state.models)
    );
  }

  function renderError() {
    const banner = errorBanner(t("models.loadErrorTitle"), t("models.loadErrorBody"), () =>
      load({ userTriggered: true })
    );
    if (lastState) {
      renderContent(lastState);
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
      const [modelsRaw, agentsRaw, statusRaw, projectsRaw] = await Promise.all([
        getModels({ signal: controller.signal }),
        getAgents({ signal: controller.signal }),
        getStatus({ signal: controller.signal }).catch(() => null),
        getProjects({ signal: controller.signal }).catch(() => null),
      ]);
      if (destroyed || activeController !== controller) {
        return;
      }

      const models = mapModelsDocument(modelsRaw);
      const autoApprove = models.autoApprove || extractStatusAutoApprove(statusRaw);
      if (!editDirty) {
        editTable = initialRoutingEditTable(
          models.routingTable ? models.routingTable.assignments : {},
          models.routingCandidates ? models.routingCandidates.pins : {},
          ROUTING_TIERS
        );
      }
      lastState = {
        models,
        agents: mapAgentsDocument(agentsRaw),
        autoApprove,
        projects: projectsRaw ? mapProjectsDocument(projectsRaw).projects : [],
        editTable,
      };
      updatedLabel.textContent = t("common.updatedAt", { time: formatTime(new Date()) });
      renderContent(lastState);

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

  container.replaceChildren(skeleton({ rows: 6, label: t("models.loading") }));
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
