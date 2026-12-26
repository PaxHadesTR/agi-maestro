/**
 * Finding detail screen (/ui/findings/<id>) (docs/gui-design.md, ADR 0018).
 *
 * Reads GET /api/v1/findings/<id> and renders:
 * - Header (title, severity, confidence, evidence class, check, status, project,
 *   run link, file pointer path:line-line with copy button)
 * - Evidence, impact and recommendation (plus structured evidence sources)
 * - Decisions timeline (oldest first, actor and channel)
 * - Merges (merged into, merged sources with role, origin, check, evidence class and lifecycle)
 * - Repairs (attempts with model, outcome, reason, plus review summary)
 * - Rechecks (tool, benchmark, UI with result and detail)
 * - Runtime evidence and Learned rank (when present)
 */

import { ApiError, getFinding } from "../api.js";
import { badge } from "../components/badge.js";
import { button } from "../components/button.js";
import { card } from "../components/card.js";
import { openDecisionDialog } from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import { errorBanner } from "../components/error-banner.js";
import { createLiveRefresh } from "../components/live-refresh.js";
import { metric, metricRow } from "../components/metric.js";
import { skeleton } from "../components/skeleton.js";
import {
  benchmarkStatusBadge,
  evidenceClassBadge,
  findingSeverityBadge,
  findingStatusBadge,
} from "../components/status-badges.js";
import { table } from "../components/table.js";
import { toast } from "../components/toast.js";
import { formatDateTime, formatNumber, formatPercent, formatTime, t } from "../i18n.js";
import {
  DECISION_FAMILIES,
  buildFindingsDecidePayload,
  buildFindingsUnmergePayload,
} from "../models/decisions.js";
import { mapFindingDetailDocument } from "../models/finding-detail.js";
import { ADVISORY_EVIDENCE_CLASS } from "../models/run.js";
import { bindRouteLink, navigate } from "../router.js";

async function copyText(text, successKey, failKey) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      toast(t(successKey), { tone: "success", duration: 2500 });
      return;
    }
  } catch {
    // Fall through to failure toast.
  }
  toast(t(failKey), { tone: "danger" });
}

function confidenceBadge(confidence) {
  const norm = String(confidence || "").toUpperCase();
  if (norm === "CONFIRMED") {
    return badge(t("findingDetail.confidenceConfirmed"), { tone: "success", icon: "check" });
  }
  if (norm === "LIKELY") {
    return badge(t("findingDetail.confidenceLikely"), { tone: "warning", icon: "alert-circle" });
  }
  return badge(norm || t("common.unknown"), { tone: "neutral", icon: "info-circle" });
}

function decisionBadge(decision) {
  const norm = String(decision || "").toUpperCase();
  if (norm === "APPLY") {
    return badge(t("findingStatus.apply"), { tone: "success", icon: "check" });
  }
  if (norm === "DISMISS") {
    return badge(t("findingStatus.dismissed"), { tone: "neutral", icon: "x" });
  }
  if (norm === "DEFER") {
    return badge(t("findingDetail.decisionDefer"), { tone: "warning", icon: "alert-circle" });
  }
  if (norm === "SKIP") {
    return badge(t("findingDetail.decisionSkip"), { tone: "neutral", icon: "info-circle" });
  }
  return badge(norm || t("common.unknown"), { tone: "info", icon: "info-circle" });
}

/**
 * What the four decision buttons may do for one finding, and why not.
 *
 * `db._decision_refusal` refuses every decision on a candidate finding and `APPLY` for an advisory, an unverified
 * finding or one that is not execution-eligible. The page disables the button and says why, instead of offering a
 * button whose only answer is an English error.
 *
 * @param {object|null} finding
 * @returns {{canDecide: boolean, applyDisabled: boolean, reasonKey: string|null}}
 */
export function findingDecisionGate(finding) {
  const effectiveRunId = finding && (finding.runId || finding.lastSeenRunId || finding.firstSeenRunId);
  if (!finding || !effectiveRunId || !finding.findingId) {
    return { canDecide: false, applyDisabled: true, reasonKey: "decisions.noRunIdReason" };
  }
  const verification = String(finding.verificationStatus || "").toUpperCase();
  if (verification === "CANDIDATE") {
    return { canDecide: false, applyDisabled: true, reasonKey: "decisions.candidateReason" };
  }
  const evidenceClass = String(finding.evidenceClass || "").toUpperCase();
  if (evidenceClass === ADVISORY_EVIDENCE_CLASS) {
    return { canDecide: true, applyDisabled: true, reasonKey: "decisions.advisoryReason" };
  }
  if (verification !== "VERIFIED" && verification !== "CONFIRMED") {
    return { canDecide: true, applyDisabled: true, reasonKey: "decisions.unverifiedReason" };
  }
  if (!finding.executionEligible) {
    return { canDecide: true, applyDisabled: true, reasonKey: "decisions.notEligibleReason" };
  }
  return { canDecide: true, applyDisabled: false, reasonKey: null };
}

function channelLabel(channel) {
  if (!channel) {
    return null;
  }
  switch (String(channel).toLowerCase()) {
    case "gui":
      return t("findingDetail.channelGui");
    case "terminal":
      return t("findingDetail.channelTerminal");
    case "chat":
      return t("findingDetail.channelChat");
    case "advisor":
      return t("findingDetail.channelAdvisor");
    case "policy":
      return t("findingDetail.channelPolicy");
    default:
      return null;
  }
}

/**
 * The codes the repair loop records, in the owner's language: the attempt outcomes (`repair.py`), the tool,
 * benchmark and UI recheck results (`benchmarks/recheck.py`, `runtime_context/ui_recheck.py`), and the review's
 * verdicts. A code this build does not know is shown as the server wrote it, never behind a wrong sentence.
 */
const REPAIR_OUTCOME_KEYS = Object.freeze({
  VERIFIED: "findingDetail.repairOutcomeVerified",
  ESTABLISHED: "findingDetail.repairOutcomeEstablished",
  DISPATCH_FAILED: "findingDetail.repairOutcomeDispatchFailed",
  VIOLATION: "findingDetail.repairOutcomeViolation",
  REGRESSION: "findingDetail.repairOutcomeRegression",
  NOT_RED: "findingDetail.repairOutcomeNotRed",
  REPRO_STILL_RED: "findingDetail.repairOutcomeReproStillRed",
  REPRO_CHANGED: "findingDetail.repairOutcomeReproChanged",
  REVIEW_REJECTED: "findingDetail.repairOutcomeReviewRejected",
  REVIEW_UNAVAILABLE: "findingDetail.repairOutcomeReviewUnavailable",
  TOOL_STILL_FINDS: "findingDetail.recheckToolStillFinds",
  TOOL_NEW_HIT: "findingDetail.recheckToolNewHit",
  TOOL_UNVERIFIED: "findingDetail.recheckToolUnverified",
  BENCH_STILL_SLOW: "findingDetail.recheckBenchStillSlow",
  BENCH_UNVERIFIED: "findingDetail.recheckBenchUnverified",
  UI_STILL_FAILS: "findingDetail.recheckUiStillFails",
  UI_NEW_HIT: "findingDetail.recheckUiNewHit",
  UI_UNVERIFIED: "findingDetail.recheckUiUnverified",
});

const RECHECK_STATUS_KEYS = Object.freeze({
  PASSED: "findingDetail.recheckPassed",
  TOOL_STILL_FINDS: "findingDetail.recheckToolStillFinds",
  TOOL_NEW_HIT: "findingDetail.recheckToolNewHit",
  TOOL_UNVERIFIED: "findingDetail.recheckToolUnverified",
  BENCH_STILL_SLOW: "findingDetail.recheckBenchStillSlow",
  BENCH_UNVERIFIED: "findingDetail.recheckBenchUnverified",
  UI_STILL_FAILS: "findingDetail.recheckUiStillFails",
  UI_NEW_HIT: "findingDetail.recheckUiNewHit",
  UI_UNVERIFIED: "findingDetail.recheckUiUnverified",
});

const REVIEW_VERDICT_KEYS = Object.freeze({
  APPROVE: "findingDetail.verdictApprove",
  CHANGES: "findingDetail.verdictChanges",
  REJECT: "findingDetail.verdictReject",
  UNAVAILABLE: "findingDetail.verdictUnavailable",
});

function codeLabel(keys, code) {
  const norm = String(code === null || code === undefined ? "" : code).trim().toUpperCase();
  if (!norm || !Object.prototype.hasOwnProperty.call(keys, norm)) {
    return "";
  }
  return t(keys[norm]);
}

export function repairOutcomeLabel(outcome) {
  return codeLabel(REPAIR_OUTCOME_KEYS, outcome);
}

export function recheckStatusLabel(status) {
  return codeLabel(RECHECK_STATUS_KEYS, status);
}

export function repairVerdictLabel(verdict) {
  return codeLabel(REVIEW_VERDICT_KEYS, verdict);
}

function repairOutcomeBadge(outcome) {
  const norm = String(outcome || "").toUpperCase();
  const label = repairOutcomeLabel(outcome) || norm || t("common.unknown");
  if (norm === "VERIFIED" || norm === "FIXED" || norm === "PASSED" || norm === "COMPLETED") {
    return badge(label, { tone: "success", icon: "check" });
  }
  if (
    norm.includes("FAIL") ||
    norm.includes("ERROR") ||
    norm.includes("REJECT") ||
    norm.includes("ABORT")
  ) {
    return badge(label, { tone: "danger", icon: "alert-triangle" });
  }
  if (norm.includes("PENDING") || norm.includes("WAIT") || norm.includes("PARTIAL")) {
    return badge(label, { tone: "warning", icon: "alert-circle" });
  }
  return badge(label, { tone: "neutral", icon: "info-circle" });
}

function recheckKindBadge(kind) {
  switch (String(kind || "").toLowerCase()) {
    case "tool":
      return badge(t("findingDetail.recheckKindTool"), { tone: "accent", icon: "server" });
    case "benchmark":
      return badge(t("findingDetail.recheckKindBenchmark"), { tone: "info", icon: "chart-bar" });
    case "ui":
      return badge(t("findingDetail.recheckKindUi"), { tone: "info", icon: "globe" });
    default:
      return badge(String(kind || t("common.unknown")), { tone: "neutral", icon: "info-circle" });
  }
}

function recheckResultBadge(status) {
  const norm = String(status || "").toLowerCase();
  const label = recheckStatusLabel(status) || status;
  if (norm === "passed" || norm === "pass" || norm === "fixed" || norm === "ok" || norm === "clear") {
    return badge(label, { tone: "success", icon: "check" });
  }
  if (
    norm.includes("still_finds") ||
    norm.includes("fail") ||
    norm.includes("error") ||
    norm.includes("regression")
  ) {
    return badge(label, { tone: "danger", icon: "alert-triangle" });
  }
  if (norm.includes("skip") || norm.includes("unavailable") || norm.includes("noisy")) {
    return badge(label, { tone: "warning", icon: "alert-circle" });
  }
  return benchmarkStatusBadge(status);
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

function renderJsonPre(obj) {
  const pre = document.createElement("pre");
  pre.className = "agm-md-pre";
  const code = document.createElement("code");
  code.className = "agm-md-code";
  try {
    code.textContent = JSON.stringify(obj, null, 2);
  } catch {
    code.textContent = String(obj);
  }
  pre.appendChild(code);
  return pre;
}

function formatDetailSummary(detail) {
  if (!detail || typeof detail !== "object") {
    return t("common.none");
  }
  const entries = Object.entries(detail).filter(([, v]) => v !== null && v !== undefined && v !== "");
  if (entries.length === 0) {
    return t("common.none");
  }
  return entries
    .map(([key, val]) => {
      const rendered = Array.isArray(val)
        ? val.join(", ")
        : typeof val === "object"
          ? JSON.stringify(val)
          : String(val);
      return `${key}: ${rendered}`;
    })
    .join(" · ");
}

function renderHeaderCard(finding, onDecide) {
  const titleEl = document.createElement("h2");
  titleEl.className = "agm-detail-title";
  titleEl.textContent = finding.title || finding.findingId;

  const badges = document.createElement("div");
  badges.className = "agm-inline-badges";
  badges.appendChild(findingSeverityBadge(finding.severity));
  if (finding.confidence) {
    badges.appendChild(confidenceBadge(finding.confidence));
  }
  if (finding.evidenceClass) {
    badges.appendChild(evidenceClassBadge(finding.evidenceClass));
  }
  if (finding.checkId) {
    badges.appendChild(badge(finding.checkId, { tone: "neutral", icon: "bug" }));
  }
  badges.appendChild(
    findingStatusBadge(finding.lifecycle, finding.verificationStatus, finding.activeDecision)
  );

  const dl = document.createElement("dl");
  dl.className = "agm-kv-list agm-kv-list--compact";
  dl.appendChild(kvRow(t("findingDetail.fieldFindingId"), finding.findingId, true));

  if (finding.projectKey) {
    const projLink = document.createElement("a");
    projLink.className = "agm-table-link agm-mono";
    projLink.textContent = finding.projectKey;
    bindRouteLink(projLink, `/ui/projects/${encodeURIComponent(finding.projectKey)}`);
    dl.appendChild(kvRow(t("findings.colProject"), projLink));
  }

  if (finding.runId) {
    const runLink = document.createElement("a");
    runLink.className = "agm-table-link agm-mono";
    runLink.textContent = finding.runId;
    bindRouteLink(
      runLink,
      `/ui/runs/${encodeURIComponent(finding.runId)}#finding-${encodeURIComponent(finding.findingId)}`
    );
    dl.appendChild(kvRow(t("findingDetail.fieldRun"), runLink));
  }

  if (finding.filePointer && finding.filePointer.formatted) {
    const fpWrap = document.createElement("span");
    fpWrap.className = "agm-id-copy";
    const fpCode = document.createElement("code");
    fpCode.className = "agm-mono";
    fpCode.textContent = finding.filePointer.formatted;
    const copyBtn = button(t("findingDetail.copyFilePointer"), {
      kind: "ghost",
      iconName: "copy",
      iconOnly: true,
      ariaLabel: t("findingDetail.copyFilePointer"),
      title: t("findingDetail.copyFilePointer"),
      className: "agm-copy-btn",
      onClick: () =>
        copyText(
          finding.filePointer.formatted,
          "findingDetail.filePointerCopied",
          "findingDetail.filePointerCopyFailed"
        ),
    });
    fpWrap.appendChild(fpCode);
    fpWrap.appendChild(copyBtn);
    dl.appendChild(kvRow(t("findingDetail.fieldFilePointer"), fpWrap));
  } else {
    dl.appendChild(kvRow(t("findingDetail.fieldFilePointer"), t("common.none")));
  }

  if (finding.filePointer && finding.filePointer.symbol) {
    dl.appendChild(kvRow(t("findingDetail.fieldSymbol"), finding.filePointer.symbol, true));
  }
  if (finding.category) {
    const catText = finding.subcategory && finding.subcategory !== finding.category
      ? `${finding.category} / ${finding.subcategory}`
      : finding.category;
    dl.appendChild(kvRow(t("findingDetail.fieldCategory"), catText));
  }
  if (finding.verifiedAt) {
    dl.appendChild(kvRow(t("findingDetail.fieldVerifiedAt"), formatDateTime(finding.verifiedAt)));
  }

  const actionsWrap = document.createElement("div");
  actionsWrap.className = "agm-finding-actions";
  actionsWrap.setAttribute("role", "group");
  actionsWrap.setAttribute("aria-label", t("decisions.findingActionsLabel"));

  const gate = findingDecisionGate(finding);
  const canDecide = gate.canDecide;
  actionsWrap.appendChild(
    button(t("decisions.apply"), {
      kind: "primary",
      iconName: "check",
      disabled: gate.applyDisabled,
      onClick: () => onDecide(finding, "APPLY"),
    })
  );
  actionsWrap.appendChild(
    button(t("decisions.defer"), {
      kind: "secondary",
      iconName: "alert-circle",
      disabled: !canDecide,
      onClick: () => onDecide(finding, "DEFER"),
    })
  );
  actionsWrap.appendChild(
    button(t("decisions.dismiss"), {
      kind: "danger",
      iconName: "x",
      disabled: !canDecide,
      onClick: () => onDecide(finding, "DISMISS"),
    })
  );
  actionsWrap.appendChild(
    button(t("decisions.skip"), {
      kind: "secondary",
      iconName: "chevron-right",
      disabled: !canDecide,
      onClick: () => onDecide(finding, "SKIP"),
    })
  );

  if (gate.reasonKey) {
    const reason = document.createElement("span");
    reason.className = "agm-section-meta";
    reason.textContent = t(gate.reasonKey);
    actionsWrap.appendChild(reason);
  }

  return card([titleEl, badges, dl, actionsWrap], { className: "agm-engine-card", tag: "section" });
}

function renderEvidenceSection(finding) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("findingDetail.evidenceHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const blocks = [];

  if (finding.evidence) {
    const evBlock = document.createElement("div");
    evBlock.className = "agm-detail-block";
    const h = document.createElement("h3");
    h.textContent = t("findingDetail.evidenceLabel");
    const pre = document.createElement("pre");
    pre.className = "agm-md-pre";
    const code = document.createElement("code");
    code.className = "agm-md-code";
    code.textContent = finding.evidence;
    pre.appendChild(code);
    evBlock.appendChild(h);
    evBlock.appendChild(pre);
    blocks.push(evBlock);
  }

  if (finding.impact) {
    const impBlock = document.createElement("div");
    impBlock.className = "agm-detail-block";
    const h = document.createElement("h3");
    h.textContent = t("findingDetail.impactLabel");
    const p = document.createElement("p");
    p.className = "agm-detail-prose";
    p.textContent = finding.impact;
    impBlock.appendChild(h);
    impBlock.appendChild(p);
    blocks.push(impBlock);
  }

  if (finding.recommendation) {
    const recBlock = document.createElement("div");
    recBlock.className = "agm-detail-block";
    const h = document.createElement("h3");
    h.textContent = t("findingDetail.recommendationLabel");
    const p = document.createElement("p");
    p.className = "agm-detail-prose";
    p.textContent = finding.recommendation;
    recBlock.appendChild(h);
    recBlock.appendChild(p);
    blocks.push(recBlock);
  }

  if (finding.acceptanceCriteria) {
    const accBlock = document.createElement("div");
    accBlock.className = "agm-detail-block";
    const h = document.createElement("h3");
    h.textContent = t("findingDetail.acceptanceLabel");
    const p = document.createElement("p");
    p.className = "agm-detail-prose";
    p.textContent = finding.acceptanceCriteria;
    accBlock.appendChild(h);
    accBlock.appendChild(p);
    blocks.push(accBlock);
  }

  if (finding.technicalRationale) {
    const ratBlock = document.createElement("div");
    ratBlock.className = "agm-detail-block";
    const h = document.createElement("h3");
    h.textContent = t("findingDetail.rationaleLabel");
    const p = document.createElement("p");
    p.className = "agm-detail-prose";
    p.textContent = finding.technicalRationale;
    ratBlock.appendChild(h);
    ratBlock.appendChild(p);
    blocks.push(ratBlock);
  }

  const sources = finding.evidenceSources || {};
  const sourceSpecs = [
    { key: "tool", label: t("findingDetail.sourceTool"), data: sources.tool },
    { key: "repro", label: t("findingDetail.sourceRepro"), data: sources.repro },
    { key: "benchmark", label: t("findingDetail.sourceBenchmark"), data: sources.benchmark },
  ];
  for (const src of sourceSpecs) {
    if (src.data) {
      const srcBlock = document.createElement("div");
      srcBlock.className = "agm-detail-block";
      const h = document.createElement("h3");
      h.textContent = src.label;
      srcBlock.appendChild(h);
      srcBlock.appendChild(renderJsonPre(src.data));
      blocks.push(srcBlock);
    }
  }

  if (blocks.length === 0) {
    section.appendChild(
      empty(t("findingDetail.evidenceEmptyTitle"), t("findingDetail.evidenceEmptyBody"), null, {
        iconName: "info-circle",
      })
    );
  } else {
    section.appendChild(card(blocks, { className: "agm-engine-card", tag: "div" }));
  }

  return section;
}

function renderDecisionsSection(finding) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("findingDetail.decisionsHeading");
  head.appendChild(heading);
  const meta = document.createElement("span");
  meta.className = "agm-section-meta";
  meta.textContent = t("findingDetail.decisionsOrderNote");
  head.appendChild(meta);
  section.appendChild(head);

  if (!finding.decisions || finding.decisions.length === 0) {
    section.appendChild(
      empty(t("findingDetail.decisionsEmptyTitle"), t("findingDetail.decisionsEmptyBody"), null, {
        iconName: "list-check",
      })
    );
    return section;
  }

  const ol = document.createElement("ol");
  ol.className = "agm-timeline";

  for (const item of finding.decisions) {
    const li = document.createElement("li");
    li.className = item.superseded ? "agm-timeline-item agm-timeline-item--muted" : "agm-timeline-item";

    const top = document.createElement("div");
    top.className = "agm-timeline-head";

    const leftBadges = document.createElement("div");
    leftBadges.className = "agm-inline-badges";
    leftBadges.appendChild(decisionBadge(item.decision));
    const chanLabel = channelLabel(item.channel);
    if (chanLabel) {
      leftBadges.appendChild(badge(chanLabel, { tone: "neutral", icon: "info-circle" }));
    }
    if (item.superseded) {
      leftBadges.appendChild(
        badge(t("findingDetail.decisionSuperseded"), { tone: "neutral", icon: "x" })
      );
    }

    const rightMeta = document.createElement("div");
    rightMeta.className = "agm-timeline-meta";
    const metaParts = [];
    if (item.actor) {
      metaParts.push(t("findingDetail.decisionActor", { actor: item.actor }));
    }
    if (item.createdAt) {
      metaParts.push(formatDateTime(item.createdAt));
    }
    rightMeta.textContent = metaParts.join(" · ");

    top.appendChild(leftBadges);
    top.appendChild(rightMeta);
    li.appendChild(top);

    if (item.note) {
      const noteEl = document.createElement("p");
      noteEl.className = "agm-timeline-note";
      noteEl.textContent = item.note;
      li.appendChild(noteEl);
    }

    if (item.runId) {
      const runMeta = document.createElement("div");
      runMeta.className = "agm-list-meta";
      const runLink = document.createElement("a");
      runLink.className = "agm-meta-link agm-mono";
      runLink.textContent = item.runId;
      bindRouteLink(runLink, `/ui/runs/${encodeURIComponent(item.runId)}`);
      runMeta.appendChild(runLink);
      li.appendChild(runMeta);
    }

    ol.appendChild(li);
  }

  section.appendChild(card(ol, { tag: "div" }));
  return section;
}

function mergeRoleBadge(role) {
  switch (String(role || "").toLowerCase()) {
    case "survivor":
      return badge(t("findingDetail.mergeRoleSurvivor"), { tone: "accent", icon: "check" });
    case "merged":
      return badge(t("findingDetail.mergeRoleMerged"), { tone: "neutral", icon: "info-circle" });
    default:
      return role ? badge(String(role), { tone: "neutral", icon: "info-circle" }) : t("common.none");
  }
}

function mergeOriginBadge(origin) {
  switch (String(origin || "").toLowerCase()) {
    case "agent":
      return badge(t("findingDetail.mergeOriginAgent"), { tone: "info", icon: "cpu" });
    case "tool":
      return badge(t("findingDetail.mergeOriginTool"), { tone: "neutral", icon: "server" });
    default:
      return origin ? badge(String(origin), { tone: "neutral", icon: "info-circle" }) : t("common.none");
  }
}

function renderMergesSection(finding, onUnmerge) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const merges = finding.merges || { into: null, method: "", from: [] };
  const hasInto = Boolean(merges.into);
  const hasFrom = Array.isArray(merges.from) && merges.from.length > 0;

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("findingDetail.mergesHeading");
  head.appendChild(heading);
  if (hasFrom && !hasInto && typeof onUnmerge === "function") {
    head.appendChild(
      button(t("findingDetail.unmerge"), {
        kind: "secondary",
        iconName: "refresh",
        onClick: () => onUnmerge(finding),
      })
    );
  }
  section.appendChild(head);

  if (!hasInto && !hasFrom) {
    section.appendChild(
      empty(t("findingDetail.mergesEmptyTitle"), t("findingDetail.mergesEmptyBody"), null, {
        iconName: "info-circle",
      })
    );
    return section;
  }

  const children = [];
  const dl = document.createElement("dl");
  dl.className = "agm-kv-list agm-kv-list--compact";

  if (hasInto) {
    const intoLink = document.createElement("a");
    intoLink.className = "agm-table-link agm-mono";
    intoLink.textContent = merges.into;
    bindRouteLink(intoLink, `/ui/findings/${encodeURIComponent(merges.into)}`);
    dl.appendChild(kvRow(t("findingDetail.mergedInto"), intoLink));
  }
  if (merges.method) {
    dl.appendChild(kvRow(t("findingDetail.mergeMethod"), merges.method, true));
  }
  if (dl.childElementCount > 0) {
    children.push(card(dl, { tag: "div" }));
  }

  if (hasFrom) {
    const fromHeading = document.createElement("h3");
    fromHeading.textContent = t("findingDetail.mergedFromHeading");
    children.push(fromHeading);

    const columns = [
      {
        key: "findingId",
        label: t("findingDetail.colSourceId"),
        mono: true,
        render: (row) => {
          if (!row.findingId) {
            return t("common.none");
          }
          const link = document.createElement("a");
          link.className = "agm-table-link agm-mono";
          link.textContent = row.findingId;
          bindRouteLink(link, `/ui/findings/${encodeURIComponent(row.findingId)}`);
          return link;
        },
      },
      {
        key: "role",
        label: t("findingDetail.colSourceRole"),
        render: (row) => mergeRoleBadge(row.role),
      },
      {
        key: "origin",
        label: t("findingDetail.colSourceOrigin"),
        render: (row) => mergeOriginBadge(row.origin),
      },
      {
        key: "checkId",
        label: t("findings.colCheck"),
        mono: true,
        render: (row) => row.checkId || t("common.none"),
      },
      {
        key: "evidenceClass",
        label: t("findings.colEvidence"),
        render: (row) => (row.evidenceClass ? evidenceClassBadge(row.evidenceClass) : t("common.none")),
      },
      {
        key: "lifecycle",
        label: t("projectDetail.colStatus"),
        render: (row) => (row.lifecycle ? findingStatusBadge(row.lifecycle, "", null) : t("common.none")),
      },
    ];
    children.push(
      table(columns, merges.from, {
        ariaLabel: t("findingDetail.mergedFromHeading"),
        stickyHeader: false,
      })
    );
  }

  for (const child of children) {
    section.appendChild(child);
  }
  return section;
}

function renderRepairsSection(finding) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("findingDetail.repairsHeading");
  head.appendChild(heading);
  section.appendChild(head);

  if (!finding.repairs || finding.repairs.length === 0) {
    section.appendChild(
      empty(t("findingDetail.repairsEmptyTitle"), t("findingDetail.repairsEmptyBody"), null, {
        iconName: "refresh",
      })
    );
    return section;
  }

  for (const repair of finding.repairs) {
    const cardChildren = [];

    const summaryBar = document.createElement("div");
    summaryBar.className = "agm-engine-summary";

    const left = document.createElement("div");
    left.className = "agm-inline-badges";
    const execSpan = document.createElement("span");
    execSpan.className = "agm-mono agm-engine-fact-value";
    execSpan.textContent = repair.execId || t("common.unknown");
    left.appendChild(execSpan);
    left.appendChild(repairOutcomeBadge(repair.status));
    if (repair.escalated) {
      left.appendChild(
        badge(t("findingDetail.repairEscalated"), { tone: "warning", icon: "alert-triangle" })
      );
    }

    const facts = document.createElement("div");
    facts.className = "agm-engine-facts";
    if (repair.finalWriter) {
      const chip = document.createElement("span");
      chip.className = "agm-engine-fact";
      const lbl = document.createElement("span");
      lbl.className = "agm-engine-fact-label";
      lbl.textContent = `${t("findingDetail.repairWriter")}:`;
      const val = document.createElement("span");
      val.className = "agm-engine-fact-value agm-mono";
      val.textContent = repair.finalWriter;
      chip.appendChild(lbl);
      chip.appendChild(val);
      facts.appendChild(chip);
    }
    if (repair.review && repair.review.verdict) {
      const chip = document.createElement("span");
      chip.className = "agm-engine-fact";
      const lbl = document.createElement("span");
      lbl.className = "agm-engine-fact-label";
      lbl.textContent = `${t("findingDetail.repairReview")}:`;
      const val = document.createElement("span");
      val.className = "agm-engine-fact-value";
      const verdict = repairVerdictLabel(repair.review.verdict) || repair.review.verdict;
      val.textContent = repair.review.reviewer ? `${verdict} (${repair.review.reviewer})` : verdict;
      chip.appendChild(lbl);
      chip.appendChild(val);
      facts.appendChild(chip);
    }
    if (repair.updatedAt) {
      const chip = document.createElement("span");
      chip.className = "agm-engine-fact";
      chip.textContent = formatDateTime(repair.updatedAt);
      facts.appendChild(chip);
    }

    summaryBar.appendChild(left);
    summaryBar.appendChild(facts);
    cardChildren.push(summaryBar);

    if (repair.attempts && repair.attempts.length > 0) {
      const attemptCols = [
        {
          key: "attempt",
          label: t("findingDetail.colAttempt"),
          numeric: true,
          render: (row) => (row.attempt !== null ? formatNumber(row.attempt) : "—"),
        },
        {
          key: "model",
          label: t("findingDetail.colModel"),
          mono: true,
          render: (row) => row.model || t("common.none"),
        },
        {
          key: "outcome",
          label: t("findingDetail.colOutcome"),
          render: (row) => repairOutcomeBadge(row.outcome),
        },
        {
          key: "reason",
          label: t("findingDetail.colReason"),
          wrap: true,
          render: (row) => row.reason || t("common.none"),
        },
      ];
      cardChildren.push(
        table(attemptCols, repair.attempts, {
          ariaLabel: t("findingDetail.repairsHeading"),
          showCount: false,
          stickyHeader: false,
        })
      );
    }

    section.appendChild(card(cardChildren, { className: "agm-engine-card", tag: "div" }));
  }

  return section;
}

function renderRechecksSection(finding) {
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("findingDetail.rechecksHeading");
  head.appendChild(heading);
  section.appendChild(head);

  if (!finding.rechecks || finding.rechecks.length === 0) {
    section.appendChild(
      empty(t("findingDetail.rechecksEmptyTitle"), t("findingDetail.rechecksEmptyBody"), null, {
        iconName: "check",
      })
    );
    return section;
  }

  const columns = [
    {
      key: "kind",
      label: t("findingDetail.colRecheckKind"),
      render: (row) => recheckKindBadge(row.kind),
    },
    {
      key: "status",
      label: t("findingDetail.colRecheckResult"),
      render: (row) => recheckResultBadge(row.status),
    },
    {
      key: "attempt",
      label: t("findingDetail.colAttempt"),
      numeric: true,
      render: (row) => (row.attempt !== null ? formatNumber(row.attempt) : "—"),
    },
    {
      key: "execId",
      label: t("findingDetail.colExecution"),
      mono: true,
      render: (row) => row.execId || "—",
    },
    {
      key: "detail",
      label: t("common.detail"),
      wrap: true,
      render: (row) => formatDetailSummary(row.detail),
    },
    {
      key: "at",
      label: t("findingDetail.colRecordedAt"),
      render: (row) => (row.at ? formatDateTime(row.at) : "—"),
    },
  ];

  section.appendChild(
    table(columns, finding.rechecks, {
      ariaLabel: t("findingDetail.rechecksHeading"),
      stickyHeader: false,
    })
  );
  return section;
}

function renderRuntimeEvidenceSection(finding) {
  if (!finding.runtimeSeen && !finding.runtimeWatch) {
    return null;
  }
  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("findingDetail.runtimeHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const tiles = [];
  if (finding.runtimeSeen) {
    tiles.push(
      metric(t("findingDetail.runtimeSeenCount"), formatNumber(finding.runtimeSeen.count), {
        tone: finding.runtimeSeen.count > 0 ? "warning" : "neutral",
      })
    );
    tiles.push(
      metric(
        t("findingDetail.runtimeLastSeen"),
        finding.runtimeSeen.lastSeenAt
          ? formatDateTime(finding.runtimeSeen.lastSeenAt)
          : t("common.none")
      )
    );
  }
  if (finding.runtimeWatch) {
    const watchState = finding.runtimeWatch.goneAt
      ? t("findingDetail.watchGone")
      : t("findingDetail.watchActive");
    tiles.push(
      metric(t("findingDetail.runtimeWatchState"), watchState, {
        tone: finding.runtimeWatch.goneAt ? "success" : "info",
      })
    );
  }

  const cardChildren = [];
  if (tiles.length > 0) {
    cardChildren.push(metricRow(tiles));
  }

  if (finding.runtimeWatch) {
    const dl = document.createElement("dl");
    dl.className = "agm-kv-list agm-kv-list--compact";
    if (finding.runtimeWatch.mergedAt) {
      dl.appendChild(
        kvRow(t("findingDetail.watchMergedAt"), formatDateTime(finding.runtimeWatch.mergedAt))
      );
    }
    if (finding.runtimeWatch.goneAt) {
      dl.appendChild(
        kvRow(t("findingDetail.watchGoneAt"), formatDateTime(finding.runtimeWatch.goneAt))
      );
    }
    dl.appendChild(
      kvRow(t("findingDetail.watchSignatures"), formatNumber(finding.runtimeWatch.signatures))
    );
    cardChildren.push(dl);
  }

  section.appendChild(card(cardChildren, { className: "agm-engine-card", tag: "div" }));
  return section;
}

function renderLearnedRankSection(finding) {
  const rank = finding.learnedRank;
  if (!rank || typeof rank.score !== "number") {
    return null;
  }

  const section = document.createElement("section");
  section.className = "agm-section";

  const head = document.createElement("div");
  head.className = "agm-section-head";
  const heading = document.createElement("h2");
  heading.textContent = t("findingDetail.learnedRankHeading");
  head.appendChild(heading);
  section.appendChild(head);

  const basisLabel =
    rank.basis === "project" ? t("runDetail.rankBasisProject") : t("runDetail.rankBasisGlobal");

  const tiles = metricRow([
    metric(t("findingDetail.rankScore"), formatPercent(rank.score, { isFraction: true }), {
      tone: "info",
    }),
    metric(t("findingDetail.rankBasis"), basisLabel),
    metric(
      t("findingDetail.rankProjectSamples"),
      `${formatNumber(rank.applies)} / ${formatNumber(rank.dismissals)}`,
      { detail: t("findingDetail.rankSamplesHint") }
    ),
    metric(
      t("findingDetail.rankGlobalSamples"),
      `${formatNumber(rank.globalApplies)} / ${formatNumber(rank.globalDismissals)}`,
      { detail: t("findingDetail.rankProjectTotal", { count: formatNumber(rank.projectDecisions) }) }
    ),
  ]);

  section.appendChild(card(tiles, { className: "agm-engine-card", tag: "div" }));
  return section;
}

/**
 * Mount the Finding detail screen.
 *
 * @param {{
 *   findingId: string,
 *   setHeaderActions: (nodes: HTMLElement[]) => void,
 *   setPageMeta?: (meta: {title?: string, breadcrumbs?: Array<{label: string, path: string|null}>}) => void,
 *   eventBus?: any,
 *   onDecisionsChanged?: () => void,
 * }} context
 */
export function renderFindingDetail(context) {
  const findingId = context.findingId;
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
  let state = null;
  let notFound = false;
  let activeDecisionDialog = null;

  function openFindingDecision(finding, decision) {
    const effectiveRunId = finding.runId || finding.lastSeenRunId || finding.firstSeenRunId;
    if (!effectiveRunId || !finding.findingId) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    const isDismiss = decision === "DISMISS";
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.FINDINGS_DECIDE,
      runId: effectiveRunId,
      payload: isDismiss
        ? null
        : buildFindingsDecidePayload(effectiveRunId, [finding.findingId], decision),
      requireNote: isDismiss,
      noteSummaryItems: isDismiss
        ? [
            {
              label: finding.title || finding.findingId,
              detail:
                (finding.filePointer && finding.filePointer.formatted) || finding.checkId || "",
            },
          ]
        : [],
      buildPayload: isDismiss
        ? (note) => buildFindingsDecidePayload(effectiveRunId, [finding.findingId], "DISMISS", note)
        : undefined,
      onCommitted: () => {
        if (typeof context.onDecisionsChanged === "function") {
          context.onDecisionsChanged();
        }
        if (!destroyed) {
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function openFindingUnmerge(finding) {
    if (!finding || !finding.findingId) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.FINDINGS_UNMERGE,
      payload: buildFindingsUnmergePayload(finding.findingId),
      onCommitted: () => {
        if (typeof context.onDecisionsChanged === "function") {
          context.onDecisionsChanged();
        }
        if (!destroyed) {
          load({ userTriggered: false });
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function renderNotFound() {
    const backBtn = button(t("findingDetail.backToFindings"), {
      kind: "secondary",
      iconName: "bug",
      onClick: () => navigate("/ui/findings"),
    });
    container.replaceChildren(
      empty(
        t("findingDetail.notFoundTitle", { id: findingId }),
        t("findingDetail.notFoundBody"),
        backBtn,
        { iconName: "bug" }
      )
    );
  }

  function renderView() {
    if (notFound) {
      renderNotFound();
      return;
    }
    if (!state) {
      return;
    }

    if (typeof context.setPageMeta === "function") {
      const crumbs = [];
      if (state.projectKey) {
        crumbs.push({ label: t("nav.projects"), path: "/ui/projects" });
        crumbs.push({
          label: state.projectKey,
          path: `/ui/projects/${encodeURIComponent(state.projectKey)}`,
        });
      } else {
        crumbs.push({ label: t("nav.findings"), path: "/ui/findings" });
      }
      if (state.runId) {
        crumbs.push({
          label: state.runId,
          path: `/ui/runs/${encodeURIComponent(state.runId)}`,
        });
      }
      crumbs.push({ label: state.findingId || findingId, path: null });
      context.setPageMeta({
        title: state.findingId || findingId,
        breadcrumbs: crumbs,
      });
    }

    const sections = [
      renderHeaderCard(state, openFindingDecision),
      renderEvidenceSection(state),
      renderDecisionsSection(state),
      renderMergesSection(state, openFindingUnmerge),
      renderRepairsSection(state),
      renderRechecksSection(state),
    ];

    const runtimeSec = renderRuntimeEvidenceSection(state);
    if (runtimeSec) {
      sections.push(runtimeSec);
    }
    const rankSec = renderLearnedRankSection(state);
    if (rankSec) {
      sections.push(rankSec);
    }

    container.replaceChildren(...sections);
  }

  function renderError() {
    const banner = errorBanner(
      t("findingDetail.loadErrorTitle"),
      t("findingDetail.loadErrorBody"),
      () => load({ userTriggered: true })
    );
    if (state) {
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
      const raw = await getFinding(findingId, { signal: controller.signal });
      if (destroyed || activeController !== controller) {
        return;
      }
      notFound = false;
      state = mapFindingDetailDocument(raw);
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
        notFound = true;
        state = null;
        renderNotFound();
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

  container.replaceChildren(skeleton({ metrics: 3, prose: true, rows: 4, label: t("findingDetail.loading") }));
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
