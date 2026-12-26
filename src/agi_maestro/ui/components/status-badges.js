/**
 * Canonical status, health, severity and approval badges (docs/gui-design.md).
 *
 * Status is never colour alone: every badge pairs a translated label with an icon.
 */

import { badge, severityBadge } from "./badge.js";
import { t } from "../i18n.js";

export { severityBadge };

export function projectHealthBadge(healthStatus) {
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

export function enabledBadge(enabled) {
  return enabled
    ? badge(t("status.enabled"), { tone: "success", icon: "check" })
    : badge(t("status.disabled"), { tone: "neutral", icon: "x" });
}

export function runStatusBadge(status) {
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

export function jobStateBadge(state) {
  switch (String(state || "").toUpperCase()) {
    case "QUEUED":
      return badge(t("jobState.queued"), { tone: "info", icon: "info-circle" });
    case "RUNNING":
      return badge(t("jobState.running"), { tone: "accent", icon: "refresh" });
    case "WAITING":
      return badge(t("jobState.waiting"), { tone: "warning", icon: "alert-circle" });
    case "SUCCEEDED":
      return badge(t("jobState.succeeded"), { tone: "success", icon: "check" });
    case "FAILED":
      return badge(t("jobState.failed"), { tone: "danger", icon: "alert-triangle" });
    case "CANCELLED":
      return badge(t("jobState.cancelled"), { tone: "neutral", icon: "x" });
    case "NEEDS_ATTENTION":
      return badge(t("jobState.needsAttention"), { tone: "warning", icon: "alert-triangle" });
    default:
      return badge(String(state || t("common.unknown")), { tone: "neutral", icon: "info-circle" });
  }
}

export function findingSeverityBadge(severity) {
  const norm = String(severity || "").toUpperCase();
  if (norm === "CRITICAL") {
    return badge(t("severity.critical"), { tone: "danger", icon: "alert-triangle" });
  }
  return severityBadge(norm);
}

export function findingStatusBadge(lifecycle, verificationStatus, activeDecision) {
  const decision = String(activeDecision || "").toUpperCase();
  const lc = String(lifecycle || "").toUpperCase();
  const ver = String(verificationStatus || "").toUpperCase();

  if (decision === "APPLY") {
    return badge(t("findingStatus.apply"), { tone: "success", icon: "check" });
  }
  if (decision === "DEFER") {
    return badge(t("findingStatus.deferred"), { tone: "warning", icon: "alert-circle" });
  }
  if (decision === "DISMISS" || lc === "DISMISSED") {
    return badge(t("findingStatus.dismissed"), { tone: "neutral", icon: "x" });
  }
  if (decision === "SKIP") {
    return badge(t("findingStatus.skipped"), { tone: "neutral", icon: "info-circle" });
  }
  if (lc === "SUPPRESSED") {
    return badge(t("findingStatus.suppressed"), { tone: "neutral", icon: "info-circle" });
  }
  if (lc === "FIXED" || lc === "RESOLVED") {
    return badge(t("findingStatus.fixed"), { tone: "success", icon: "check" });
  }
  if (lc === "REJECTED" || ver === "REJECTED") {
    return badge(t("findingStatus.rejected"), { tone: "neutral", icon: "x" });
  }
  if (lc === "STALE" || ver === "STALE") {
    return badge(t("findingStatus.stale"), { tone: "warning", icon: "alert-circle" });
  }
  if (ver === "VERIFIED" || ver === "CONFIRMED") {
    return badge(t("findingStatus.verified"), { tone: "success", icon: "check" });
  }
  if (ver === "PARTIALLY_VERIFIED" || ver === "PARTIALLY_CONFIRMED") {
    return badge(t("findingStatus.partial"), { tone: "warning", icon: "alert-circle" });
  }
  if (ver === "UNVERIFIABLE") {
    return badge(t("findingStatus.unverifiable"), { tone: "warning", icon: "alert-circle" });
  }
  if (ver === "CANDIDATE") {
    return badge(t("findingStatus.candidate"), { tone: "info", icon: "info-circle" });
  }
  return badge(t("findingStatus.open"), { tone: "warning", icon: "alert-circle" });
}

export function evidenceClassBadge(evidenceClass) {
  const code = String(evidenceClass || "").toUpperCase();
  switch (code) {
    case "E1":
      return badge("E1", { tone: "success", icon: "check" });
    case "E2":
      return badge("E2", { tone: "accent", icon: "info-circle" });
    case "E3":
      return badge("E3", { tone: "warning", icon: "alert-circle" });
    case "E4":
      return badge("E4", { tone: "info", icon: "info-circle" });
    default:
      return badge(code || t("common.unknown"), { tone: "neutral", icon: "info-circle" });
  }
}

export function contextStateBadge(state) {
  switch (String(state || "").toLowerCase()) {
    case "ready":
      return badge(t("contextState.ready"), { tone: "success", icon: "check" });
    case "stale":
      return badge(t("contextState.stale"), { tone: "warning", icon: "alert-triangle" });
    case "none":
      return badge(t("contextState.none"), { tone: "neutral", icon: "info-circle" });
    default:
      return badge(String(state || t("common.unknown")), { tone: "neutral", icon: "info-circle" });
  }
}

export function benchmarkStatusBadge(status) {
  const norm = String(status || "").toLowerCase();
  if (norm === "pass" || norm === "passed" || norm === "ok" || norm === "improved") {
    return badge(
      norm === "improved" ? t("benchStatus.improved") : t("benchStatus.pass"),
      {
        tone: "success",
        icon: "check",
      }
    );
  }
  if (norm === "regression" || norm === "regressed" || norm === "fail" || norm === "failed") {
    return badge(t("benchStatus.regression"), { tone: "danger", icon: "alert-triangle" });
  }
  if (norm === "budget_exceeded" || norm === "over_budget") {
    return badge(t("benchStatus.budgetExceeded"), { tone: "warning", icon: "alert-triangle" });
  }
  if (norm === "unmeasured" || norm === "inconclusive" || norm === "noisy") {
    return badge(t("benchStatus.unmeasured"), { tone: "neutral", icon: "info-circle" });
  }
  return badge(String(status || t("common.unknown")), { tone: "neutral", icon: "info-circle" });
}

export function repoApprovalBadge(state) {
  switch (String(state || "").toLowerCase()) {
    case "approved":
      return badge(t("approvalState.approved"), { tone: "success", icon: "check" });
    case "pending":
      return badge(t("approvalState.pending"), { tone: "warning", icon: "alert-circle" });
    case "changed":
      return badge(t("approvalState.changed"), { tone: "warning", icon: "alert-triangle" });
    case "absent":
      return badge(t("approvalState.absent"), { tone: "neutral", icon: "info-circle" });
    default:
      return badge(String(state || t("common.unknown")), { tone: "neutral", icon: "info-circle" });
  }
}

export function routingHealthBadge(status) {
  switch (String(status || "").toUpperCase()) {
    case "HEALTHY":
      return badge(t("health.healthy"), { tone: "success", icon: "check" });
    case "STALE":
      return badge(t("runStatus.stale"), { tone: "warning", icon: "alert-circle" });
    case "INVALID":
      return badge(t("models.healthInvalid"), { tone: "danger", icon: "alert-triangle" });
    default:
      return badge(t("health.unknown"), { tone: "neutral", icon: "info-circle" });
  }
}

export function eligibilityBadge(state) {
  const norm = String(state || "").toUpperCase();
  if (norm === "ELIGIBLE" || norm === "ALLOWED" || norm === "OK") {
    return badge(t("models.eligibilityEligible"), { tone: "success", icon: "check" });
  }
  if (norm === "WARNING" || norm === "LIMITED" || norm === "DEGRADED") {
    return badge(t("models.eligibilityLimited"), { tone: "warning", icon: "alert-circle" });
  }
  if (norm === "INELIGIBLE" || norm === "BLOCKED" || norm === "DENIED") {
    return badge(t("models.eligibilityBlocked"), { tone: "danger", icon: "alert-triangle" });
  }
  return badge(norm || t("common.unknown"), { tone: "neutral", icon: "info-circle" });
}
