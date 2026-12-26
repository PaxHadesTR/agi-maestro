/**
 * Badge component (docs/gui-design.md).
 *
 * Status is never colour alone: severity and state badges pair a word with an icon.
 */

import { icon } from "./icon.js";
import { t } from "../i18n.js";

const VALID_TONES = new Set(["neutral", "danger", "warning", "success", "info", "accent"]);

/**
 * @param {string} text
 * @param {{tone?: string, icon?: string, className?: string}} [options]
 * @returns {HTMLSpanElement}
 */
export function badge(text, options = {}) {
  const tone = VALID_TONES.has(options.tone) ? options.tone : "neutral";
  const el = document.createElement("span");
  el.className = `agm-badge agm-badge--${tone}${options.className ? ` ${options.className}` : ""}`;

  if (options.icon) {
    el.appendChild(icon(options.icon, { size: 16 }));
  }

  const label = document.createElement("span");
  label.textContent = text;
  el.appendChild(label);

  return el;
}

/**
 * Severity badge following the design system's canonical mapping:
 * High = danger + alert-triangle, Medium = warning + alert-circle, Low = info + info-circle.
 */
export function severityBadge(severity, customLabel) {
  const normalized = String(severity || "").toLowerCase();
  if (normalized === "high" || normalized === "critical") {
    return badge(customLabel || t("severity.high"), { tone: "danger", icon: "alert-triangle" });
  }
  if (normalized === "medium") {
    return badge(customLabel || t("severity.medium"), { tone: "warning", icon: "alert-circle" });
  }
  return badge(customLabel || t("severity.low"), { tone: "info", icon: "info-circle" });
}
