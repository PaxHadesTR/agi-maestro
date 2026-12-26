/**
 * Toast notification component (docs/gui-design.md).
 *
 * Bottom-left, 4 seconds default, one at a time, polite aria-live region.
 * Never used for errors that require an action (those stay inline on the page).
 */

import { button } from "./button.js";
import { icon } from "./icon.js";
import { t } from "../i18n.js";

const TONE_ICON = {
  info: "info-circle",
  success: "check",
  warning: "alert-circle",
  danger: "alert-triangle",
};

let regionEl = null;
let dismissTimer = null;

function ensureRegion() {
  if (regionEl && document.body.contains(regionEl)) {
    return regionEl;
  }
  regionEl = document.createElement("div");
  regionEl.className = "agm-toast-region";
  regionEl.setAttribute("role", "status");
  regionEl.setAttribute("aria-live", "polite");
  regionEl.setAttribute("aria-atomic", "true");
  document.body.appendChild(regionEl);
  return regionEl;
}

export function clearToast() {
  if (dismissTimer !== null) {
    window.clearTimeout(dismissTimer);
    dismissTimer = null;
  }
  if (regionEl) {
    regionEl.replaceChildren();
  }
}

/**
 * Show one toast at a time in the bottom-left live region and return its element.
 *
 * @param {string} text
 * @param {{tone?: "info"|"success"|"warning"|"danger", duration?: number}} [options]
 * @returns {HTMLDivElement}
 */
export function toast(text, options = {}) {
  const tone = Object.prototype.hasOwnProperty.call(TONE_ICON, options.tone) ? options.tone : "info";
  const duration = typeof options.duration === "number" ? options.duration : 4000;

  const region = ensureRegion();
  clearToast();

  const el = document.createElement("div");
  el.className = `agm-toast agm-toast--${tone}`;

  const iconWrap = icon(TONE_ICON[tone], { size: 16, className: "agm-toast-icon" });
  el.appendChild(iconWrap);

  const msg = document.createElement("span");
  msg.className = "agm-toast-text";
  msg.textContent = text;
  el.appendChild(msg);

  const closeBtn = button(t("common.close"), {
    kind: "ghost",
    iconName: "x",
    iconOnly: true,
    ariaLabel: t("common.close"),
    onClick: () => clearToast(),
  });
  el.appendChild(closeBtn);

  region.appendChild(el);

  if (duration > 0) {
    dismissTimer = window.setTimeout(() => {
      clearToast();
    }, duration);
  }

  return el;
}
