/**
 * Inline error state banner with retry action (docs/gui-design.md).
 *
 * Errors that require an action stay inline on the page rather than in a toast.
 */

import { button } from "./button.js";
import { icon } from "./icon.js";
import { t } from "../i18n.js";

/**
 * @param {string} title
 * @param {string} body
 * @param {() => void} [onRetry]
 * @returns {HTMLDivElement}
 */
export function errorBanner(title, body, onRetry) {
  const banner = document.createElement("div");
  banner.className = "agm-banner agm-banner--danger";
  banner.setAttribute("role", "alert");
  banner.appendChild(icon("alert-triangle", { size: 16 }));

  const bar = document.createElement("div");
  bar.className = "agm-banner-content";

  const row = document.createElement("div");
  row.className = "agm-error-bar";

  const textCol = document.createElement("div");
  const titleEl = document.createElement("div");
  titleEl.className = "agm-banner-title";
  titleEl.textContent = title;
  textCol.appendChild(titleEl);

  if (body) {
    const bodyEl = document.createElement("div");
    bodyEl.textContent = body;
    textCol.appendChild(bodyEl);
  }

  row.appendChild(textCol);

  if (typeof onRetry === "function") {
    const retryBtn = button(t("app.retry"), {
      kind: "secondary",
      iconName: "refresh",
      onClick: onRetry,
    });
    row.appendChild(retryBtn);
  }

  bar.appendChild(row);
  banner.appendChild(bar);
  return banner;
}
