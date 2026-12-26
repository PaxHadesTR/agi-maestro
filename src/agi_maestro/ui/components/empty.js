/**
 * Empty state component (docs/gui-design.md).
 *
 * An invitation, not an apology: a title naming the space, one line, one action.
 */

import { icon } from "./icon.js";
import { t } from "../i18n.js";

/**
 * @param {string} title
 * @param {string} text
 * @param {HTMLElement|null} [action]
 * @param {{iconName?: string, detail?: string|null}} [options]
 * @returns {HTMLElement}
 */
export function empty(title, text, action = null, options = {}) {
  const el = document.createElement("section");
  el.className = "agm-empty";

  if (options.iconName) {
    el.appendChild(icon(options.iconName, { size: 20, className: "agm-empty-icon" }));
  }

  const heading = document.createElement("h2");
  heading.className = "agm-empty-title";
  heading.textContent = title;
  el.appendChild(heading);

  if (text) {
    const body = document.createElement("p");
    body.className = "agm-empty-text";
    body.textContent = text;
    el.appendChild(body);
  }

  if (options.detail) {
    const detailEl = document.createElement("p");
    detailEl.className = "agm-api-detail";
    const label = document.createElement("span");
    label.className = "agm-api-detail-label";
    label.textContent = `${t("common.detail")}: `;
    detailEl.appendChild(label);
    detailEl.appendChild(document.createTextNode(String(options.detail)));
    el.appendChild(detailEl);
  }

  if (action instanceof Node) {
    const actionWrap = document.createElement("div");
    actionWrap.className = "agm-empty-action";
    actionWrap.appendChild(action);
    el.appendChild(actionWrap);
  }

  return el;
}
