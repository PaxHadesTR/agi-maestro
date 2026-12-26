/**
 * Button component (docs/gui-design.md).
 *
 * Kinds: primary, secondary (default), ghost, danger.
 */

import { icon } from "./icon.js";

const VALID_KINDS = new Set(["primary", "secondary", "ghost", "danger"]);

/**
 * @param {string} label
 * @param {{
 *   kind?: "primary"|"secondary"|"ghost"|"danger",
 *   type?: "button"|"submit"|"reset",
 *   iconName?: string,
 *   iconOnly?: boolean,
 *   disabled?: boolean,
 *   busy?: boolean,
 *   onClick?: (event: MouseEvent) => void,
 *   ariaLabel?: string,
 *   title?: string,
 *   className?: string,
 * }} [options]
 * @returns {HTMLButtonElement}
 */
export function button(label, options = {}) {
  const kind = VALID_KINDS.has(options.kind) ? options.kind : "secondary";
  const el = document.createElement("button");
  el.type = options.type || "button";

  const classes = ["agm-btn", `agm-btn--${kind}`];
  if (options.iconOnly) {
    classes.push("agm-btn--icon-only");
  }
  if (options.className) {
    classes.push(options.className);
  }
  el.className = classes.join(" ");

  if (options.iconName) {
    el.appendChild(icon(options.iconName, { size: 16 }));
  }

  if (!options.iconOnly && label) {
    const textSpan = document.createElement("span");
    textSpan.textContent = label;
    el.appendChild(textSpan);
  }

  if (options.ariaLabel || (options.iconOnly && label)) {
    el.setAttribute("aria-label", options.ariaLabel || label);
  }
  if (options.title) {
    el.title = options.title;
  }
  if (options.busy) {
    el.setAttribute("aria-busy", "true");
    el.disabled = true;
  } else if (options.disabled) {
    el.disabled = true;
  }
  if (typeof options.onClick === "function") {
    el.addEventListener("click", options.onClick);
  }

  return el;
}
