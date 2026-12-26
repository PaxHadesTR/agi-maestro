/**
 * Card container component for bounded objects (docs/gui-design.md).
 */

function appendChildSafe(parent, child) {
  if (child === null || child === undefined || child === false) {
    return;
  }
  if (Array.isArray(child)) {
    for (const item of child) {
      appendChildSafe(parent, item);
    }
    return;
  }
  if (child instanceof Node) {
    parent.appendChild(child);
    return;
  }
  parent.appendChild(document.createTextNode(String(child)));
}

/**
 * @param {Node|string|Array<Node|string>} children
 * @param {{tag?: string, className?: string, flush?: boolean, ariaLabel?: string, ariaLabelledBy?: string}} [options]
 * @returns {HTMLElement}
 */
export function card(children, options = {}) {
  const tag = options.tag || "section";
  const el = document.createElement(tag);
  const classes = ["agm-card"];
  if (options.flush) {
    classes.push("agm-card--flush");
  }
  if (options.className) {
    classes.push(options.className);
  }
  el.className = classes.join(" ");

  if (options.ariaLabel) {
    el.setAttribute("aria-label", options.ariaLabel);
  }
  if (options.ariaLabelledBy) {
    el.setAttribute("aria-labelledby", options.ariaLabelledBy);
  }

  appendChildSafe(el, children);
  return el;
}
