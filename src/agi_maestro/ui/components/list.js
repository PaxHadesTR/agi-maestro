/**
 * Bordered list component (docs/gui-design.md).
 *
 * Lists are bordered rows with 40-48px minimum height, hairlines between rows,
 * primary text left, secondary text and actions right. The whole row is a link
 * when it opens another route.
 */

import { icon } from "./icon.js";
import { bindRouteLink } from "../router.js";

function appendContent(target, value) {
  if (value === null || value === undefined || value === false) {
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      appendContent(target, item);
    }
    return;
  }
  if (value instanceof Node) {
    target.appendChild(value);
    return;
  }
  target.appendChild(document.createTextNode(String(value)));
}

/**
 * @param {Array<Node|{
 *   primary: Node|string|Array<Node|string>,
 *   secondary?: Node|string|Array<Node|string>,
 *   trailing?: Node|string|Array<Node|string>,
 *   href?: string,
 *   onClick?: (event: MouseEvent) => void,
 *   selected?: boolean,
 *   showChevron?: boolean,
 *   ariaLabel?: string,
 * }>} rows
 * @param {{ariaLabel?: string, className?: string}} [options]
 * @returns {HTMLUListElement}
 */
export function list(rows, options = {}) {
  const ul = document.createElement("ul");
  ul.className = `agm-list${options.className ? ` ${options.className}` : ""}`;
  if (options.ariaLabel) {
    ul.setAttribute("aria-label", options.ariaLabel);
  }

  for (const row of rows) {
    const li = document.createElement("li");
    li.className = "agm-list-item";

    if (row instanceof Node) {
      li.appendChild(row);
      ul.appendChild(li);
      continue;
    }

    let container;
    if (row.href) {
      container = document.createElement("a");
      bindRouteLink(container, row.href);
    } else if (typeof row.onClick === "function") {
      container = document.createElement("button");
      container.type = "button";
      container.addEventListener("click", row.onClick);
    } else {
      container = document.createElement("div");
    }

    container.className = `agm-list-row${row.selected ? " agm-list-row--selected" : ""}`;
    if (row.selected) {
      container.setAttribute("aria-current", "true");
    }
    if (row.ariaLabel) {
      container.setAttribute("aria-label", row.ariaLabel);
    }

    const primaryCol = document.createElement("div");
    primaryCol.className = "agm-list-primary";

    const titleLine = document.createElement("div");
    titleLine.className = "agm-list-title-line";
    appendContent(titleLine, row.primary);
    primaryCol.appendChild(titleLine);

    if (row.secondary !== undefined && row.secondary !== null && row.secondary !== "") {
      const subtitle = document.createElement("div");
      subtitle.className = "agm-list-subtitle";
      appendContent(subtitle, row.secondary);
      primaryCol.appendChild(subtitle);
    }
    container.appendChild(primaryCol);

    if (row.trailing !== undefined || row.showChevron || row.href) {
      const trailingCol = document.createElement("div");
      trailingCol.className = "agm-list-trailing";
      if (row.trailing !== undefined) {
        appendContent(trailingCol, row.trailing);
      }
      if (row.showChevron || (row.href && row.showChevron !== false)) {
        trailingCol.appendChild(icon("chevron-right", { size: 16, className: "agm-list-chevron" }));
      }
      container.appendChild(trailingCol);
    }

    li.appendChild(container);
    ul.appendChild(li);
  }

  return ul;
}
