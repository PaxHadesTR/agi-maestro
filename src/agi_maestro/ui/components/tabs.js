/**
 * Accessible horizontal tab bar component (docs/gui-design.md).
 *
 * Implements WAI-ARIA tablist keyboard navigation (ArrowLeft, ArrowRight, Home, End).
 */

import { formatNumber } from "../i18n.js";

let nextTabsId = 1;

/**
 * @param {Array<{id: string, label: string, count?: number|null}>} items
 * @param {string} activeId
 * @param {(id: string) => void} onSelect
 * @param {{ariaLabel?: string, panelId?: string}} [options]
 * @returns {HTMLDivElement}
 */
export function tabs(items, activeId, onSelect, options = {}) {
  const groupId = `agm-tabs-${nextTabsId++}`;
  const listEl = document.createElement("div");
  listEl.className = "agm-tabs";
  listEl.setAttribute("role", "tablist");
  if (options.ariaLabel) {
    listEl.setAttribute("aria-label", options.ariaLabel);
  }

  const buttons = [];

  for (const item of items) {
    const selected = item.id === activeId;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = `${groupId}-tab-${item.id}`;
    btn.className = "agm-tab";
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", selected ? "true" : "false");
    btn.tabIndex = selected ? 0 : -1;
    if (options.panelId) {
      btn.setAttribute("aria-controls", options.panelId);
    }

    const labelSpan = document.createElement("span");
    labelSpan.textContent = item.label;
    btn.appendChild(labelSpan);

    if (typeof item.count === "number" && Number.isFinite(item.count)) {
      const countSpan = document.createElement("span");
      countSpan.className = "agm-tab-count agm-tabular";
      countSpan.textContent = formatNumber(item.count);
      btn.appendChild(countSpan);
    }

    btn.addEventListener("click", () => {
      if (item.id !== activeId) {
        onSelect(item.id);
      }
    });

    btn.addEventListener("keydown", (event) => {
      const idx = buttons.indexOf(btn);
      let nextIdx = -1;
      if (event.key === "ArrowRight") {
        nextIdx = (idx + 1) % buttons.length;
      } else if (event.key === "ArrowLeft") {
        nextIdx = (idx - 1 + buttons.length) % buttons.length;
      } else if (event.key === "Home") {
        nextIdx = 0;
      } else if (event.key === "End") {
        nextIdx = buttons.length - 1;
      }
      if (nextIdx >= 0 && items[nextIdx]) {
        event.preventDefault();
        buttons[nextIdx].focus();
        onSelect(items[nextIdx].id);
      }
    });

    buttons.push(btn);
    listEl.appendChild(btn);
  }

  return listEl;
}
