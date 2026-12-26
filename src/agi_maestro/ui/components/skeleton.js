/**
 * Calm skeleton loading placeholders (docs/gui-design.md).
 *
 * Uses subtle surface blocks with no jarring animation; announces loading via aria-busy.
 */

import { card } from "./card.js";
import { t } from "../i18n.js";

/**
 * Render a loading skeleton matching the screen's structure.
 *
 * @param {{metrics?: number, rows?: number, prose?: boolean, label?: string}} [options]
 * @returns {HTMLDivElement}
 */
export function skeleton(options = {}) {
  const wrap = document.createElement("div");
  wrap.className = "agm-skeleton";
  wrap.setAttribute("role", "status");
  wrap.setAttribute("aria-busy", "true");

  const sr = document.createElement("span");
  sr.className = "agm-sr-only";
  sr.textContent = options.label || t("app.loading");
  wrap.appendChild(sr);

  const metricCount = typeof options.metrics === "number" ? options.metrics : 0;
  if (metricCount > 0) {
    const row = document.createElement("div");
    row.className = "agm-metric-row";
    for (let i = 0; i < metricCount; i += 1) {
      const tile = document.createElement("div");
      tile.className = "agm-skeleton-tile";
      const lineSm = document.createElement("div");
      lineSm.className = "agm-skeleton-line agm-skeleton-line--sm";
      const lineLg = document.createElement("div");
      lineLg.className = "agm-skeleton-line agm-skeleton-line--lg";
      tile.appendChild(lineSm);
      tile.appendChild(lineLg);
      row.appendChild(tile);
    }
    wrap.appendChild(row);
  }

  if (options.prose) {
    const block = document.createElement("div");
    block.className = "agm-skeleton-prose";
    for (const variant of ["lg", "full", "full", "md", "full", "sm"]) {
      const line = document.createElement("div");
      line.className = `agm-skeleton-line agm-skeleton-line--${variant}`;
      block.appendChild(line);
    }
    wrap.appendChild(card(block, { tag: "div" }));
  }

  const rowCount = typeof options.rows === "number" ? options.rows : 4;
  if (rowCount > 0) {
    const listBox = document.createElement("div");
    listBox.className = "agm-skeleton-table";
    for (let i = 0; i < rowCount; i += 1) {
      const row = document.createElement("div");
      row.className = "agm-skeleton-row";
      const left = document.createElement("div");
      left.className = "agm-skeleton-line agm-skeleton-line--md";
      const right = document.createElement("div");
      right.className = "agm-skeleton-line agm-skeleton-line--sm";
      row.appendChild(left);
      row.appendChild(right);
      listBox.appendChild(row);
    }
    wrap.appendChild(card(listBox, { tag: "div", flush: true }));
  }

  return wrap;
}
