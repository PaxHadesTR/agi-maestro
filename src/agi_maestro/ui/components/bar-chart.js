/**
 * Horizontal SVG bar chart component (docs/gui-design.md).
 *
 * Draws crisp bars using SVG <rect> widths set via setAttribute (no inline styles).
 */

import { SVG_NS } from "./svg.js";

/**
 * @param {Array<{label: string, value: number, formattedValue: string}>} items
 * @param {{ariaLabel?: string}} [options]
 * @returns {HTMLDivElement}
 */
export function horizontalBarChart(items, options = {}) {
  const wrap = document.createElement("div");
  wrap.className = "agm-chart";

  const maxVal = items.reduce((max, item) => (item.value > max ? item.value : max), 0);
  const trackWidth = 240;
  const barHeight = 12;

  const listEl = document.createElement("ul");
  listEl.className = "agm-chart-list";
  if (options.ariaLabel) {
    listEl.setAttribute("aria-label", options.ariaLabel);
  }

  for (const item of items) {
    const li = document.createElement("li");
    li.className = "agm-chart-row";

    const labelEl = document.createElement("span");
    labelEl.className = "agm-chart-label";
    labelEl.textContent = item.label;
    labelEl.title = item.label;
    li.appendChild(labelEl);

    const ratio = maxVal > 0 ? Math.max(0, Math.min(1, item.value / maxVal)) : 0;
    const fillWidth = item.value > 0 ? Math.max(3, Math.round(ratio * trackWidth)) : 0;

    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "agm-chart-svg");
    svg.setAttribute("viewBox", `0 0 ${trackWidth} ${barHeight}`);
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", `${item.label}: ${item.formattedValue}`);

    const track = document.createElementNS(SVG_NS, "rect");
    track.setAttribute("class", "agm-chart-track");
    track.setAttribute("x", "0");
    track.setAttribute("y", "0");
    track.setAttribute("width", String(trackWidth));
    track.setAttribute("height", String(barHeight));
    track.setAttribute("rx", "4");
    svg.appendChild(track);

    const bar = document.createElementNS(SVG_NS, "rect");
    bar.setAttribute("class", "agm-chart-fill");
    bar.setAttribute("x", "0");
    bar.setAttribute("y", "0");
    bar.setAttribute("width", String(fillWidth));
    bar.setAttribute("height", String(barHeight));
    bar.setAttribute("rx", "4");
    svg.appendChild(bar);

    li.appendChild(svg);

    const valueEl = document.createElement("span");
    valueEl.className = "agm-chart-value agm-tabular";
    valueEl.textContent = item.formattedValue;
    li.appendChild(valueEl);

    listEl.appendChild(li);
  }

  wrap.appendChild(listEl);
  return wrap;
}
