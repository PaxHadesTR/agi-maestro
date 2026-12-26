/**
 * Metric tile and metric row components (docs/gui-design.md).
 */

const VALID_TONES = new Set(["neutral", "danger", "warning", "success", "info"]);

/**
 * @param {string} label
 * @param {string|number} value
 * @param {{tone?: string, detail?: string}} [options]
 * @returns {HTMLDivElement}
 */
export function metric(label, value, options = {}) {
  const tone = VALID_TONES.has(options.tone) ? options.tone : "neutral";
  const tile = document.createElement("div");
  tile.className = `agm-metric agm-metric--${tone}`;

  const labelEl = document.createElement("div");
  labelEl.className = "agm-metric-label";
  labelEl.textContent = label;
  tile.appendChild(labelEl);

  const valueEl = document.createElement("div");
  valueEl.className = "agm-metric-value";
  valueEl.textContent = String(value);
  tile.appendChild(valueEl);

  if (options.detail) {
    const detailEl = document.createElement("div");
    detailEl.className = "agm-metric-detail";
    detailEl.textContent = options.detail;
    tile.appendChild(detailEl);
  }

  return tile;
}

/**
 * Group 2-4 metric tiles in a calm horizontal row.
 *
 * @param {HTMLElement[]} tiles
 * @returns {HTMLDivElement}
 */
export function metricRow(tiles) {
  const row = document.createElement("div");
  row.className = "agm-metric-row";
  for (const tile of tiles) {
    if (tile) {
      row.appendChild(tile);
    }
  }
  return row;
}
