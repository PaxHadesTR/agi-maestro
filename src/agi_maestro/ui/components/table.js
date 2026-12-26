/**
 * Dense data table component (docs/gui-design.md).
 *
 * Horizontal scroll container when columns exceed available width, 13px body,
 * sticky secondary header, no zebra stripes, hairline dividers, right-aligned
 * tabular figures for numeric columns, optional client-side sorting, row count,
 * explicit truncation tooltips for long free-text columns, and expandable rows.
 */

import { formatNumber, t } from "../i18n.js";

function appendCellContent(cell, value, truncateTitle, isTruncate = false) {
  if (value === null || value === undefined) {
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      appendCellContent(cell, item, null, false);
    }
    if (truncateTitle) {
      cell.title = truncateTitle;
    } else if (isTruncate && cell.textContent) {
      cell.title = cell.textContent;
    }
    return;
  }
  if (value instanceof Node) {
    cell.appendChild(value);
    if (truncateTitle) {
      cell.title = truncateTitle;
    } else if (isTruncate && cell.textContent) {
      cell.title = cell.textContent;
    }
    return;
  }
  const text = String(value);
  cell.textContent = text;
  if (truncateTitle) {
    cell.title = truncateTitle;
  } else if (isTruncate && text) {
    cell.title = text;
  }
}

function compareValues(a, b, factor = 1) {
  const aMissing = a === null || a === undefined || a === "";
  const bMissing = b === null || b === undefined || b === "";
  if (aMissing && bMissing) {
    return 0;
  }
  if (aMissing) {
    return 1;
  }
  if (bMissing) {
    return -1;
  }
  if (typeof a === "number" && typeof b === "number") {
    return (a - b) * factor;
  }
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" }) * factor;
}

/**
 * @param {Array<{
 *   key?: string,
 *   label: string,
 *   width?: string,
 *   maxWidth?: string,
 *   truncate?: boolean,
 *   wrap?: boolean,
 *   numeric?: boolean,
 *   mono?: boolean,
 *   sortable?: boolean,
 *   sortValue?: (row: any) => string|number|null,
 *   title?: (row: any) => string|null,
 *   render?: (row: any) => Node|string|boolean|number|Array<Node|string>,
 * }>} columns
 * @param {Array<Record<string, any>>} rows
 * @param {{
 *   caption?: string,
 *   ariaLabel?: string,
 *   className?: string,
 *   stickyHeader?: boolean,
 *   showCount?: boolean,
 *   countText?: string,
 *   initialSort?: {key: string, direction: "asc"|"desc"},
 *   rowId?: (row: any) => string|null,
 *   highlightedRowId?: string|null,
 *   isRowExpanded?: (row: any) => boolean,
 *   renderExpandedRow?: (row: any) => Node|string|Array<Node|string>|null,
 *   onRowClick?: (row: any, event: MouseEvent) => void,
 * }} [options]
 * @returns {HTMLDivElement}
 */
export function table(columns, rows, options = {}) {
  const stickyHeader = options.stickyHeader !== false;
  const showCount = options.showCount !== false;

  const container = document.createElement("div");
  container.className = `agm-table-container${options.className ? ` ${options.className}` : ""}`;

  let sortKey = options.initialSort ? options.initialSort.key : null;
  let sortDirection = options.initialSort && options.initialSort.direction === "desc" ? "desc" : "asc";

  if (showCount) {
    const metaBar = document.createElement("div");
    metaBar.className = "agm-table-meta";
    const countLabel = document.createElement("span");
    countLabel.className = "agm-section-meta";
    if (options.countText) {
      countLabel.textContent = options.countText;
    } else if (rows.length === 1) {
      countLabel.textContent = t("table.rowCountOne");
    } else {
      countLabel.textContent = t("table.rowCount", { count: formatNumber(rows.length) });
    }
    metaBar.appendChild(countLabel);
    container.appendChild(metaBar);
  }

  const wrap = document.createElement("div");
  wrap.className = `agm-table-wrap${stickyHeader ? " agm-table-wrap--sticky" : ""}`;

  const tbl = document.createElement("table");
  tbl.className = "agm-table";
  if (options.ariaLabel) {
    tbl.setAttribute("aria-label", options.ariaLabel);
  }

  if (options.caption) {
    const cap = document.createElement("caption");
    cap.className = "agm-sr-only";
    cap.textContent = options.caption;
    tbl.appendChild(cap);
  }

  const colgroup = document.createElement("colgroup");
  for (const col of columns) {
    const colEl = document.createElement("col");
    if (col.width) {
      colEl.style.setProperty("--col-width", col.width);
    }
    colgroup.appendChild(colEl);
  }
  tbl.appendChild(colgroup);

  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  const headerControls = new Map();

  for (let idx = 0; idx < columns.length; idx += 1) {
    const col = columns[idx];
    const colId = col.key || `col-${idx}`;
    const th = document.createElement("th");
    th.scope = "col";
    const thClasses = [];
    if (col.numeric) {
      thClasses.push("agm-table-cell--numeric");
    }
    if (col.cellClass) {
      thClasses.push(col.cellClass);
    }
    if (thClasses.length > 0) {
      th.className = thClasses.join(" ");
    }
    if (col.sortable) {
      th.setAttribute("aria-sort", "none");
      const sortBtn = document.createElement("button");
      sortBtn.type = "button";
      sortBtn.className = `agm-table-sort-btn${col.numeric ? " agm-table-sort-btn--numeric" : ""}`;
      const labelSpan = document.createElement("span");
      labelSpan.textContent = col.label;
      const indicator = document.createElement("span");
      indicator.className = "agm-table-sort-indicator";
      indicator.setAttribute("aria-hidden", "true");
      sortBtn.appendChild(labelSpan);
      sortBtn.appendChild(indicator);
      sortBtn.addEventListener("click", () => {
        if (sortKey === colId) {
          sortDirection = sortDirection === "asc" ? "desc" : "asc";
        } else {
          sortKey = colId;
          sortDirection = "asc";
        }
        renderBody();
      });
      th.appendChild(sortBtn);
      headerControls.set(colId, { th, indicator, col });
    } else if (typeof col.headerRender === "function") {
      const headerNode = col.headerRender();
      if (headerNode instanceof Node) {
        th.appendChild(headerNode);
      }
    } else {
      th.textContent = col.label;
    }
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  tbl.appendChild(thead);

  const tbody = document.createElement("tbody");

  function getOrderedRows() {
    if (!sortKey || !headerControls.has(sortKey)) {
      return rows;
    }
    const { col } = headerControls.get(sortKey);
    const factor = sortDirection === "desc" ? -1 : 1;
    return rows
      .map((row, index) => ({
        row,
        index,
        value: typeof col.sortValue === "function" ? col.sortValue(row) : row[col.key],
      }))
      .sort((left, right) => {
        const cmp = compareValues(left.value, right.value, factor);
        return cmp !== 0 ? cmp : left.index - right.index;
      })
      .map((entry) => entry.row);
  }

  function syncSortHeaders() {
    for (const [colId, ctrl] of headerControls.entries()) {
      if (colId === sortKey) {
        ctrl.th.setAttribute("aria-sort", sortDirection === "desc" ? "descending" : "ascending");
        ctrl.indicator.textContent = sortDirection === "desc" ? "↓" : "↑";
      } else {
        ctrl.th.setAttribute("aria-sort", "none");
        ctrl.indicator.textContent = "";
      }
    }
  }

  function renderBody() {
    syncSortHeaders();
    tbody.replaceChildren();
    const ordered = getOrderedRows();
    for (const row of ordered) {
      const tr = document.createElement("tr");
      const id = typeof options.rowId === "function" ? options.rowId(row) : null;
      if (id) {
        tr.id = id;
      }
      if (id && options.highlightedRowId && id === options.highlightedRowId) {
        tr.classList.add("agm-table-row--highlight");
      }
      if (typeof options.rowClass === "function") {
        const extraClass = options.rowClass(row);
        if (extraClass) {
          for (const cls of String(extraClass).split(/\s+/).filter(Boolean)) {
            tr.classList.add(cls);
          }
        }
      }
      if (typeof options.onRowClick === "function") {
        tr.classList.add("agm-table-row--clickable");
        tr.addEventListener("click", (event) => {
          if (event.target instanceof Element && event.target.closest("a, button, input, select")) {
            return;
          }
          options.onRowClick(row, event);
        });
      }

      for (const col of columns) {
        const td = document.createElement("td");
        const classes = [];
        if (col.numeric) {
          classes.push("agm-table-cell--numeric");
        }
        if (col.mono) {
          classes.push("agm-table-cell--mono");
        }
        if (col.truncate) {
          classes.push("agm-table-cell--truncate");
        } else if (col.wrap) {
          classes.push("agm-table-cell--wrap");
        }
        if (col.cellClass) {
          classes.push(col.cellClass);
        }
        if (classes.length > 0) {
          td.className = classes.join(" ");
        }
        if (col.maxWidth) {
          td.style.setProperty("--col-max-width", col.maxWidth);
        }
        const value = typeof col.render === "function" ? col.render(row) : row[col.key];
        const title = typeof col.title === "function" ? col.title(row) : null;
        appendCellContent(td, value, title, Boolean(col.truncate));
        tr.appendChild(td);
      }
      tbody.appendChild(tr);

      if (
        typeof options.isRowExpanded === "function" &&
        typeof options.renderExpandedRow === "function" &&
        options.isRowExpanded(row)
      ) {
        const expandedContent = options.renderExpandedRow(row);
        if (expandedContent) {
          const detailTr = document.createElement("tr");
          detailTr.className = "agm-table-detail-row";
          const detailTd = document.createElement("td");
          detailTd.colSpan = columns.length;
          detailTd.className = "agm-table-detail-cell";
          appendCellContent(detailTd, expandedContent, null);
          detailTr.appendChild(detailTd);
          tbody.appendChild(detailTr);
        }
      }
    }
  }

  renderBody();
  tbl.appendChild(tbody);
  wrap.appendChild(tbl);
  container.appendChild(wrap);
  return container;
}
