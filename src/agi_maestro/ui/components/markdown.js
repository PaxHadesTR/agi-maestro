/**
 * Safe text-only Markdown renderer (docs/gui-design.md, ADR 0018).
 *
 * Builds DOM nodes strictly via document.createElement and textContent/createTextNode.
 * Supports headings, paragraphs, ordered and unordered lists, fenced code blocks,
 * inline code, emphasis (bold, italic, strikethrough), tables and block quotes.
 * Links and images render as plain text with their target beside them (never clickable
 * external links and never fetched images). Raw HTML renders verbatim as text.
 */

const HEADING_RE = /^(#{1,6})\s+(.+?)\s*#*\s*$/;
const FENCE_RE = /^(`{3,}|~{3,})\s*([A-Za-z0-9_+-]*)\s*$/;
const HR_RE = /^(?:-\s*){3,}$|^(?:\*\s*){3,}$|^(?:_\s*){3,}$/;
const UL_RE = /^[-*+]\s+(.*)$/;
const OL_RE = /^\d+[.)]\s+(.*)$/;
const QUOTE_RE = /^>\s?(.*)$/;
const TABLE_SEP_RE = /^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$/;

function splitTableRow(line) {
  let trimmed = line.trim();
  if (trimmed.startsWith("|")) {
    trimmed = trimmed.slice(1);
  }
  if (trimmed.endsWith("|")) {
    trimmed = trimmed.slice(0, -1);
  }
  const cells = [];
  let current = "";
  let escaped = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "|") {
      cells.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  cells.push(current.trim());
  return cells;
}

function parseTableAlignments(separatorLine) {
  return splitTableRow(separatorLine).map((cell) => {
    const trimmed = cell.trim();
    const left = trimmed.startsWith(":");
    const right = trimmed.endsWith(":");
    if (left && right) {
      return "center";
    }
    if (right) {
      return "right";
    }
    return "left";
  });
}

function isBlockStart(lines, index) {
  const line = lines[index];
  const trimmed = line.trim();
  if (!trimmed) {
    return true;
  }
  if (
    FENCE_RE.test(trimmed) ||
    HEADING_RE.test(trimmed) ||
    HR_RE.test(trimmed) ||
    QUOTE_RE.test(trimmed) ||
    UL_RE.test(trimmed) ||
    OL_RE.test(trimmed)
  ) {
    return true;
  }
  if (
    trimmed.includes("|") &&
    index + 1 < lines.length &&
    TABLE_SEP_RE.test(lines[index + 1])
  ) {
    return true;
  }
  return false;
}

function appendPlainLink(parent, label, url) {
  const wrap = document.createElement("span");
  wrap.className = "agm-md-link";
  const cleanLabel = (label || "").trim();
  const cleanUrl = (url || "").trim();

  if (cleanLabel && cleanUrl && cleanLabel !== cleanUrl) {
    appendInline(wrap, cleanLabel);
    wrap.appendChild(document.createTextNode(" "));
    const urlSpan = document.createElement("span");
    urlSpan.className = "agm-md-link-url";
    urlSpan.textContent = `(${cleanUrl})`;
    wrap.appendChild(urlSpan);
  } else {
    const urlSpan = document.createElement("span");
    urlSpan.className = "agm-md-link-url";
    urlSpan.textContent = cleanUrl || cleanLabel;
    wrap.appendChild(urlSpan);
  }
  parent.appendChild(wrap);
}

function findClosingDelimiter(text, start, delimiter) {
  let idx = start;
  while (idx < text.length) {
    if (text[idx] === "\\") {
      idx += 2;
      continue;
    }
    if (text[idx] === "`") {
      const endTick = text.indexOf("`", idx + 1);
      idx = endTick === -1 ? idx + 1 : endTick + 1;
      continue;
    }
    if (text.startsWith(delimiter, idx)) {
      return idx;
    }
    idx += 1;
  }
  return -1;
}

function findBracketEnd(text, start) {
  let depth = 0;
  for (let i = start; i < text.length; i += 1) {
    if (text[i] === "\\") {
      i += 1;
      continue;
    }
    if (text[i] === "[") {
      depth += 1;
    } else if (text[i] === "]") {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}

function findParenEnd(text, start) {
  let depth = 0;
  for (let i = start; i < text.length; i += 1) {
    if (text[i] === "\\") {
      i += 1;
      continue;
    }
    if (text[i] === "(") {
      depth += 1;
    } else if (text[i] === ")") {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}

function isWordChar(ch) {
  return Boolean(ch && /[A-Za-z0-9]/.test(ch));
}

function appendInline(parent, text) {
  let i = 0;
  let plain = "";

  function flushPlain() {
    if (plain) {
      parent.appendChild(document.createTextNode(plain));
      plain = "";
    }
  }

  while (i < text.length) {
    const ch = text[i];

    // Escaped punctuation character.
    if (ch === "\\" && i + 1 < text.length && /[\\`*_{}[\]()#+\-.!~|<>]/.test(text[i + 1])) {
      plain += text[i + 1];
      i += 2;
      continue;
    }

    // Inline code span.
    if (ch === "`") {
      let tickCount = 1;
      while (text[i + tickCount] === "`") {
        tickCount += 1;
      }
      const fence = "`".repeat(tickCount);
      const closeIdx = text.indexOf(fence, i + tickCount);
      if (closeIdx !== -1) {
        flushPlain();
        const codeEl = document.createElement("code");
        const inner = text.slice(i + tickCount, closeIdx);
        codeEl.textContent = inner.startsWith(" ") && inner.endsWith(" ") && inner.trim()
          ? inner.slice(1, -1)
          : inner;
        parent.appendChild(codeEl);
        i = closeIdx + tickCount;
        continue;
      }
    }

    // Image syntax ![alt](url) -> rendered strictly as plain text.
    if (ch === "!" && text[i + 1] === "[") {
      const closeBracket = findBracketEnd(text, i + 1);
      if (closeBracket !== -1 && text[closeBracket + 1] === "(") {
        const closeParen = findParenEnd(text, closeBracket + 1);
        if (closeParen !== -1) {
          flushPlain();
          const alt = text.slice(i + 2, closeBracket);
          const url = text.slice(closeBracket + 2, closeParen);
          appendPlainLink(parent, alt, url);
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Link syntax [label](url) -> plain text with URL beside it, never clickable.
    if (ch === "[") {
      const closeBracket = findBracketEnd(text, i);
      if (closeBracket !== -1 && text[closeBracket + 1] === "(") {
        const closeParen = findParenEnd(text, closeBracket + 1);
        if (closeParen !== -1) {
          flushPlain();
          const label = text.slice(i + 1, closeBracket);
          const url = text.slice(closeBracket + 2, closeParen);
          appendPlainLink(parent, label, url);
          i = closeParen + 1;
          continue;
        }
      }
    }

    // Bold + italic (*** or ___).
    if ((text.startsWith("***", i) || text.startsWith("___", i)) && text[i + 3] && text[i + 3] !== " ") {
      const delim = text.slice(i, i + 3);
      const closeIdx = findClosingDelimiter(text, i + 3, delim);
      if (closeIdx !== -1) {
        flushPlain();
        const strong = document.createElement("strong");
        const em = document.createElement("em");
        appendInline(em, text.slice(i + 3, closeIdx));
        strong.appendChild(em);
        parent.appendChild(strong);
        i = closeIdx + 3;
        continue;
      }
    }

    // Bold (** or __).
    if ((text.startsWith("**", i) || text.startsWith("__", i)) && text[i + 2] && text[i + 2] !== " ") {
      const delim = text.slice(i, i + 2);
      const prev = i > 0 ? text[i - 1] : "";
      if (delim !== "__" || !isWordChar(prev)) {
        const closeIdx = findClosingDelimiter(text, i + 2, delim);
        if (closeIdx !== -1 && (delim !== "__" || !isWordChar(text[closeIdx + 2]))) {
          flushPlain();
          const strong = document.createElement("strong");
          appendInline(strong, text.slice(i + 2, closeIdx));
          parent.appendChild(strong);
          i = closeIdx + 2;
          continue;
        }
      }
    }

    // Strikethrough (~~).
    if (text.startsWith("~~", i) && text[i + 2] && text[i + 2] !== " ") {
      const closeIdx = findClosingDelimiter(text, i + 2, "~~");
      if (closeIdx !== -1) {
        flushPlain();
        const del = document.createElement("del");
        appendInline(del, text.slice(i + 2, closeIdx));
        parent.appendChild(del);
        i = closeIdx + 2;
        continue;
      }
    }

    // Italic (* or _), guarding against snake_case identifiers.
    if ((ch === "*" || ch === "_") && text[i + 1] && text[i + 1] !== " " && text[i + 1] !== ch) {
      const prev = i > 0 ? text[i - 1] : "";
      if (ch !== "_" || !isWordChar(prev)) {
        const closeIdx = findClosingDelimiter(text, i + 1, ch);
        if (
          closeIdx !== -1 &&
          text[closeIdx - 1] !== " " &&
          (ch !== "_" || !isWordChar(text[closeIdx + 1]))
        ) {
          flushPlain();
          const em = document.createElement("em");
          appendInline(em, text.slice(i + 1, closeIdx));
          parent.appendChild(em);
          i = closeIdx + 1;
          continue;
        }
      }
    }

    plain += ch;
    i += 1;
  }

  flushPlain();
}

function renderBlocks(parent, lines) {
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block.
    const fenceMatch = trimmed.match(FENCE_RE);
    if (fenceMatch) {
      const fenceChar = fenceMatch[1][0];
      const fenceLen = fenceMatch[1].length;
      const codeLines = [];
      i += 1;
      while (i < lines.length) {
        const closeTrim = lines[i].trim();
        if (
          closeTrim.length >= fenceLen &&
          closeTrim.startsWith(fenceChar.repeat(fenceLen)) &&
          closeTrim.replaceAll(fenceChar, "") === ""
        ) {
          i += 1;
          break;
        }
        codeLines.push(lines[i]);
        i += 1;
      }
      const pre = document.createElement("pre");
      pre.className = "agm-md-pre";
      const code = document.createElement("code");
      code.className = "agm-md-code";
      code.textContent = codeLines.join("\n");
      pre.appendChild(code);
      parent.appendChild(pre);
      continue;
    }

    // Heading (# .. ###### mapped to h2..h6 so page h1 stays unique).
    const headingMatch = trimmed.match(HEADING_RE);
    if (headingMatch) {
      const level = Math.min(6, headingMatch[1].length + 1);
      const heading = document.createElement(`h${level}`);
      heading.className = `agm-md-h${headingMatch[1].length}`;
      appendInline(heading, headingMatch[2]);
      parent.appendChild(heading);
      i += 1;
      continue;
    }

    // Horizontal rule.
    if (HR_RE.test(trimmed)) {
      const hr = document.createElement("hr");
      hr.className = "agm-md-hr";
      parent.appendChild(hr);
      i += 1;
      continue;
    }

    // Block quote.
    if (QUOTE_RE.test(trimmed)) {
      const quoteLines = [];
      while (i < lines.length) {
        const qMatch = lines[i].trim().match(QUOTE_RE);
        if (!qMatch) {
          break;
        }
        quoteLines.push(qMatch[1]);
        i += 1;
      }
      const blockquote = document.createElement("blockquote");
      blockquote.className = "agm-md-quote";
      renderBlocks(blockquote, quoteLines);
      parent.appendChild(blockquote);
      continue;
    }

    // Table.
    if (trimmed.includes("|") && i + 1 < lines.length && TABLE_SEP_RE.test(lines[i + 1])) {
      const headers = splitTableRow(lines[i]);
      const aligns = parseTableAlignments(lines[i + 1]);
      i += 2;
      const bodyRows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes("|")) {
        bodyRows.push(splitTableRow(lines[i]));
        i += 1;
      }

      const wrap = document.createElement("div");
      wrap.className = "agm-table-wrap agm-md-table-wrap";
      const tbl = document.createElement("table");
      tbl.className = "agm-table agm-md-table";

      const thead = document.createElement("thead");
      const headTr = document.createElement("tr");
      headers.forEach((cellText, colIdx) => {
        const th = document.createElement("th");
        th.scope = "col";
        if (aligns[colIdx] === "right") {
          th.className = "agm-table-cell--numeric";
        }
        appendInline(th, cellText);
        headTr.appendChild(th);
      });
      thead.appendChild(headTr);
      tbl.appendChild(thead);

      const tbody = document.createElement("tbody");
      for (const rowCells of bodyRows) {
        const tr = document.createElement("tr");
        for (let colIdx = 0; colIdx < headers.length; colIdx += 1) {
          const td = document.createElement("td");
          if (aligns[colIdx] === "right") {
            td.className = "agm-table-cell--numeric";
          }
          appendInline(td, rowCells[colIdx] || "");
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
      tbl.appendChild(tbody);
      wrap.appendChild(tbl);
      parent.appendChild(wrap);
      continue;
    }

    // Unordered list.
    if (UL_RE.test(trimmed)) {
      const ul = document.createElement("ul");
      ul.className = "agm-md-list";
      while (i < lines.length) {
        const itemMatch = lines[i].trim().match(UL_RE);
        if (!itemMatch) {
          break;
        }
        const li = document.createElement("li");
        appendInline(li, itemMatch[1]);
        ul.appendChild(li);
        i += 1;
      }
      parent.appendChild(ul);
      continue;
    }

    // Ordered list.
    if (OL_RE.test(trimmed)) {
      const ol = document.createElement("ol");
      ol.className = "agm-md-list agm-md-list--ordered";
      while (i < lines.length) {
        const itemMatch = lines[i].trim().match(OL_RE);
        if (!itemMatch) {
          break;
        }
        const li = document.createElement("li");
        appendInline(li, itemMatch[1]);
        ol.appendChild(li);
        i += 1;
      }
      parent.appendChild(ol);
      continue;
    }

    // Paragraph (join contiguous plain lines).
    const paraLines = [trimmed];
    i += 1;
    while (i < lines.length && !isBlockStart(lines, i)) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    const p = document.createElement("p");
    p.className = "agm-md-p";
    appendInline(p, paraLines.join(" "));
    parent.appendChild(p);
  }
}

/**
 * Render Markdown text into a safe DOM container.
 *
 * @param {string} source
 * @returns {HTMLDivElement}
 */
export function renderMarkdown(source) {
  const container = document.createElement("div");
  container.className = "agm-markdown agm-prose";
  const text = typeof source === "string" ? source.replace(/\r\n/g, "\n").replace(/\r/g, "\n") : "";
  renderBlocks(container, text.split("\n"));
  return container;
}
