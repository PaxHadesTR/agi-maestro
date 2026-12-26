/**
 * Focus-trapped slide-over side sheet component (ADR 0019 §2.3, docs/gui-design.md).
 *
 * Used for schema-generated list item and map entry editors on the Settings
 * screen. Traps Tab focus, closes on Escape or scrim click (unless busy), and
 * restores focus to the trigger element on close.
 */

import { t } from "../i18n.js";
import { button } from "./button.js";
import { isTopModal, popModal, pushModal } from "./modal-stack.js";

let nextSheetId = 1;

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

function appendContent(parent, content) {
  if (content === null || content === undefined || content === false) {
    return;
  }
  if (Array.isArray(content)) {
    for (const item of content) {
      appendContent(parent, item);
    }
    return;
  }
  if (content instanceof Node) {
    parent.appendChild(content);
    return;
  }
  const p = document.createElement("p");
  p.textContent = String(content);
  parent.appendChild(p);
}

/**
 * Create a slide-over side sheet.
 *
 * @param {string} title
 * @param {Node|string|Array<Node|string>} body
 * @param {HTMLElement[]} [actions]
 * @param {{subtitle?: string|null, subtitleMono?: boolean, onClose?: () => void}} [options]
 * @returns {HTMLDivElement & {open: () => void, close: () => void, setBusy: (busy: boolean) => void, setActions: (actions: HTMLElement[]) => void, focusFirst: () => void}}
 */
export function sideSheet(title, body, actions = [], options = {}) {
  let busy = false;
  let isOpen = false;
  let previousFocus = null;

  const titleId = `agm-sheet-title-${nextSheetId++}`;

  const scrim = document.createElement("div");
  scrim.className = "agm-sheet-scrim";

  const panel = document.createElement("div");
  panel.className = "agm-side-sheet";
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-modal", "true");
  panel.setAttribute("aria-labelledby", titleId);
  panel.tabIndex = -1;

  const head = document.createElement("div");
  head.className = "agm-side-sheet-head";

  const headText = document.createElement("div");
  headText.className = "agm-dialog-head-text";

  const heading = document.createElement("h2");
  heading.id = titleId;
  heading.className = "agm-dialog-title";
  heading.textContent = title;
  headText.appendChild(heading);

  if (options.subtitle) {
    const sub = document.createElement("div");
    sub.className = options.subtitleMono
      ? "agm-dialog-subtitle agm-mono"
      : "agm-dialog-subtitle";
    sub.textContent = String(options.subtitle);
    headText.appendChild(sub);
  }

  head.appendChild(headText);

  const closeBtn = button(t("common.close"), {
    kind: "ghost",
    iconName: "x",
    iconOnly: true,
    ariaLabel: t("common.close"),
    onClick: () => {
      if (!busy) {
        close();
      }
    },
  });
  head.appendChild(closeBtn);
  panel.appendChild(head);

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-side-sheet-body";
  appendContent(bodyEl, body);
  panel.appendChild(bodyEl);

  const footer = document.createElement("div");
  footer.className = "agm-side-sheet-actions";
  panel.appendChild(footer);

  function setActions(nextActions = []) {
    footer.replaceChildren();
    let count = 0;
    for (const actionEl of nextActions || []) {
      if (actionEl) {
        footer.appendChild(actionEl);
        count += 1;
      }
    }
    footer.classList.toggle("agm-hidden", count === 0);
  }

  setActions(actions);
  scrim.appendChild(panel);

  function focusables() {
    return Array.from(panel.querySelectorAll(FOCUSABLE_SELECTOR)).filter(
      (el) => el.offsetParent !== null || el === document.activeElement
    );
  }

  function onKeyDown(event) {
    if (!isTopModal(scrim)) {
      return;
    }
    if (event.key === "Escape") {
      if (!busy) {
        event.preventDefault();
        close();
      }
      return;
    }
    if (event.key !== "Tab") {
      return;
    }
    const items = focusables();
    if (items.length === 0) {
      event.preventDefault();
      panel.focus();
      return;
    }
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey) {
      if (document.activeElement === first || !panel.contains(document.activeElement)) {
        event.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !panel.contains(document.activeElement)) {
      event.preventDefault();
      first.focus();
    }
  }

  scrim.addEventListener("click", (event) => {
    if (event.target === scrim && isTopModal(scrim) && !busy) {
      close();
    }
  });

  function open() {
    if (isOpen) {
      return;
    }
    isOpen = true;
    previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    pushModal(scrim, previousFocus);
    document.body.appendChild(scrim);
    document.addEventListener("keydown", onKeyDown);
    const items = focusables();
    if (items.length > 0) {
      items[0].focus();
    } else {
      panel.focus();
    }
  }

  function close() {
    if (!isOpen) {
      return;
    }
    isOpen = false;
    document.removeEventListener("keydown", onKeyDown);
    if (scrim.parentNode) {
      scrim.parentNode.removeChild(scrim);
    }
    popModal(scrim);
    previousFocus = null;
    if (typeof options.onClose === "function") {
      options.onClose();
    }
  }

  function setBusy(nextBusy) {
    busy = Boolean(nextBusy);
    closeBtn.disabled = busy;
  }

  function focusFirst() {
    if (!isOpen) {
      return;
    }
    const items = focusables();
    if (items.length > 0) {
      items[0].focus();
    } else {
      panel.focus();
    }
  }

  scrim.open = open;
  scrim.close = close;
  scrim.setBusy = setBusy;
  scrim.setActions = setActions;
  scrim.focusFirst = focusFirst;
  return scrim;
}
