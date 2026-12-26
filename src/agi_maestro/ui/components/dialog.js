/**
 * Modal dialog component (docs/gui-design.md).
 *
 * Scrim rgba(0,0,0,.45), radius-lg, 480px wide, keyboard focus trap,
 * Esc cancels except while a request is running.
 */

import { button } from "./button.js";
import { isTopModal, popModal, pushModal } from "./modal-stack.js";
import { t } from "../i18n.js";

let nextDialogId = 1;

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

function appendNodes(parent, content) {
  if (content === null || content === undefined || content === false) {
    return;
  }
  if (Array.isArray(content)) {
    for (const item of content) {
      appendNodes(parent, item);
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
 * Create a focus-trapped modal dialog element.
 *
 * @param {string} title
 * @param {Node|string|Array<Node|string>} body
 * @param {HTMLElement[]} actions
 * @param {{dismissible?: boolean, busy?: boolean, subtitle?: string|null, subtitleMono?: boolean, onClose?: () => void}} [options]
 * @returns {HTMLDivElement & {open: () => void, close: () => void, setBusy: (busy: boolean) => void, setTitle: (title: string) => void, setSubtitle: (subtitle: string|null, opts?: {mono?: boolean}) => void, setActions: (actions: HTMLElement[]) => void, focusFirst: () => void}}
 */
export function dialog(title, body, actions = [], options = {}) {
  const dismissible = options.dismissible !== false;
  let busy = Boolean(options.busy);
  let previousFocus = null;
  let isOpen = false;

  const titleId = `agm-dialog-title-${nextDialogId++}`;

  const scrim = document.createElement("div");
  scrim.className = "agm-dialog-scrim";

  const panel = document.createElement("div");
  panel.className = "agm-dialog";
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-modal", "true");
  panel.setAttribute("aria-labelledby", titleId);
  panel.tabIndex = -1;

  const head = document.createElement("div");
  head.className = "agm-dialog-head";

  const headText = document.createElement("div");
  headText.className = "agm-dialog-head-text";

  const heading = document.createElement("h2");
  heading.id = titleId;
  heading.className = "agm-dialog-title";
  heading.textContent = title;
  headText.appendChild(heading);

  const subtitleEl = document.createElement("div");
  subtitleEl.className = "agm-dialog-subtitle agm-hidden";
  headText.appendChild(subtitleEl);

  head.appendChild(headText);

  let closeBtn = null;
  if (dismissible) {
    closeBtn = button(t("common.close"), {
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
  }
  panel.appendChild(head);

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-dialog-body";
  appendNodes(bodyEl, body);
  panel.appendChild(bodyEl);

  const footer = document.createElement("div");
  footer.className = "agm-dialog-actions";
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
      if (dismissible && !busy) {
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
    if (event.target === scrim && isTopModal(scrim) && dismissible && !busy) {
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
    if (closeBtn) {
      closeBtn.disabled = busy;
    }
  }

  function setTitle(nextTitle) {
    heading.textContent = String(nextTitle || "");
  }

  function setSubtitle(nextSubtitle, { mono = false } = {}) {
    const text = nextSubtitle ? String(nextSubtitle).trim() : "";
    subtitleEl.textContent = text;
    subtitleEl.classList.toggle("agm-mono", Boolean(mono));
    subtitleEl.classList.toggle("agm-hidden", !text);
  }

  setSubtitle(options.subtitle || "", { mono: Boolean(options.subtitleMono) });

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
  scrim.setTitle = setTitle;
  scrim.setSubtitle = setSubtitle;
  scrim.setActions = setActions;
  scrim.focusFirst = focusFirst;
  return scrim;
}
