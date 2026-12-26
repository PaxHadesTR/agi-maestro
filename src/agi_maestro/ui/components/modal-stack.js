/**
 * Shared modal stack for layered overlays (dialog and side-sheet).
 *
 * Only the topmost layer in the stack handles Escape, Tab focus trapping, and
 * scrim clicks, so a confirmation dialog opened over a side sheet traps focus
 * inside itself and Escape closes only the dialog. Closing a layer restores
 * focus to the element that was focused when that layer opened.
 */

const modalStack = [];

/**
 * Push a modal scrim onto the top of the stack.
 *
 * @param {HTMLElement} element
 * @param {HTMLElement|null} [previousFocus]
 */
export function pushModal(element, previousFocus = null) {
  if (!element) {
    return;
  }
  const existing = modalStack.findIndex((entry) => entry.element === element);
  if (existing !== -1) {
    modalStack.splice(existing, 1);
  }
  modalStack.push({ element, previousFocus: previousFocus || null });
}

/**
 * Remove a modal scrim from the stack and restore focus to the element that
 * opened it when still connected.
 *
 * @param {HTMLElement} element
 * @returns {HTMLElement|null}
 */
export function popModal(element) {
  const index = modalStack.findIndex((entry) => entry.element === element);
  if (index === -1) {
    return null;
  }
  const [entry] = modalStack.splice(index, 1);
  const target = entry ? entry.previousFocus : null;
  if (target && typeof target.focus === "function" && (!("isConnected" in target) || target.isConnected)) {
    target.focus();
  }
  return target;
}

/**
 * Whether ``element`` is currently the topmost open modal layer.
 *
 * @param {HTMLElement} element
 * @returns {boolean}
 */
export function isTopModal(element) {
  return modalStack.length > 0 && modalStack[modalStack.length - 1].element === element;
}

/**
 * Number of currently open modal layers (exposed for tests).
 *
 * @returns {number}
 */
export function modalStackDepth() {
  return modalStack.length;
}
