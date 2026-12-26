/**
 * Form field component (docs/gui-design.md).
 *
 * Label above (13px, secondary), 36px input, help or error underneath (12px;
 * error in --danger with alert-circle icon). Errors appear on submit and clear
 * automatically when the input changes.
 */

import { icon } from "./icon.js";

let nextFieldId = 1;

/**
 * @param {string} labelText
 * @param {HTMLInputElement|HTMLTextAreaElement|HTMLSelectElement} input
 * @param {{id?: string, help?: string, error?: string, extraDescribedBy?: string}} [options]
 * @returns {HTMLDivElement & {setError: (msg: string) => void, clearError: () => void}}
 */
export function field(labelText, input, options = {}) {
  const isComposite = Boolean(input && input.input instanceof HTMLElement);
  const control = isComposite ? input.input : input;
  const id = options.id || control.id || `agm-field-${nextFieldId++}`;
  control.id = id;
  if (!isComposite && !control.classList.contains("agm-input")) {
    control.classList.add("agm-input");
  }

  const wrap = document.createElement("div");
  wrap.className = "agm-field";

  const label = document.createElement("label");
  label.className = "agm-field-label";
  label.htmlFor = id;
  label.textContent = labelText;
  wrap.appendChild(label);
  wrap.appendChild(input);

  const helpId = `${id}-help`;
  const errorId = `${id}-error`;

  let helpEl = null;
  if (options.help) {
    helpEl = document.createElement("div");
    helpEl.id = helpId;
    helpEl.className = "agm-field-help";
    helpEl.textContent = options.help;
    wrap.appendChild(helpEl);
  }

  const errorEl = document.createElement("div");
  errorEl.id = errorId;
  errorEl.className = "agm-field-error agm-hidden";
  errorEl.setAttribute("role", "alert");
  errorEl.appendChild(icon("alert-circle", { size: 16 }));
  const errorText = document.createElement("span");
  errorEl.appendChild(errorText);
  wrap.appendChild(errorEl);

  function syncDescribedBy(hasError) {
    const ids = [];
    if (hasError) {
      ids.push(errorId);
    } else if (helpEl) {
      ids.push(helpId);
    }
    if (options.extraDescribedBy) {
      ids.push(options.extraDescribedBy);
    }
    if (ids.length > 0) {
      control.setAttribute("aria-describedby", ids.join(" "));
    } else {
      control.removeAttribute("aria-describedby");
    }
  }

  function setError(message) {
    const text = message ? String(message) : "";
    if (!text) {
      clearError();
      return;
    }
    wrap.classList.add("agm-field--error");
    control.setAttribute("aria-invalid", "true");
    errorText.textContent = text;
    errorEl.classList.remove("agm-hidden");
    if (helpEl) {
      helpEl.classList.add("agm-hidden");
    }
    syncDescribedBy(true);
  }

  function clearError() {
    wrap.classList.remove("agm-field--error");
    control.removeAttribute("aria-invalid");
    errorText.textContent = "";
    errorEl.classList.add("agm-hidden");
    if (helpEl) {
      helpEl.classList.remove("agm-hidden");
    }
    syncDescribedBy(false);
  }

  // Errors appear on submit and clear when the field changes (docs/gui-design.md).
  control.addEventListener("input", () => {
    if (wrap.classList.contains("agm-field--error")) {
      clearError();
    }
  });

  if (options.error) {
    setError(options.error);
  } else {
    syncDescribedBy(false);
  }

  wrap.setError = setError;
  wrap.clearError = clearError;
  return wrap;
}
