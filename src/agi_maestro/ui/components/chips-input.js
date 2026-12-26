/**
 * Reusable string-list chips editor component (ADR 0019 §2.3, docs/gui-design.md).
 *
 * Renders string items as removable chips with a text input and Add button.
 * Pressing Enter adds a chip without submitting the enclosing form; pressing
 * Backspace in an empty input removes the last chip. All item text is rendered
 * strictly via textContent.
 */

import { t } from "../i18n.js";
import { button } from "./button.js";
import { icon } from "./icon.js";

/**
 * Create a chips editor for a string list.
 *
 * @param {{
 *   id?: string,
 *   values?: string[],
 *   placeholder?: string,
 *   ariaLabel?: string,
 *   mono?: boolean,
 *   onChange?: (nextValues: string[]) => void,
 * }} [options]
 * @returns {HTMLDivElement & {getValues: () => string[], setValues: (list: string[]) => void, input: HTMLInputElement}}
 */
export function chipsInput(options = {}) {
  let values = Array.isArray(options.values)
    ? options.values.map((v) => String(v ?? "").trim()).filter(Boolean)
    : [];

  const root = document.createElement("div");
  root.className = "agm-chips-editor";

  const listEl = document.createElement("div");
  listEl.className = "agm-chips-list";
  listEl.setAttribute("role", "list");
  if (options.ariaLabel) {
    listEl.setAttribute("aria-label", options.ariaLabel);
  }

  const inputRow = document.createElement("div");
  inputRow.className = "agm-chips-input-row";

  const input = document.createElement("input");
  input.type = "text";
  input.className = options.mono ? "agm-input agm-mono" : "agm-input";
  input.autocomplete = "off";
  input.spellcheck = false;
  if (options.id) {
    input.id = options.id;
  }
  if (options.placeholder) {
    input.placeholder = options.placeholder;
  }

  function notify() {
    // A chip added or removed by a click is an edit that no input event reports.
    root.dispatchEvent(new Event("change", { bubbles: true }));
    if (typeof options.onChange === "function") {
      options.onChange([...values]);
    }
  }

  function renderChips() {
    listEl.replaceChildren();
    if (values.length === 0) {
      const emptyEl = document.createElement("span");
      emptyEl.className = "agm-chips-empty";
      emptyEl.textContent = t("settings.chipsEmpty");
      listEl.appendChild(emptyEl);
      return;
    }
    values.forEach((item, index) => {
      const chip = document.createElement("span");
      chip.className = options.mono ? "agm-chip agm-mono" : "agm-chip";
      chip.setAttribute("role", "listitem");

      const textEl = document.createElement("span");
      textEl.className = "agm-chip-text";
      textEl.textContent = item;
      chip.appendChild(textEl);

      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "agm-chip-remove";
      removeBtn.setAttribute("aria-label", t("settings.chipRemove", { value: item }));
      removeBtn.title = t("settings.chipRemove", { value: item });
      removeBtn.appendChild(icon("x", { size: 12 }));
      removeBtn.addEventListener("click", () => {
        values.splice(index, 1);
        renderChips();
        notify();
        input.focus();
      });
      chip.appendChild(removeBtn);
      listEl.appendChild(chip);
    });
  }

  function addCurrentInput() {
    const raw = (input.value || "").trim();
    if (!raw) {
      return false;
    }
    values.push(raw);
    input.value = "";
    renderChips();
    notify();
    return true;
  }

  const addBtn = button(t("settings.chipAdd"), {
    kind: "secondary",
    iconName: "plus",
    onClick: () => {
      addCurrentInput();
      input.focus();
    },
  });

  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      addCurrentInput();
    } else if (event.key === "Backspace" && !input.value && values.length > 0) {
      event.preventDefault();
      values.pop();
      renderChips();
      notify();
    }
  });

  inputRow.appendChild(input);
  inputRow.appendChild(addBtn);

  root.appendChild(listEl);
  root.appendChild(inputRow);

  renderChips();

  root.getValues = () => {
    const pending = (input.value || "").trim();
    return pending ? [...values, pending] : [...values];
  };
  root.setValues = (nextList) => {
    values = Array.isArray(nextList)
      ? nextList.map((v) => String(v ?? "").trim()).filter(Boolean)
      : [];
    renderChips();
  };
  root.input = input;
  return root;
}
