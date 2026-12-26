/**
 * A folder path with a "Browse…" button (docs/gui-design.md, ADR 0026 §5).
 *
 * The button opens this computer's own folder window, through the program; where no window can open (a server without
 * a display, a phone), the page's own folder list takes its place. `field()` takes the row as a composite: the label
 * and the errors belong to the text input, which stays editable for whoever has the path at hand.
 */

import { ApiError, pickFolder } from "../api.js";
import { t } from "../i18n.js";
import { button } from "./button.js";
import { openFolderPickerDialog } from "./folder-picker-dialog.js";
import { toast } from "./toast.js";

/** Close every folder window a part of the page has opened, before that part goes away. */
export function closePathInputs(root) {
  for (const row of root.querySelectorAll(".agm-path-input-row")) {
    if (typeof row.close === "function") {
      row.close();
    }
  }
}

/**
 * @param {HTMLInputElement} input the path's own text input
 * @param {{
 *   title?: string,
 *   onPicked?: (path: string) => void,
 *   onAlreadyOpen?: () => void,
 * }} [options]
 * @returns {HTMLDivElement & {input: HTMLInputElement, close: () => void}}
 */
export function pathInput(input, options = {}) {
  const title = options.title || t("projects.browseDialogTitle");
  let controller = null;
  let pageList = null;
  let closed = false;

  const browseBtn = button(t("projects.browseButton"), {
    kind: "secondary",
    iconName: "folder",
    onClick: () => browse(),
  });

  const row = document.createElement("div");
  row.className = "agm-path-input-row";
  row.appendChild(input);
  row.appendChild(browseBtn);
  row.input = input;

  // A form that is gone (its dialog closed, its screen left) takes no answer any more.
  const gone = () => closed || !input.isConnected;

  // A screen that redraws by itself reads this mark and leaves the field in place until the folder window answers.
  function syncPending() {
    if (controller || pageList) {
      row.setAttribute("data-pick-pending", "true");
    } else {
      row.removeAttribute("data-pick-pending");
    }
  }

  function setWaiting(waiting) {
    browseBtn.disabled = waiting;
    if (waiting) {
      browseBtn.setAttribute("aria-busy", "true");
    } else {
      browseBtn.removeAttribute("aria-busy");
    }
    const label = browseBtn.querySelector("span:last-child");
    if (label) {
      label.textContent = waiting ? t("projects.browseWaiting") : t("projects.browseButton");
    }
  }

  function take(path) {
    input.value = path;
    input.dispatchEvent(new Event("change", { bubbles: true }));
    if (typeof options.onPicked === "function") {
      options.onPicked(path);
    }
  }

  function openPageList() {
    if (gone()) {
      return;
    }
    if (pageList) {
      pageList.close();
    }
    pageList = openFolderPickerDialog({
      startPath: (input.value || "").trim(),
      title,
      onChoose: (path) => {
        pageList = null;
        syncPending();
        if (!gone()) {
          take(path);
        }
      },
      onClose: () => {
        pageList = null;
        syncPending();
      },
    });
    syncPending();
  }

  async function browse() {
    if (gone() || controller) {
      return;
    }
    const request = new AbortController();
    controller = request;
    syncPending();
    setWaiting(true);
    try {
      const answer = await pickFolder(
        { start: (input.value || "").trim(), title },
        { signal: request.signal }
      );
      if (gone() || controller !== request) {
        return;
      }
      const status = answer && typeof answer.status === "string" ? answer.status.toUpperCase() : "";
      if (status === "PICKED" && typeof answer.path === "string" && answer.path.trim()) {
        take(answer.path.trim());
      } else if (status === "UNAVAILABLE") {
        openPageList();
      }
    } catch (error) {
      if (gone() || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 404) {
        // An older Engine without the folder endpoints: the path can still be typed.
        browseBtn.classList.add("agm-hidden");
        return;
      }
      if (error instanceof ApiError && error.status === 409) {
        if (typeof options.onAlreadyOpen === "function") {
          options.onAlreadyOpen();
        } else {
          toast(t("projects.browseAlreadyOpen"), { tone: "info" });
        }
        return;
      }
      openPageList();
    } finally {
      if (controller === request) {
        controller = null;
      }
      syncPending();
      if (!gone()) {
        setWaiting(false);
      }
    }
  }

  row.close = () => {
    closed = true;
    if (controller) {
      controller.abort();
      controller = null;
    }
    if (pageList) {
      pageList.close();
      pageList = null;
    }
    syncPending();
  };

  return row;
}
