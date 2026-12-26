/**
 * In-app folder picker dialog (fallback when the OS native dialog is unavailable).
 *
 * Reads GET /ui/api/folders?path= and lets the owner navigate roots/drives,
 * breadcrumbs, parent folder, and child folders (highlighting Git repositories)
 * with mouse or keyboard before clicking "Choose this folder".
 */

import { ApiError, listFolders } from "../api.js";
import { badge } from "./badge.js";
import { button } from "./button.js";
import { dialog } from "./dialog.js";
import { errorBanner } from "./error-banner.js";
import { icon } from "./icon.js";
import { skeleton } from "./skeleton.js";
import { t } from "../i18n.js";

/**
 * Split a Windows or POSIX absolute path into clickable breadcrumb segments.
 */
function buildBreadcrumbs(pathText) {
  const raw = typeof pathText === "string" ? pathText.trim() : "";
  if (!raw) {
    return [];
  }
  const isWindows = /^[a-zA-Z]:[\\/]/.test(raw) || raw.includes("\\");
  const sep = isWindows ? "\\" : "/";

  if (isWindows) {
    const cleaned = raw.replace(/\//g, "\\").replace(/\\+$/, "");
    const parts = cleaned.split("\\").filter(Boolean);
    if (parts.length === 0) {
      return [];
    }
    const crumbs = [];
    let acc = "";
    for (let i = 0; i < parts.length; i += 1) {
      if (i === 0) {
        acc = `${parts[0]}\\`;
      } else {
        acc = acc.endsWith("\\") ? `${acc}${parts[i]}` : `${acc}${sep}${parts[i]}`;
      }
      crumbs.push({ label: parts[i], path: acc });
    }
    return crumbs;
  }

  const cleaned = raw.replace(/\/+$/, "") || "/";
  if (cleaned === "/") {
    return [{ label: "/", path: "/" }];
  }
  const parts = cleaned.split("/").filter(Boolean);
  const crumbs = [{ label: "/", path: "/" }];
  let acc = "";
  for (const part of parts) {
    acc += `/${part}`;
    crumbs.push({ label: part, path: acc });
  }
  return crumbs;
}

/**
 * Open the in-app folder browser dialog.
 *
 * @param {{
 *   startPath?: string,
 *   title?: string,
 *   onChoose?: (path: string) => void,
 *   onClose?: () => void,
 * }} [options]
 */
export function openFolderPickerDialog(options = {}) {
  let closed = false;
  let activeController = null;
  let currentPath = typeof options.startPath === "string" ? options.startPath.trim() : "";
  let parentPath = null;
  let roots = [];
  let homePath = "";
  let listed = false;
  // Set while a load that was started from inside the picker is under way: its redraw removes the focused control.
  let restoreFocus = false;

  const bodyEl = document.createElement("div");
  bodyEl.className = "agm-folder-picker";

  const rootsBar = document.createElement("div");
  rootsBar.className = "agm-folder-roots";
  rootsBar.setAttribute("aria-label", t("projects.folderRootsLabel"));
  bodyEl.appendChild(rootsBar);

  const navBar = document.createElement("div");
  navBar.className = "agm-folder-nav";
  const upBtn = button(t("projects.folderUp"), {
    kind: "secondary",
    iconName: "chevron-up",
    onClick: () => {
      if (parentPath) {
        loadFolder(parentPath);
      }
    },
  });
  upBtn.disabled = true;

  const breadcrumbsEl = document.createElement("nav");
  breadcrumbsEl.className = "agm-folder-breadcrumbs";
  breadcrumbsEl.setAttribute("aria-label", t("projects.folderBreadcrumbsLabel"));

  navBar.appendChild(upBtn);
  navBar.appendChild(breadcrumbsEl);
  bodyEl.appendChild(navBar);

  const listWrap = document.createElement("div");
  listWrap.className = "agm-folder-list-wrap";
  bodyEl.appendChild(listWrap);

  const truncatedNote = document.createElement("div");
  truncatedNote.className = "agm-section-meta agm-hidden";
  truncatedNote.textContent = t("projects.folderTruncated");
  bodyEl.appendChild(truncatedNote);

  const currentLine = document.createElement("div");
  currentLine.className = "agm-folder-current agm-mono";
  currentLine.setAttribute("aria-live", "polite");
  bodyEl.appendChild(currentLine);

  const chooseBtn = button(t("projects.folderChoose"), {
    kind: "primary",
    iconName: "check",
    disabled: true,
    onClick: () => {
      if (!currentPath) {
        return;
      }
      const chosen = currentPath;
      dlg.close();
      if (typeof options.onChoose === "function") {
        options.onChoose(chosen);
      }
    },
  });

  const dlg = dialog(
    options.title || t("projects.folderPickerTitle"),
    bodyEl,
    [
      button(t("common.cancel"), {
        kind: "secondary",
        onClick: () => dlg.close(),
      }),
      chooseBtn,
    ],
    {
      onClose: () => {
        closed = true;
        if (activeController) {
          activeController.abort();
          activeController = null;
        }
        if (typeof options.onClose === "function") {
          options.onClose();
        }
      },
    }
  );

  function renderRoots() {
    rootsBar.replaceChildren();
    if (homePath) {
      rootsBar.appendChild(
        button(t("projects.folderHome"), {
          kind: "ghost",
          iconName: "home",
          className: "agm-folder-root-btn",
          onClick: () => loadFolder(homePath),
        })
      );
    }
    for (const rootPath of roots) {
      rootsBar.appendChild(
        button(rootPath, {
          kind: "ghost",
          className: "agm-folder-root-btn agm-mono",
          onClick: () => loadFolder(rootPath),
        })
      );
    }
    rootsBar.classList.toggle("agm-hidden", rootsBar.childElementCount === 0);
  }

  function renderBreadcrumbs() {
    breadcrumbsEl.replaceChildren();
    const crumbs = buildBreadcrumbs(currentPath);
    for (let i = 0; i < crumbs.length; i += 1) {
      if (i > 0) {
        const sep = document.createElement("span");
        sep.className = "agm-folder-crumb-sep";
        sep.setAttribute("aria-hidden", "true");
        sep.textContent = "/";
        breadcrumbsEl.appendChild(sep);
      }
      const crumb = crumbs[i];
      const isLast = i === crumbs.length - 1;
      if (isLast) {
        const span = document.createElement("span");
        span.className = "agm-folder-crumb agm-folder-crumb--current";
        span.textContent = crumb.label;
        breadcrumbsEl.appendChild(span);
      } else {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "agm-folder-crumb agm-folder-crumb--link";
        btn.textContent = crumb.label;
        btn.addEventListener("click", () => loadFolder(crumb.path));
        breadcrumbsEl.appendChild(btn);
      }
    }
  }

  function renderFolders(folders) {
    if (!Array.isArray(folders) || folders.length === 0) {
      const emptyEl = document.createElement("div");
      emptyEl.className = "agm-folder-empty";
      emptyEl.textContent = t("projects.folderEmpty");
      listWrap.replaceChildren(emptyEl);
      return;
    }

    const listEl = document.createElement("div");
    listEl.className = "agm-folder-list";
    listEl.setAttribute("role", "list");

    const itemButtons = [];
    for (const entry of folders) {
      const itemBtn = document.createElement("button");
      itemBtn.type = "button";
      itemBtn.className = "agm-folder-item";
      itemBtn.setAttribute("role", "listitem");

      const left = document.createElement("span");
      left.className = "agm-folder-item-main";
      left.appendChild(icon("folder", { size: 16 }));
      const nameEl = document.createElement("span");
      nameEl.className = "agm-folder-item-name agm-truncate";
      nameEl.textContent = entry.name || entry.path;
      nameEl.title = entry.path || "";
      left.appendChild(nameEl);
      itemBtn.appendChild(left);

      if (entry.repo) {
        itemBtn.appendChild(
          badge(t("projects.folderGitRepoBadge"), { tone: "success", icon: "check" })
        );
      }

      itemBtn.addEventListener("click", () => {
        if (entry.path) {
          loadFolder(entry.path);
        }
      });

      itemBtn.addEventListener("keydown", (event) => {
        const idx = itemButtons.indexOf(itemBtn);
        if (event.key === "ArrowDown" && idx >= 0 && idx < itemButtons.length - 1) {
          event.preventDefault();
          itemButtons[idx + 1].focus();
        } else if (event.key === "ArrowUp" && idx > 0) {
          event.preventDefault();
          itemButtons[idx - 1].focus();
        }
      });

      listEl.appendChild(itemBtn);
      itemButtons.push(itemBtn);
    }
    listWrap.replaceChildren(listEl);
  }

  function focusAfterLoad() {
    const active = document.activeElement;
    // The owner may have moved on to a button of the dialog while the folder was read.
    if (restoreFocus && (!active || active === document.body || bodyEl.contains(active))) {
      const next = listWrap.querySelector(".agm-folder-item") || (upBtn.disabled ? chooseBtn : upBtn);
      next.focus();
    }
    restoreFocus = false;
  }

  async function loadFolder(targetPath) {
    if (closed) {
      return;
    }
    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;
    restoreFocus = restoreFocus || bodyEl.contains(document.activeElement);
    listWrap.replaceChildren(skeleton({ rows: 4, label: t("projects.folderLoading") }));
    truncatedNote.classList.add("agm-hidden");

    try {
      const data = await listFolders(targetPath, { signal: controller.signal });
      if (closed || activeController !== controller) {
        return;
      }
      currentPath = typeof data.path === "string" ? data.path : targetPath;
      parentPath = typeof data.parent === "string" && data.parent ? data.parent : null;
      roots = Array.isArray(data.roots) ? data.roots.filter((r) => typeof r === "string") : [];
      homePath = typeof data.home === "string" ? data.home : "";

      listed = true;
      upBtn.disabled = !parentPath;
      chooseBtn.disabled = !currentPath;
      currentLine.textContent = currentPath || "";
      truncatedNote.classList.toggle("agm-hidden", !data.truncated);

      renderRoots();
      renderBreadcrumbs();
      renderFolders(Array.isArray(data.folders) ? data.folders : []);
      focusAfterLoad();
    } catch (error) {
      if (closed || (error && error.name === "AbortError")) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      const isNotFound = error instanceof ApiError && error.status === 404;
      // A typed path that cannot be read would leave nothing to navigate from: start at the home folder instead.
      if (!listed && targetPath && !isNotFound) {
        currentPath = "";
        loadFolder("");
        return;
      }
      listWrap.replaceChildren(
        errorBanner(
          t("projects.folderLoadErrorTitle"),
          isNotFound ? t("projects.folderUnavailableBody") : t("projects.folderLoadErrorBody"),
          isNotFound ? null : () => loadFolder(targetPath)
        )
      );
    } finally {
      if (activeController === controller) {
        activeController = null;
      }
    }
  }

  dlg.open();
  loadFolder(currentPath);

  return {
    close() {
      dlg.close();
    },
  };
}
