/**
 * History API router for the GUI under /ui/ (docs/gui-design.md).
 *
 * The Engine serves index.html for every extensionless path under /ui/, so deep links
 * restore directly after sign-in or page reload.
 */

export const UI_BASE = "/ui";

const routeListeners = new Set();
let listening = false;

function safeDecode(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

function splitTarget(rawTarget) {
  const text = typeof rawTarget === "string" ? rawTarget : "";
  const hashIndex = text.indexOf("#");
  if (hashIndex === -1) {
    return { pathname: text, hash: "" };
  }
  return {
    pathname: text.slice(0, hashIndex),
    hash: text.slice(hashIndex + 1),
  };
}

export function normalizePath(pathname) {
  const { pathname: rawPath } = splitTarget(pathname);
  if (!rawPath || rawPath === UI_BASE || rawPath === `${UI_BASE}/`) {
    return `${UI_BASE}/`;
  }
  if (!rawPath.startsWith(`${UI_BASE}/`)) {
    return `${UI_BASE}/`;
  }
  return rawPath.length > UI_BASE.length + 1 && rawPath.endsWith("/")
    ? rawPath.slice(0, -1)
    : rawPath;
}

function normalizeTarget(rawTarget) {
  const { pathname, hash } = splitTarget(rawTarget);
  const normalized = normalizePath(pathname);
  return hash ? `${normalized}#${hash}` : normalized;
}

export function parseRoute(pathname, hash = "") {
  const split = splitTarget(pathname);
  const path = normalizePath(split.pathname);
  const rawHash = hash ? String(hash).replace(/^#/, "") : split.hash;
  const cleanHash = rawHash ? safeDecode(rawHash) : "";
  const rest = path.slice(UI_BASE.length).replace(/^\/+/, "");
  if (!rest) {
    return { name: "overview", nav: "overview", path: `${UI_BASE}/`, hash: cleanHash, params: {} };
  }

  const segments = rest.split("/").map(safeDecode);
  const [first, second] = segments;

  if (first === "projects") {
    if (second && segments.length === 2) {
      return {
        name: "project-detail",
        nav: "projects",
        path,
        hash: cleanHash,
        params: { projectKey: second },
      };
    }
    if (segments.length === 1) {
      return { name: "projects", nav: "projects", path, hash: cleanHash, params: {} };
    }
  }

  if (first === "runs" && second && segments.length === 2) {
    return {
      name: "run-detail",
      nav: "projects",
      path,
      hash: cleanHash,
      params: { runId: second },
    };
  }

  if (first === "findings") {
    if (second && segments.length === 2) {
      return {
        name: "finding-detail",
        nav: "findings",
        path,
        hash: cleanHash,
        params: { findingId: second },
      };
    }
    if (segments.length === 1) {
      return { name: "findings", nav: "findings", path, hash: cleanHash, params: {} };
    }
  }

  if (first === "jobs") {
    if (second && segments.length === 2) {
      return {
        name: "job-detail",
        nav: "jobs",
        path,
        hash: cleanHash,
        params: { jobId: second },
      };
    }
    if (segments.length === 1) {
      return { name: "jobs", nav: "jobs", path, hash: cleanHash, params: {} };
    }
  }

  if (first === "alerts" && segments.length === 1) {
    return { name: "alerts", nav: "alerts", path, hash: cleanHash, params: {} };
  }
  if (first === "models" && segments.length === 1) {
    return { name: "models", nav: "models", path, hash: cleanHash, params: {} };
  }
  if (first === "usage" && segments.length === 1) {
    return { name: "usage", nav: "usage", path, hash: cleanHash, params: {} };
  }
  if (first === "engine" && segments.length === 1) {
    return { name: "engine", nav: "engine", path, hash: cleanHash, params: {} };
  }
  if (first === "upkeep" && segments.length === 1) {
    return { name: "upkeep", nav: "upkeep", path, hash: cleanHash, params: {} };
  }
  if (first === "settings" && segments.length === 1) {
    return { name: "settings", nav: "settings", path, hash: cleanHash, params: {} };
  }

  return { name: "not-found", nav: null, path, hash: cleanHash, params: {} };
}

export function currentRoute() {
  return parseRoute(window.location.pathname, window.location.hash);
}

function emitRoute() {
  const route = currentRoute();
  for (const listener of routeListeners) {
    listener(route);
  }
}

export function startRouter() {
  if (listening) {
    return;
  }
  listening = true;
  window.addEventListener("popstate", emitRoute);
  window.addEventListener("hashchange", emitRoute);
}

export function navigate(path, options = {}) {
  const target = normalizeTarget(path);
  const current = normalizeTarget(`${window.location.pathname}${window.location.hash || ""}`);
  if (target !== current) {
    if (options.replace) {
      window.history.replaceState({}, "", target);
    } else {
      window.history.pushState({}, "", target);
    }
  }
  emitRoute();
}

export function onRouteChange(listener) {
  startRouter();
  routeListeners.add(listener);
  return () => routeListeners.delete(listener);
}

/**
 * Attach SPA navigation to an anchor pointing inside /ui/.
 */
export function bindRouteLink(anchor, path) {
  const target = normalizeTarget(path);
  anchor.href = target;
  anchor.addEventListener("click", (event) => {
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    navigate(target);
  });
}
