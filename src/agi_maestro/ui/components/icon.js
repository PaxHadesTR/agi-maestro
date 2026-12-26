/**
 * Inline SVG icon loader (docs/gui-design.md).
 *
 * Loads 24x24 outline SVG icons from ui/icons/<name>.svg via same-origin fetch,
 * parses them with DOMParser, reconstructs only allowlisted SVG geometry elements
 * and attributes via createElementNS, and caches each parsed template.
 */

import { SVG_NS } from "./svg.js";

const ALLOWED_TAGS = new Set([
  "svg",
  "path",
  "circle",
  "rect",
  "line",
  "polyline",
  "polygon",
  "ellipse",
  "g",
]);

const ALLOWED_ATTRS = new Set([
  "viewBox",
  "fill",
  "stroke",
  "stroke-width",
  "stroke-linecap",
  "stroke-linejoin",
  "d",
  "cx",
  "cy",
  "r",
  "rx",
  "ry",
  "x",
  "y",
  "x1",
  "y1",
  "x2",
  "y2",
  "width",
  "height",
  "points",
]);

const SAFE_NAME_RE = /^[a-z0-9-]+$/;

const templateCache = new Map();
const pendingCache = new Map();

function sanitizeSvgNode(source, ns) {
  const tag = source.localName ? source.localName.toLowerCase() : "";
  if (!ALLOWED_TAGS.has(tag)) {
    return null;
  }
  const clean = document.createElementNS(ns, tag);
  for (const attr of source.attributes) {
    if (ALLOWED_ATTRS.has(attr.name)) {
      clean.setAttribute(attr.name, attr.value);
    }
  }
  for (const child of source.children) {
    const cleanChild = sanitizeSvgNode(child, ns);
    if (cleanChild) {
      clean.appendChild(cleanChild);
    }
  }
  return clean;
}

async function loadIconTemplate(name) {
  if (templateCache.has(name)) {
    return templateCache.get(name);
  }
  if (pendingCache.has(name)) {
    return pendingCache.get(name);
  }
  if (!SAFE_NAME_RE.test(name)) {
    return null;
  }

  const promise = (async () => {
    try {
      const url = new URL(`../icons/${name}.svg`, import.meta.url);
      const response = await fetch(url, { credentials: "same-origin" });
      if (!response.ok) {
        return null;
      }
      const svgText = await response.text();
      const parser = new DOMParser();
      const doc = parser.parseFromString(svgText, "image/svg+xml");
      const root = doc.documentElement;
      if (!root || root.localName.toLowerCase() !== "svg" || doc.querySelector("parsererror")) {
        return null;
      }
      const cleanRoot = sanitizeSvgNode(root, SVG_NS);
      if (!cleanRoot) {
        return null;
      }
      cleanRoot.setAttribute("aria-hidden", "true");
      cleanRoot.setAttribute("focusable", "false");
      templateCache.set(name, cleanRoot);
      return cleanRoot;
    } catch {
      return null;
    } finally {
      pendingCache.delete(name);
    }
  })();

  pendingCache.set(name, promise);
  return promise;
}

/**
 * Render an inline SVG icon element.
 *
 * @param {string} name - Icon file basename under ui/icons/.
 * @param {{size?: 16|20, className?: string, label?: string}} [options]
 * @returns {HTMLSpanElement}
 */
export function icon(name, options = {}) {
  const size = options.size === 20 ? 20 : 16;
  const wrapper = document.createElement("span");
  wrapper.className = `agm-icon agm-icon--${size}${options.className ? ` ${options.className}` : ""}`;

  if (options.label) {
    wrapper.setAttribute("role", "img");
    wrapper.setAttribute("aria-label", options.label);
  } else {
    wrapper.setAttribute("aria-hidden", "true");
  }

  const cached = templateCache.get(name);
  if (cached) {
    wrapper.appendChild(cached.cloneNode(true));
  } else {
    loadIconTemplate(name).then((template) => {
      if (template && wrapper.childElementCount === 0) {
        wrapper.appendChild(template.cloneNode(true));
      }
    });
  }

  return wrapper;
}
