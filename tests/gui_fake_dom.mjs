/**
 * A small DOM for the GUI's behaviour tests under Node.js: enough of elements, events, focus and `fetch` to mount one
 * component or screen. It is not a browser: no layout, no CSS, and only the selectors the GUI's own code uses.
 *
 * `installDom(routes)` must run before a UI module is imported. `routes(path, init)` answers the API: it returns
 * `{status, body}`, or `undefined` for a 404. Files under `ui/` (the catalogs, the icons) are read from disk.
 */

import { readFile } from "node:fs/promises";

class Node_ {
  constructor() {
    this.parentNode = null;
    this.childNodes = [];
    this.listeners = new Map();
  }

  get isConnected() {
    return this === globalThis.document.documentElement || Boolean(this.parentNode && this.parentNode.isConnected);
  }

  get parentElement() {
    return this.parentNode;
  }

  get firstChild() {
    return this.childNodes[0] || null;
  }

  contains(other) {
    for (let node = other; node; node = node.parentNode) {
      if (node === this) {
        return true;
      }
    }
    return false;
  }

  addEventListener(type, listener) {
    if (!this.listeners.has(type)) {
      this.listeners.set(type, new Set());
    }
    this.listeners.get(type).add(listener);
  }

  removeEventListener(type, listener) {
    this.listeners.get(type)?.delete(listener);
  }

  /** Dispatch a `{type, key, ...}` object or an `Event`: target first, then its ancestors when it bubbles. */
  dispatchEvent(source) {
    let stopped = false;
    const event = {
      type: source.type,
      key: source.key,
      shiftKey: Boolean(source.shiftKey),
      bubbles: source.bubbles !== false,
      target: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {
        stopped = true;
      },
    };
    for (let node = this; node && !stopped; node = event.bubbles ? node.parentNode : null) {
      event.currentTarget = node;
      for (const listener of [...(node.listeners.get(event.type) || [])]) {
        listener(event);
      }
    }
    return !event.defaultPrevented;
  }
}

class Text_ extends Node_ {
  constructor(text) {
    super();
    this.data = String(text);
  }

  get textContent() {
    return this.data;
  }

  cloneNode() {
    return new Text_(this.data);
  }
}

function parseCompound(text) {
  const parts = [];
  // One simple selector: tag, .class, #id, [attr] or [attr="value"], :not(...) or :last-child.
  const pattern = new RegExp(
    String.raw`^(?:([a-zA-Z][\w-]*)|\.([\w-]+)|#([\w-]+)|\[([\w-]+)(?:=['"]?([^'"\]]*)['"]?)?\]` +
      String.raw`|:not\(((?:[^()]|\([^()]*\))*)\)|:(last-child))`
  );
  let rest = text;
  while (rest) {
    const match = pattern.exec(rest);
    if (!match) {
      throw new Error(`gui_fake_dom: unsupported selector "${text}"`);
    }
    const [, tag, cls, id, attr, value, not, last] = match;
    if (tag) {
      parts.push((el) => el.tagName === tag.toUpperCase());
    } else if (cls) {
      parts.push((el) => el.classList.contains(cls));
    } else if (id) {
      parts.push((el) => el.id === id);
    } else if (attr) {
      parts.push((el) => el.hasAttribute(attr) && (value === undefined || el.getAttribute(attr) === value));
    } else if (not) {
      const inner = parseCompound(not);
      parts.push((el) => !inner(el));
    } else if (last) {
      parts.push((el) => el.parentNode?.children.at(-1) === el);
    }
    rest = rest.slice(match[0].length);
  }
  return (el) => parts.every((part) => part(el));
}

function matcher(selector) {
  const alternatives = selector.split(",").map((alternative) => alternative.trim().split(/\s+/).map(parseCompound));
  return (el) =>
    alternatives.some((chain) => {
      let index = chain.length - 1;
      if (!chain[index](el)) {
        return false;
      }
      for (let node = el.parentNode; node && index > 0; node = node.parentNode) {
        if (node instanceof Element_ && chain[index - 1](node)) {
          index -= 1;
        }
      }
      return index === 0;
    });
}

class Element_ extends Node_ {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.localName = String(tag).toLowerCase();
    this.attributes_ = new Map();
    this.style = { setProperty() {} };
    this.value = "";
    this.checked = false;
    if (this.localName === "select") {
      // An untouched select answers with its first option, as in a browser.
      let chosen = null;
      Object.defineProperty(this, "value", {
        get: () => chosen ?? this.querySelector("option")?.value ?? "",
        set: (value) => {
          chosen = value;
        },
      });
    }
    const element = this;
    this.classList = {
      list: () => element.className.split(/\s+/).filter(Boolean),
      contains: (name) => element.classList.list().includes(name),
      add: (...names) => {
        element.className = [...new Set([...element.classList.list(), ...names])].join(" ");
      },
      remove: (...names) => {
        element.className = element.classList.list().filter((name) => !names.includes(name)).join(" ");
      },
      toggle: (name, force) => {
        const on = force === undefined ? !element.classList.contains(name) : Boolean(force);
        element.classList[on ? "add" : "remove"](name);
        return on;
      },
    };
    const attribute = (key) => `data-${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`;
    this.dataset = new Proxy(
      {},
      {
        get: (_, key) => element.attributes_.get(attribute(key)),
        set: (_, key, value) => {
          element.attributes_.set(attribute(key), String(value));
          return true;
        },
      }
    );
  }

  setAttribute(name, value) {
    this.attributes_.set(name, String(value));
  }

  getAttribute(name) {
    return this.attributes_.has(name) ? this.attributes_.get(name) : null;
  }

  hasAttribute(name) {
    return this.attributes_.has(name);
  }

  removeAttribute(name) {
    this.attributes_.delete(name);
  }

  get className() {
    return this.getAttribute("class") || "";
  }

  set className(value) {
    this.setAttribute("class", value);
  }

  get disabled() {
    return this.hasAttribute("disabled");
  }

  set disabled(value) {
    if (value) {
      this.setAttribute("disabled", "");
    } else {
      this.removeAttribute("disabled");
    }
  }

  get offsetParent() {
    return this.isConnected ? this.parentNode : null;
  }

  get children() {
    return this.childNodes.filter((node) => node instanceof Element_);
  }

  get childElementCount() {
    return this.children.length;
  }

  get firstElementChild() {
    return this.children[0] || null;
  }

  get textContent() {
    return this.childNodes.map((node) => node.textContent).join("");
  }

  set textContent(value) {
    this.replaceChildren(...(value === "" || value === null ? [] : [new Text_(value)]));
  }

  adopt(node, index) {
    if (node?.localName === "#fragment") {
      return [...node.childNodes].forEach((child, offset) => {
        this.adopt(child, index === undefined ? undefined : index + offset);
      });
    }
    const child = node instanceof Node_ ? node : new Text_(node);
    child.remove?.();
    this.childNodes.splice(index ?? this.childNodes.length, 0, child);
    child.parentNode = this;
    return child;
  }

  appendChild(node) {
    return this.adopt(node);
  }

  append(...nodes) {
    nodes.forEach((node) => this.adopt(node));
  }

  prepend(...nodes) {
    nodes.reverse().forEach((node) => this.adopt(node, 0));
  }

  insertBefore(node, before) {
    node.remove?.();
    const index = before ? this.childNodes.indexOf(before) : this.childNodes.length;
    return this.adopt(node, index);
  }

  removeChild(node) {
    this.childNodes = this.childNodes.filter((child) => child !== node);
    node.parentNode = null;
    return node;
  }

  remove() {
    this.parentNode?.removeChild(this);
  }

  replaceChildren(...nodes) {
    [...this.childNodes].forEach((child) => this.removeChild(child));
    this.append(...nodes);
  }

  cloneNode(deep) {
    const copy = new Element_(this.localName);
    this.attributes_.forEach((value, name) => copy.attributes_.set(name, value));
    if (deep) {
      this.childNodes.forEach((child) => copy.appendChild(child.cloneNode(true)));
    }
    return copy;
  }

  *walk() {
    for (const child of this.children) {
      yield child;
      yield* child.walk();
    }
  }

  querySelectorAll(selector) {
    const matches = matcher(selector);
    return [...this.walk()].filter(matches);
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }

  closest(selector) {
    let node = this;
    while (node && typeof node.matches === "function") {
      if (node.matches(selector)) {
        return node;
      }
      node = node.parentNode;
    }
    return null;
  }

  matches(selector) {
    return matcher(selector)(this);
  }

  focus() {
    if (this.isConnected && !this.disabled) {
      globalThis.document.focused = this;
    }
  }

  blur() {
    globalThis.document.focused = null;
  }

  click() {
    if (!this.disabled) {
      this.focus();
      this.dispatchEvent({ type: "click" });
    }
  }

  select() {}

  setSelectionRange() {}

  scrollIntoView() {}
}

// Properties the GUI assigns that a selector or an assertion reads back as attributes.
for (const [property, name] of [["id", "id"], ["type", "type"], ["title", "title"], ["href", "href"]]) {
  Object.defineProperty(Element_.prototype, property, {
    get() {
      return this.getAttribute(name) || "";
    },
    set(value) {
      this.setAttribute(name, value);
    },
  });
}

class Document_ extends Node_ {
  constructor() {
    super();
    this.focused = null;
    this.visibilityState = "visible";
    this.documentElement = new Element_("html");
    this.documentElement.parentNode = this;
    this.body = this.documentElement.appendChild(new Element_("body"));
  }

  get activeElement() {
    return this.focused && this.focused.isConnected ? this.focused : this.body;
  }

  createElement(tag) {
    return new Element_(tag);
  }

  createElementNS(_, tag) {
    return new Element_(tag);
  }

  createDocumentFragment() {
    return new Element_("#fragment");
  }

  createTextNode(text) {
    return new Text_(text);
  }

  getElementById(id) {
    return this.documentElement.querySelector(`#${id}`);
  }

  querySelectorAll(selector) {
    return this.documentElement.querySelectorAll(selector);
  }

  querySelector(selector) {
    return this.documentElement.querySelector(selector);
  }
}

const UI_ROOT = new URL("../src/agi_maestro/ui/", import.meta.url).href;

function response(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => "application/json" },
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

/** Let every pending answer and re-render happen. */
export function settle(milliseconds = 30) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

export function installDom(routes = () => undefined) {
  const document = new Document_();
  const storage = new Map();
  const unref = (timer) => {
    timer.unref?.();
    return timer;
  };
  const window = new Node_();
  Object.assign(window, {
    innerWidth: 1400,
    location: { pathname: "/ui/", search: "", hash: "", origin: "http://127.0.0.1" },
    history: { pushState() {}, replaceState() {} },
    localStorage: {
      getItem: (key) => (storage.has(key) ? storage.get(key) : null),
      setItem: (key, value) => storage.set(key, String(value)),
      removeItem: (key) => storage.delete(key),
    },
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }),
    setTimeout: (fn, ms) => unref(setTimeout(fn, ms)),
    setInterval: (fn, ms) => unref(setInterval(fn, ms)),
    clearTimeout,
    clearInterval,
    queueMicrotask,
  });
  window.sessionStorage = window.localStorage;
  document.parentNode = window;
  Object.assign(globalThis, {
    document,
    window,
    Node: Node_,
    HTMLElement: Element_,
    fetch: async (input, init = {}) => {
      const url = String(input);
      if (url.startsWith(UI_ROOT)) {
        try {
          return response(200, JSON.parse(await readFile(new URL(url), "utf8")));
        } catch {
          return response(404, {});
        }
      }
      const answer = routes(url, init);
      const settled = answer && typeof answer.then === "function" ? await answer : answer;
      return settled ? response(settled.status || 200, settled.body) : response(404, {});
    },
  });
  return { document, window };
}

/** The first element under `root` (the body by default) whose own text is `text`. */
export function byText(text, selector = "button", root = globalThis.document.body) {
  return root.querySelectorAll(selector).find((el) => el.textContent.trim() === text) || null;
}
