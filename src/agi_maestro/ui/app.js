/**
 * AGI Maestro web GUI entry point (docs/gui-design.md, ADR 0018).
 *
 * Boots theme and locale, reads GET /ui/api/state, and mounts:
 * - First run (no password set yet)
 * - Sign in (password set, not signed in)
 * - Shell (signed in, preserving the current History API route)
 * - Session-ended overlay over the shell when an API request returns 401
 */

import {
  captureSetupToken,
  getAuthState,
  onLocked,
  onSessionEnded,
  refreshElevationState,
  setElevatedUntil,
} from "./api.js";
import { button } from "./components/button.js";
import { card } from "./components/card.js";
import { icon } from "./components/icon.js";
import { languageSwitch } from "./components/language-switch.js";
import { toast } from "./components/toast.js";
import { initI18n, onLocaleChange, t } from "./i18n.js";
import { startRouter } from "./router.js";
import { renderFirstRun } from "./screens/first-run.js";
import { renderShell } from "./screens/shell.js";
import { renderSignIn } from "./screens/sign-in.js";

const THEME_STORAGE_KEY = "agm.theme";
const ENGINE_RESTART_INITIAL_DELAY_MS = 800;
const ENGINE_RESTART_POLL_MS = 1000;
const ENGINE_RESTART_SIGNED_IN_GRACE_POLLS = 4;

const appRoot = document.getElementById("app");

let activeView = null;
let activeMode = "boot";
let sessionOverlay = null;
let restartPollTimer = null;
let restartPollController = null;
let restartSawDisconnect = false;
let restartStillSignedInCount = 0;
let authState = {
  password_set: false,
  password_set_at: null,
  signed_in: false,
  locked_until: null,
  elevated_until: null,
  setup_token_required: false,
};

export function applyStoredTheme() {
  let theme = null;
  try {
    theme = window.localStorage.getItem(THEME_STORAGE_KEY);
  } catch {
    theme = null;
  }
  if (theme === "light" || theme === "dark") {
    document.documentElement.dataset.theme = theme;
  } else {
    delete document.documentElement.dataset.theme;
  }
}

function unmountActiveView() {
  if (activeView && typeof activeView.destroy === "function") {
    activeView.destroy();
  }
  activeView = null;
}

function closeSessionOverlay() {
  if (!sessionOverlay) {
    return;
  }
  sessionOverlay.destroy();
  if (sessionOverlay.element.parentNode) {
    sessionOverlay.element.parentNode.removeChild(sessionOverlay.element);
  }
  sessionOverlay = null;
}

function clearRestartPolling() {
  if (restartPollTimer !== null) {
    window.clearTimeout(restartPollTimer);
    restartPollTimer = null;
  }
  if (restartPollController) {
    try {
      restartPollController.abort();
    } catch {
      // Ignore already aborted controller.
    }
    restartPollController = null;
  }
}

function mountBootLoading() {
  clearRestartPolling();
  unmountActiveView();
  activeMode = "boot";
  const page = document.createElement("div");
  page.className = "agm-auth-page";
  const label = document.createElement("p");
  label.className = "agm-auth-subtitle";
  label.textContent = t("app.loading");
  page.appendChild(label);
  appRoot.replaceChildren(page);
}

function mountBootError() {
  clearRestartPolling();
  unmountActiveView();
  closeSessionOverlay();
  activeMode = "error";
  document.title = t("app.pageTitle", { screen: t("app.bootErrorTitle") });

  const page = document.createElement("div");
  page.className = "agm-auth-page";

  const topbar = document.createElement("div");
  topbar.className = "agm-auth-topbar";
  topbar.appendChild(languageSwitch());
  page.appendChild(topbar);

  const wrap = document.createElement("main");
  wrap.className = "agm-auth-wrap";

  const brand = document.createElement("div");
  brand.className = "agm-auth-brand";
  brand.appendChild(icon("alert-triangle", { size: 16 }));
  const brandName = document.createElement("span");
  brandName.textContent = t("app.name");
  brand.appendChild(brandName);

  const header = document.createElement("div");
  header.className = "agm-auth-header";
  const heading = document.createElement("h1");
  heading.textContent = t("app.bootErrorTitle");
  const desc = document.createElement("p");
  desc.className = "agm-auth-subtitle";
  desc.textContent = t("app.bootErrorBody");
  header.appendChild(heading);
  header.appendChild(desc);

  const retryBtn = button(t("app.retry"), {
    kind: "primary",
    iconName: "refresh",
    onClick: () => bootState(),
  });
  const actions = document.createElement("div");
  actions.className = "agm-auth-actions";
  actions.appendChild(retryBtn);

  wrap.appendChild(card([brand, header, actions], { className: "agm-auth-card", tag: "section" }));
  page.appendChild(wrap);
  appRoot.replaceChildren(page);
}

function mountFirstRun() {
  clearRestartPolling();
  closeSessionOverlay();
  unmountActiveView();
  activeMode = "first-run";
  document.title = t("app.pageTitle", { screen: t("firstRun.title") });

  activeView = renderFirstRun({
    setupTokenRequired: authState.setup_token_required,
    onSuccess: async () => {
      await bootState();
    },
    onAlreadySet: async () => {
      await bootState();
    },
  });
  appRoot.replaceChildren(activeView.element);
}

function mountSignIn() {
  clearRestartPolling();
  closeSessionOverlay();
  unmountActiveView();
  activeMode = "sign-in";
  document.title = t("app.pageTitle", { screen: t("signin.title") });

  activeView = renderSignIn({
    overlay: false,
    passwordSetAt: authState.password_set_at,
    lockedUntil: authState.locked_until,
    onSuccess: async (sessionRes) => {
      authState.signed_in = true;
      authState.locked_until = null;
      if (sessionRes && typeof sessionRes.elevated_until === "string") {
        authState.elevated_until = sessionRes.elevated_until;
        setElevatedUntil(sessionRes.elevated_until);
      } else {
        refreshElevationState();
      }
      mountShell();
    },
  });
  appRoot.replaceChildren(activeView.element);
}

function mountShell() {
  clearRestartPolling();
  closeSessionOverlay();
  unmountActiveView();
  activeMode = "shell";

  activeView = renderShell({
    onSignedOut: async () => {
      authState.signed_in = false;
      authState.elevated_until = null;
      setElevatedUntil(null);
      await bootState();
    },
    onEngineRestarting: () => {
      mountEngineRestarting();
    },
    onEngineStopped: () => {
      mountEngineStopped();
    },
  });
  appRoot.replaceChildren(activeView.element);
}

function mountEngineRestarting({ preserveDisconnect = false } = {}) {
  clearRestartPolling();
  closeSessionOverlay();
  unmountActiveView();
  activeMode = "engine-restarting";
  if (!preserveDisconnect) {
    restartSawDisconnect = false;
    restartStillSignedInCount = 0;
  }
  authState.signed_in = false;
  authState.elevated_until = null;
  setElevatedUntil(null);
  document.title = t("app.pageTitle", { screen: t("engine.restartingScreenTitle") });

  const page = document.createElement("div");
  page.className = "agm-auth-page agm-engine-lifecycle-page";

  const topbar = document.createElement("div");
  topbar.className = "agm-auth-topbar";
  topbar.appendChild(languageSwitch());
  page.appendChild(topbar);

  const wrap = document.createElement("main");
  wrap.className = "agm-auth-wrap";

  const brand = document.createElement("div");
  brand.className = "agm-auth-brand";
  brand.appendChild(icon("refresh", { size: 16 }));
  const brandName = document.createElement("span");
  brandName.textContent = t("app.name");
  brand.appendChild(brandName);

  const header = document.createElement("div");
  header.className = "agm-auth-header";
  header.setAttribute("role", "status");
  header.setAttribute("aria-live", "polite");
  const heading = document.createElement("h1");
  heading.textContent = t("engine.restartingScreenTitle");
  const desc = document.createElement("p");
  desc.className = "agm-auth-subtitle";
  desc.textContent = t("engine.restartingScreenBody");
  header.appendChild(heading);
  header.appendChild(desc);

  const statusNote = document.createElement("p");
  statusNote.className = "agm-section-meta";
  statusNote.textContent = t("engine.restartingPollStatus");

  async function pollEngineState() {
    if (activeMode !== "engine-restarting") {
      return;
    }
    clearRestartPolling();
    const controller = new AbortController();
    restartPollController = controller;
    try {
      const state = await getAuthState({ signal: controller.signal });
      if (activeMode !== "engine-restarting" || restartPollController !== controller) {
        return;
      }
      restartPollController = null;
      if (state && typeof state === "object") {
        const nextSignedIn = Boolean(state.signed_in);
        if (
          !nextSignedIn ||
          restartSawDisconnect ||
          restartStillSignedInCount >= ENGINE_RESTART_SIGNED_IN_GRACE_POLLS
        ) {
          authState = {
            password_set: Boolean(state.password_set),
            password_set_at: state.password_set_at || null,
            signed_in: false,
            locked_until: state.locked_until || null,
            elevated_until: null,
            setup_token_required: Boolean(state.setup_token_required),
          };
          setElevatedUntil(null);
          if (!authState.password_set) {
            mountFirstRun();
          } else {
            mountSignIn();
          }
          return;
        }
        restartStillSignedInCount += 1;
      }
    } catch (error) {
      if (activeMode !== "engine-restarting" || (error && error.name === "AbortError")) {
        return;
      }
      restartPollController = null;
      restartSawDisconnect = true;
    }

    if (activeMode === "engine-restarting") {
      restartPollTimer = window.setTimeout(() => {
        restartPollTimer = null;
        pollEngineState();
      }, ENGINE_RESTART_POLL_MS);
    }
  }

  const checkNowBtn = button(t("engine.restartingCheckNow"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => pollEngineState(),
  });
  const actions = document.createElement("div");
  actions.className = "agm-auth-actions";
  actions.appendChild(checkNowBtn);

  wrap.appendChild(
    card([brand, header, statusNote, actions], {
      className: "agm-auth-card agm-engine-lifecycle-card",
      tag: "section",
    })
  );
  page.appendChild(wrap);
  appRoot.replaceChildren(page);

  restartPollTimer = window.setTimeout(() => {
    restartPollTimer = null;
    pollEngineState();
  }, preserveDisconnect ? ENGINE_RESTART_POLL_MS : ENGINE_RESTART_INITIAL_DELAY_MS);
}

async function copyStartCommand(commandText) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(commandText);
      toast(t("engine.stoppedCommandCopied"), { tone: "success", duration: 2500 });
      return;
    }
  } catch {
    // Fall through to failure toast.
  }
  toast(t("engine.stoppedCommandCopyFailed"), { tone: "danger" });
}

function mountEngineStopped() {
  clearRestartPolling();
  closeSessionOverlay();
  unmountActiveView();
  activeMode = "engine-stopped";
  authState.signed_in = false;
  authState.elevated_until = null;
  setElevatedUntil(null);
  document.title = t("app.pageTitle", { screen: t("engine.stoppedScreenTitle") });

  const page = document.createElement("div");
  page.className = "agm-auth-page agm-engine-lifecycle-page";

  const topbar = document.createElement("div");
  topbar.className = "agm-auth-topbar";
  topbar.appendChild(languageSwitch());
  page.appendChild(topbar);

  const wrap = document.createElement("main");
  wrap.className = "agm-auth-wrap";

  const brand = document.createElement("div");
  brand.className = "agm-auth-brand";
  brand.appendChild(icon("server", { size: 16 }));
  const brandName = document.createElement("span");
  brandName.textContent = t("app.name");
  brand.appendChild(brandName);

  const header = document.createElement("div");
  header.className = "agm-auth-header";
  const heading = document.createElement("h1");
  heading.textContent = t("engine.stoppedScreenTitle");
  const desc = document.createElement("p");
  desc.className = "agm-auth-subtitle";
  desc.textContent = t("engine.stoppedScreenBody");
  header.appendChild(heading);
  header.appendChild(desc);

  const howBox = document.createElement("div");
  howBox.className = "agm-engine-stopped-box";
  const howTitle = document.createElement("h2");
  howTitle.className = "agm-engine-stopped-heading";
  howTitle.textContent = t("engine.stoppedHowToStartHeading");
  howBox.appendChild(howTitle);

  const stepsList = document.createElement("ul");
  stepsList.className = "agm-engine-stopped-list";

  const shortcutLi = document.createElement("li");
  shortcutLi.textContent = t("engine.stoppedShortcutStep");
  stepsList.appendChild(shortcutLi);

  const terminalLi = document.createElement("li");
  const terminalIntro = document.createElement("div");
  terminalIntro.textContent = t("engine.stoppedTerminalStep");
  terminalLi.appendChild(terminalIntro);

  const cmdLine = document.createElement("div");
  cmdLine.className = "agm-command-line agm-engine-stopped-command";
  const cmdCode = document.createElement("code");
  cmdCode.className = "agm-command-code agm-mono";
  const startCmd = t("engine.stoppedStartCommand");
  cmdCode.textContent = startCmd;
  const copyBtn = button(t("engine.stoppedCopyCommand"), {
    kind: "ghost",
    iconName: "copy",
    iconOnly: true,
    ariaLabel: t("engine.stoppedCopyCommand"),
    title: t("engine.stoppedCopyCommand"),
    onClick: () => copyStartCommand(startCmd),
  });
  cmdLine.appendChild(cmdCode);
  cmdLine.appendChild(copyBtn);
  terminalLi.appendChild(cmdLine);
  stepsList.appendChild(terminalLi);
  howBox.appendChild(stepsList);

  const retryBtn = button(t("engine.stoppedCheckAgain"), {
    kind: "secondary",
    iconName: "refresh",
    onClick: () => bootState(),
  });
  const actions = document.createElement("div");
  actions.className = "agm-auth-actions";
  actions.appendChild(retryBtn);

  wrap.appendChild(
    card([brand, header, howBox, actions], {
      className: "agm-auth-card agm-engine-lifecycle-card",
      tag: "section",
    })
  );
  page.appendChild(wrap);
  appRoot.replaceChildren(page);
}

async function openSessionOverlay() {
  if (activeMode !== "shell" || sessionOverlay) {
    return;
  }
  // Refresh auth state quietly so lock timing and password date are current.
  try {
    const latest = await getAuthState();
    if (latest && typeof latest === "object") {
      authState = { ...authState, ...latest };
      if (!authState.password_set) {
        mountFirstRun();
        return;
      }
      if (authState.signed_in) {
        return;
      }
    }
  } catch {
    // Keep the last known state and still prompt to sign in.
  }

  if (activeMode !== "shell" || sessionOverlay) {
    return;
  }

  sessionOverlay = renderSignIn({
    overlay: true,
    passwordSetAt: authState.password_set_at,
    lockedUntil: authState.locked_until,
    onSuccess: (sessionRes) => {
      authState.signed_in = true;
      authState.locked_until = null;
      if (sessionRes && typeof sessionRes.elevated_until === "string") {
        authState.elevated_until = sessionRes.elevated_until;
        setElevatedUntil(sessionRes.elevated_until);
      } else {
        refreshElevationState();
      }
      closeSessionOverlay();
      if (activeView && typeof activeView.refreshActiveScreen === "function") {
        activeView.refreshActiveScreen();
      }
    },
  });
  document.body.appendChild(sessionOverlay.element);
}

function rerenderCurrentMode() {
  if (activeMode === "first-run") {
    mountFirstRun();
  } else if (activeMode === "sign-in") {
    mountSignIn();
  } else if (activeMode === "shell") {
    const hadOverlay = Boolean(sessionOverlay);
    mountShell();
    if (hadOverlay) {
      openSessionOverlay();
    }
  } else if (activeMode === "engine-restarting") {
    mountEngineRestarting({ preserveDisconnect: true });
  } else if (activeMode === "engine-stopped") {
    mountEngineStopped();
  } else if (activeMode === "error") {
    mountBootError();
  }
}

async function bootState() {
  mountBootLoading();
  try {
    const state = await getAuthState();
    authState = {
      password_set: Boolean(state && state.password_set),
      password_set_at: state && state.password_set_at ? state.password_set_at : null,
      signed_in: Boolean(state && state.signed_in),
      locked_until: state && state.locked_until ? state.locked_until : null,
      elevated_until: state && state.elevated_until ? state.elevated_until : null,
      setup_token_required: Boolean(state && state.setup_token_required),
    };
    setElevatedUntil(authState.signed_in ? authState.elevated_until : null);
    if (!authState.password_set) {
      mountFirstRun();
    } else if (!authState.signed_in) {
      mountSignIn();
    } else {
      mountShell();
    }
  } catch {
    mountBootError();
  }
}

async function main() {
  applyStoredTheme();
  // Before the router reads `location.hash`: the setup token `agimaestro gui` put there belongs in sessionStorage,
  // not in the address bar, the history or a screenshot (ADR 0018 §1).
  captureSetupToken();
  startRouter();

  onSessionEnded(() => {
    if (activeMode === "shell") {
      openSessionOverlay();
    }
  });

  onLocked((lockedUntil) => {
    authState.locked_until = lockedUntil;
    if (sessionOverlay && typeof sessionOverlay.setLockedUntil === "function") {
      sessionOverlay.setLockedUntil(lockedUntil);
    } else if (
      activeMode === "sign-in" &&
      activeView &&
      typeof activeView.setLockedUntil === "function"
    ) {
      activeView.setLockedUntil(lockedUntil);
    }
  });

  onLocaleChange(() => {
    rerenderCurrentMode();
  });

  try {
    await initI18n();
  } catch {
    // Even if locale JSON failed to load, attempt to render fallback keys.
  }

  await bootState();
}

main();
