/**
 * Application shell (docs/gui-design.md, ADR 0018).
 *
 * Three-column layout: fixed 220px left nav, 56px header + max-width 1200px main,
 * and a 360px resizable (300-560px) collapsible right advisor panel frame.
 */

import { getFindings, getProjects, getStatus, logout, onElevationChange, setElevatedUntil } from "../api.js";
import { renderAdvisorPanel } from "../components/advisor-panel.js";
import { createAlertsStore, renderAlertsBell } from "../components/alerts-popover.js";
import { button } from "../components/button.js";
import { openDecisionDialog } from "../components/decision-dialog.js";
import { empty } from "../components/empty.js";
import { icon } from "../components/icon.js";
import { languageSwitch } from "../components/language-switch.js";
import { createEventBus } from "../components/live-refresh.js";
import { toast } from "../components/toast.js";
import {
  formatDateTime,
  formatNumber,
  formatPercent,
  formatTime,
  hasTranslation,
  parseTimestamp,
  t,
} from "../i18n.js";
import {
  buildAlertAdvisorPrompt,
  buildAlertScreenContext,
  selectAlertBadge,
} from "../models/alerts.js";
import { DECISION_FAMILIES } from "../models/decisions.js";
import { countUndecidedFindings } from "../models/findings.js";
import { bindRouteLink, currentRoute, navigate, onRouteChange } from "../router.js";
import { mapStatusDocument } from "../status-model.js";
import { renderAlerts } from "./alerts.js";
import { renderEngine } from "./engine.js";
import { renderFindingDetail } from "./finding-detail.js";
import { renderFindings } from "./findings.js";
import { renderJobDetail } from "./job-detail.js";
import { renderJobs } from "./jobs.js";
import { renderModels } from "./models.js";
import { renderOverview } from "./overview.js";
import { renderProjectDetail } from "./project-detail.js";
import { renderProjects } from "./projects.js";
import { renderRunDetail } from "./run-detail.js";
import { renderSettings } from "./settings.js";
import { renderUpkeep } from "./upkeep.js";
import { renderUsage } from "./usage.js";

const ADVISOR_OPEN_KEY = "agm.advisor.open";
const ADVISOR_WIDTH_KEY = "agm.advisor.width";
const ADVISOR_DEFAULT_WIDTH = 360;
const ADVISOR_MIN_WIDTH = 300;
const ADVISOR_MAX_WIDTH = 560;
const WIDE_BREAKPOINT = 1280;
const OVERLAY_BREAKPOINT = 1100;

function readStoredAdvisorOpen() {
  try {
    const stored = window.localStorage.getItem(ADVISOR_OPEN_KEY);
    if (stored === "true") {
      return true;
    }
    if (stored === "false") {
      return false;
    }
  } catch {
    // Ignore blocked storage.
  }
  return null;
}

export function resolveAdvisorOpen(stored, viewportWidth) {
  if (stored === true || stored === "true") {
    return true;
  }
  if (stored === false || stored === "false") {
    return false;
  }
  return Number(viewportWidth) > WIDE_BREAKPOINT;
}

function writeAdvisorOpen(open) {
  try {
    window.localStorage.setItem(ADVISOR_OPEN_KEY, open ? "true" : "false");
  } catch {
    // Ignore blocked storage.
  }
}

function clampAdvisorWidth(value) {
  if (!Number.isFinite(value)) {
    return ADVISOR_DEFAULT_WIDTH;
  }
  return Math.max(ADVISOR_MIN_WIDTH, Math.min(ADVISOR_MAX_WIDTH, Math.round(value)));
}

function readAdvisorWidth() {
  try {
    const stored = window.localStorage.getItem(ADVISOR_WIDTH_KEY);
    if (stored) {
      return clampAdvisorWidth(Number(stored));
    }
  } catch {
    // Ignore blocked storage.
  }
  return ADVISOR_DEFAULT_WIDTH;
}

function writeAdvisorWidth(width) {
  try {
    window.localStorage.setItem(ADVISOR_WIDTH_KEY, String(clampAdvisorWidth(width)));
  } catch {
    // Ignore blocked storage.
  }
}

function getNavItems() {
  return [
    { id: "overview", path: "/ui/", icon: "home", label: t("nav.overview") },
    { id: "alerts", path: "/ui/alerts", icon: "bell", label: t("nav.alerts") },
    { id: "projects", path: "/ui/projects", icon: "folder", label: t("nav.projects") },
    { id: "findings", path: "/ui/findings", icon: "bug", label: t("nav.findings") },
    { id: "jobs", path: "/ui/jobs", icon: "list-check", label: t("nav.jobs") },
    { id: "models", path: "/ui/models", icon: "cpu", label: t("nav.models") },
    { id: "usage", path: "/ui/usage", icon: "chart-bar", label: t("nav.usage") },
    { id: "engine", path: "/ui/engine", icon: "server", label: t("nav.engine") },
    { id: "upkeep", path: "/ui/upkeep", icon: "refresh", label: t("nav.upkeep") },
    { id: "settings", path: "/ui/settings", icon: "settings", label: t("nav.settings") },
  ];
}

function routeMeta(route) {
  switch (route.name) {
    case "overview":
      return { title: t("overview.title"), breadcrumbs: [] };
    case "alerts":
      return { title: t("nav.alerts"), breadcrumbs: [] };
    case "projects":
      return { title: t("nav.projects"), breadcrumbs: [] };
    case "project-detail":
      return {
        title: route.params.projectKey || t("nav.projects"),
        breadcrumbs: [
          { label: t("nav.projects"), path: "/ui/projects" },
          { label: route.params.projectKey || "", path: null },
        ],
      };
    case "run-detail":
      return {
        title: route.params.runId || t("runDetail.title"),
        breadcrumbs: [
          { label: t("nav.projects"), path: "/ui/projects" },
          { label: route.params.runId || "", path: null },
        ],
      };
    case "findings":
      return { title: t("nav.findings"), breadcrumbs: [] };
    case "finding-detail":
      return {
        title: route.params.findingId || t("nav.findings"),
        breadcrumbs: [
          { label: t("nav.findings"), path: "/ui/findings" },
          { label: route.params.findingId || "", path: null },
        ],
      };
    case "jobs":
      return { title: t("nav.jobs"), breadcrumbs: [] };
    case "job-detail":
      return {
        title: route.params.jobId || t("nav.jobs"),
        breadcrumbs: [
          { label: t("nav.jobs"), path: "/ui/jobs" },
          { label: route.params.jobId || "", path: null },
        ],
      };
    case "models":
      return { title: t("nav.models"), breadcrumbs: [] };
    case "usage":
      return { title: t("nav.usage"), breadcrumbs: [] };
    case "engine":
      return { title: t("nav.engine"), breadcrumbs: [] };
    case "upkeep":
      return { title: t("nav.upkeep"), breadcrumbs: [] };
    case "settings":
      return { title: t("nav.settings"), breadcrumbs: [] };
    default:
      return { title: t("placeholder.notFoundTitle"), breadcrumbs: [] };
  }
}

function renderPlaceholderScreen() {
  const backBtn = button(t("placeholder.backToOverview"), {
    kind: "secondary",
    iconName: "home",
    onClick: () => navigate("/ui/"),
  });

  return empty(t("placeholder.notFoundTitle"), t("placeholder.notFoundBody"), backBtn, {
    iconName: "info-circle",
  });
}

/**
 * Render the signed-in application shell.
 *
 * @param {{
 *   onSignedOut: () => void,
 *   onEngineRestarting?: () => void,
 *   onEngineStopped?: () => void,
 * }} options
 * @returns {{element: HTMLElement, refreshActiveScreen: () => void, destroy: () => void}}
 */
export function renderShell(options) {
  const initialStoredAdvisorOpen = readStoredAdvisorOpen();
  let hasExplicitAdvisorChoice = initialStoredAdvisorOpen !== null;
  let advisorOpen = resolveAdvisorOpen(initialStoredAdvisorOpen, window.innerWidth);
  let advisorWidth = readAdvisorWidth();
  let mobileMenuOpen = false;
  let activeScreen = null;
  let activeAlertOperationDialog = null;
  let elevationTimer = null;
  let elevatedUntilDate = null;
  let destroyed = false;
  const eventBus = createEventBus();
  const alertsStore = createAlertsStore({ eventBus });

  const wrapper = document.createElement("div");

  // Skip link for keyboard navigation.
  const skipLink = document.createElement("a");
  skipLink.className = "agm-skip-link";
  skipLink.href = "#main-content";
  skipLink.textContent = t("app.skipToMain");
  wrapper.appendChild(skipLink);

  const shell = document.createElement("div");
  shell.className = "agm-shell";
  shell.style.setProperty("--advisor-width", `${advisorWidth}px`);
  wrapper.appendChild(shell);

  // --- Left navigation landmark ----------------------------------------------
  const nav = document.createElement("nav");
  nav.className = "agm-nav";
  nav.setAttribute("aria-label", t("nav.landmark"));

  const navHead = document.createElement("div");
  navHead.className = "agm-nav-head";

  const brand = document.createElement("a");
  brand.className = "agm-nav-brand";
  brand.textContent = t("app.name");
  bindRouteLink(brand, "/ui/");
  navHead.appendChild(brand);

  const menuBtn = button(t("nav.menuOpen"), {
    kind: "ghost",
    iconName: "sidebar-expand",
    iconOnly: true,
    ariaLabel: t("nav.menuOpen"),
    className: "agm-nav-menu-btn",
    onClick: () => {
      setMobileMenuOpen(!mobileMenuOpen);
    },
  });
  menuBtn.setAttribute("aria-expanded", "false");
  navHead.appendChild(menuBtn);
  nav.appendChild(navHead);

  const navBody = document.createElement("div");
  navBody.className = "agm-nav-body";

  const navList = document.createElement("ul");
  navList.className = "agm-nav-list";

  const navLinks = new Map();
  const navBadges = new Map();

  for (const item of getNavItems()) {
    const li = document.createElement("li");
    const link = document.createElement("a");
    link.className = "agm-nav-link";
    bindRouteLink(link, item.path);
    link.addEventListener("click", () => {
      if (mobileMenuOpen) {
        setMobileMenuOpen(false);
      }
    });

    link.appendChild(icon(item.icon, { size: 20 }));

    const labelSpan = document.createElement("span");
    labelSpan.className = "agm-nav-link-label";
    labelSpan.textContent = item.label;
    link.appendChild(labelSpan);

    if (item.id === "overview" || item.id === "findings" || item.id === "alerts") {
      const countBadge = document.createElement("span");
      countBadge.className = "agm-nav-count agm-hidden";
      link.appendChild(countBadge);
      navBadges.set(item.id, countBadge);
    }

    li.appendChild(link);
    navList.appendChild(li);
    navLinks.set(item.id, link);
  }
  navBody.appendChild(navList);

  // Nav footer: Engine health dot + word, language switch, sign out.
  const navFooter = document.createElement("div");
  navFooter.className = "agm-nav-footer";

  const healthRow = document.createElement("div");
  healthRow.className = "agm-nav-health";
  const healthDot = document.createElement("span");
  healthDot.className = "agm-health-dot";
  healthDot.setAttribute("aria-hidden", "true");
  const healthIconWrap = document.createElement("span");
  healthIconWrap.appendChild(icon("info-circle", { size: 16 }));
  const healthText = document.createElement("span");
  healthText.textContent = t("nav.engineUnknown");
  healthRow.appendChild(healthDot);
  healthRow.appendChild(healthIconWrap);
  healthRow.appendChild(healthText);
  navFooter.appendChild(healthRow);

  const footerControls = document.createElement("div");
  footerControls.className = "agm-nav-footer-controls";
  footerControls.appendChild(languageSwitch());
  navFooter.appendChild(footerControls);

  let signingOut = false;
  const signOutBtn = button(t("nav.signOut"), {
    kind: "ghost",
    iconName: "log-out",
    className: "agm-nav-signout",
    onClick: async () => {
      if (signingOut) {
        return;
      }
      signingOut = true;
      signOutBtn.disabled = true;
      try {
        await logout();
      } catch {
        // Even if the session already expired, transition back to sign-in.
      } finally {
        signingOut = false;
      }
      toast(t("toast.signedOut"), { tone: "info" });
      options.onSignedOut();
    },
  });
  navFooter.appendChild(signOutBtn);

  navBody.appendChild(navFooter);
  nav.appendChild(navBody);
  shell.appendChild(nav);

  // --- Center workspace: header + main ---------------------------------------
  const workspace = document.createElement("div");
  workspace.className = "agm-workspace";

  const header = document.createElement("header");
  header.className = "agm-header";

  const headerTitles = document.createElement("div");
  headerTitles.className = "agm-header-titles";

  const pageTitle = document.createElement("h1");
  pageTitle.className = "agm-header-title";
  headerTitles.appendChild(pageTitle);

  const breadcrumbNav = document.createElement("nav");
  breadcrumbNav.className = "agm-breadcrumb agm-hidden";
  breadcrumbNav.setAttribute("aria-label", t("nav.breadcrumb"));
  headerTitles.appendChild(breadcrumbNav);

  const headerRight = document.createElement("div");
  headerRight.className = "agm-header-right";

  const headerActions = document.createElement("div");
  headerActions.className = "agm-header-actions";

  const elevationBadge = document.createElement("span");
  elevationBadge.className = "agm-badge agm-badge--accent agm-elevation-badge agm-hidden";
  elevationBadge.setAttribute("role", "status");
  elevationBadge.setAttribute("aria-live", "polite");
  elevationBadge.appendChild(icon("lock", { size: 14 }));
  const elevationBadgeText = document.createElement("span");
  elevationBadge.appendChild(elevationBadgeText);

  headerRight.appendChild(headerActions);
  headerRight.appendChild(elevationBadge);
  header.appendChild(headerTitles);
  header.appendChild(headerRight);
  workspace.appendChild(header);

  const mainScroll = document.createElement("div");
  mainScroll.className = "agm-main-scroll";

  const main = document.createElement("main");
  main.id = "main-content";
  main.className = "agm-main";
  main.tabIndex = -1;

  mainScroll.appendChild(main);
  workspace.appendChild(mainScroll);
  shell.appendChild(workspace);

  // --- Right advisor panel (part 4b) -----------------------------------------
  const advisorBackdrop = document.createElement("div");
  advisorBackdrop.className = "agm-advisor-backdrop";
  advisorBackdrop.addEventListener("click", () => {
    setAdvisorOpen(false);
  });
  wrapper.appendChild(advisorBackdrop);

  const advisor = document.createElement("aside");
  advisor.className = "agm-advisor";
  advisor.setAttribute("aria-label", t("advisor.landmark"));

  // Resizable separator on left edge of advisor panel.
  const resizer = document.createElement("div");
  resizer.className = "agm-advisor-resizer";
  resizer.setAttribute("role", "separator");
  resizer.setAttribute("aria-orientation", "vertical");
  resizer.setAttribute("aria-label", t("advisor.resize"));
  resizer.setAttribute("aria-valuemin", String(ADVISOR_MIN_WIDTH));
  resizer.setAttribute("aria-valuemax", String(ADVISOR_MAX_WIDTH));
  resizer.setAttribute("aria-valuenow", String(advisorWidth));
  resizer.tabIndex = 0;

  function applyAdvisorWidth(nextWidth) {
    advisorWidth = clampAdvisorWidth(nextWidth);
    shell.style.setProperty("--advisor-width", `${advisorWidth}px`);
    resizer.setAttribute("aria-valuenow", String(advisorWidth));
  }

  let resizing = false;
  function onPointerMove(event) {
    if (!resizing) {
      return;
    }
    const nextWidth = window.innerWidth - event.clientX;
    applyAdvisorWidth(nextWidth);
  }
  function onPointerUp() {
    if (!resizing) {
      return;
    }
    resizing = false;
    resizer.classList.remove("agm-advisor-resizer--active");
    writeAdvisorWidth(advisorWidth);
    window.removeEventListener("pointermove", onPointerMove);
    window.removeEventListener("pointerup", onPointerUp);
  }
  resizer.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    resizing = true;
    resizer.classList.add("agm-advisor-resizer--active");
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
  });
  resizer.addEventListener("keydown", (event) => {
    if (event.key === "ArrowLeft") {
      event.preventDefault();
      applyAdvisorWidth(advisorWidth + 20);
      writeAdvisorWidth(advisorWidth);
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      applyAdvisorWidth(advisorWidth - 20);
      writeAdvisorWidth(advisorWidth);
    }
  });
  advisor.appendChild(resizer);

  // Advisor chat panel (replaces the part 2b placeholder).
  const advisorPanel = renderAdvisorPanel({
    onCollapse: () => setAdvisorOpen(false),
    initialRoute: currentRoute(),
    initialOpen: advisorOpen,
    onDecisionCommitted: (family) => {
      if (destroyed) {
        return;
      }
      if (
        (family === DECISION_FAMILIES.ENGINE_RESTART ||
          family === DECISION_FAMILIES.UPDATE_INSTALL) &&
        typeof options.onEngineRestarting === "function"
      ) {
        options.onEngineRestarting();
        return;
      }
      if (
        (family === DECISION_FAMILIES.ENGINE_STOP ||
          family === DECISION_FAMILIES.ENGINE_UNINSTALL) &&
        typeof options.onEngineStopped === "function"
      ) {
        options.onEngineStopped();
        return;
      }
      if (activeScreen && typeof activeScreen.refresh === "function") {
        activeScreen.refresh();
      }
      alertsStore.refresh();
      refreshFindingsCount();
      getStatus()
        .then((statusDoc) => {
          if (!destroyed) {
            updateEngineHealth(statusDoc);
          }
        })
        .catch(() => {});
    },
  });
  advisor.appendChild(advisorPanel.element);

  function handleAskAdvisor(alert) {
    if (destroyed || !alert) {
      return;
    }
    const prompt = buildAlertAdvisorPrompt(alert, {
      translate: t,
      hasTranslation,
      formatDateTime,
      formatNumber,
      formatPercent,
    });
    const screenContext = buildAlertScreenContext(alert);
    setAdvisorOpen(true);
    advisorPanel.prefillMessage(prompt, screenContext);
  }

  function handleRunAlertOperation(_alert, operation) {
    if (destroyed || !operation || !operation.family) {
      return;
    }
    if (activeAlertOperationDialog) {
      activeAlertOperationDialog.close();
      activeAlertOperationDialog = null;
    }
    activeAlertOperationDialog = openDecisionDialog({
      family: operation.family,
      payload: operation.payload || {},
      actionLabel: operation.label || null,
      onCommitted: () => {
        if (destroyed) {
          return;
        }
        if (
          (operation.family === DECISION_FAMILIES.ENGINE_RESTART ||
            operation.family === DECISION_FAMILIES.UPDATE_INSTALL) &&
          typeof options.onEngineRestarting === "function"
        ) {
          options.onEngineRestarting();
          return;
        }
        if (
          (operation.family === DECISION_FAMILIES.ENGINE_STOP ||
            operation.family === DECISION_FAMILIES.ENGINE_UNINSTALL) &&
          typeof options.onEngineStopped === "function"
        ) {
          options.onEngineStopped();
          return;
        }
        alertsStore.refresh();
        if (activeScreen && typeof activeScreen.refresh === "function") {
          activeScreen.refresh();
        }
        getStatus()
          .then((statusDoc) => {
            if (!destroyed) {
              updateEngineHealth(statusDoc);
            }
          })
          .catch(() => {});
      },
      onClose: () => {
        activeAlertOperationDialog = null;
      },
    });
  }

  const alertsBell = renderAlertsBell({
    alertsStore,
    isAdvisorConfigured: () => advisorPanel.isConfigured(),
    onAdvisorStateChange: (fn) => advisorPanel.onStateChange(fn),
    onAskAdvisor: handleAskAdvisor,
    onRunOperation: handleRunAlertOperation,
  });
  headerRight.appendChild(alertsBell.element);

  function clearElevationTimer() {
    if (elevationTimer !== null) {
      window.clearInterval(elevationTimer);
      elevationTimer = null;
    }
  }

  function syncElevationBadge() {
    if (!elevatedUntilDate) {
      clearElevationTimer();
      elevationBadge.classList.add("agm-hidden");
      elevationBadgeText.textContent = "";
      elevationBadge.removeAttribute("title");
      return;
    }
    const remainingMs = elevatedUntilDate.getTime() - Date.now();
    if (remainingMs <= 0) {
      elevatedUntilDate = null;
      clearElevationTimer();
      elevationBadge.classList.add("agm-hidden");
      elevationBadgeText.textContent = "";
      elevationBadge.removeAttribute("title");
      setElevatedUntil(null);
      return;
    }
    const minutes = Math.max(1, Math.ceil(remainingMs / 60000));
    elevationBadgeText.textContent = t("header.elevatedBadge", {
      minutes: formatNumber(minutes),
    });
    elevationBadge.title = t("header.elevatedTooltip", {
      time: formatTime(elevatedUntilDate),
    });
    elevationBadge.classList.remove("agm-hidden");
  }

  const unsubElevation = onElevationChange((iso) => {
    if (destroyed) {
      return;
    }
    clearElevationTimer();
    const parsed = parseTimestamp(iso);
    if (parsed && parsed.getTime() > Date.now()) {
      elevatedUntilDate = parsed;
      syncElevationBadge();
      elevationTimer = window.setInterval(() => {
        if (destroyed) {
          clearElevationTimer();
          return;
        }
        syncElevationBadge();
      }, 15000);
    } else {
      elevatedUntilDate = null;
      syncElevationBadge();
    }
  });

  // Collapsed 44px rail
  const advisorRail = document.createElement("div");
  advisorRail.className = "agm-advisor-rail";
  const expandBtn = button(t("advisor.expand"), {
    kind: "ghost",
    iconName: "message-circle",
    iconOnly: true,
    ariaLabel: t("advisor.expand"),
    title: t("advisor.expand"),
    className: "agm-advisor-rail-btn",
    onClick: () => setAdvisorOpen(true),
  });
  advisorRail.appendChild(expandBtn);
  advisor.appendChild(advisorRail);

  shell.appendChild(advisor);

  // --- Shell state helpers ---------------------------------------------------

  function setMobileMenuOpen(open) {
    mobileMenuOpen = Boolean(open);
    nav.classList.toggle("agm-nav--menu-open", mobileMenuOpen);
    menuBtn.setAttribute("aria-expanded", mobileMenuOpen ? "true" : "false");
    menuBtn.setAttribute("aria-label", mobileMenuOpen ? t("nav.menuClose") : t("nav.menuOpen"));
  }

  function syncAdvisorVisualState() {
    const collapsed = !advisorOpen;
    shell.classList.toggle("agm-shell--advisor-collapsed", collapsed);
    advisor.classList.toggle("agm-advisor--collapsed", collapsed);
    const isOverlayMode = window.innerWidth <= OVERLAY_BREAKPOINT;
    advisorBackdrop.classList.toggle("agm-advisor-backdrop--visible", advisorOpen && isOverlayMode);
    if (typeof advisorPanel.setOpen === "function") {
      advisorPanel.setOpen(advisorOpen);
    }
  }

  function setAdvisorOpen(open) {
    advisorOpen = Boolean(open);
    hasExplicitAdvisorChoice = true;
    writeAdvisorOpen(advisorOpen);
    syncAdvisorVisualState();
  }

  function applyAdvisorPreference(mode) {
    if (mode === "open") {
      setAdvisorOpen(true);
    } else if (mode === "collapsed") {
      setAdvisorOpen(false);
    } else {
      hasExplicitAdvisorChoice = false;
      advisorOpen = resolveAdvisorOpen(null, window.innerWidth);
      syncAdvisorVisualState();
    }
  }

  function onGlobalKeyDown(event) {
    if (event.defaultPrevented) {
      return;
    }
    if (event.key === "Escape" && advisorOpen && window.innerWidth <= OVERLAY_BREAKPOINT) {
      setAdvisorOpen(false);
    }
  }

  function onWindowResize() {
    const stored = readStoredAdvisorOpen();
    if (stored !== null) {
      hasExplicitAdvisorChoice = true;
      advisorOpen = stored;
    } else if (!hasExplicitAdvisorChoice) {
      advisorOpen = resolveAdvisorOpen(null, window.innerWidth);
    }
    syncAdvisorVisualState();
  }

  function updateEngineHealth(statusDoc) {
    const model = mapStatusDocument(statusDoc);
    const engine = model.engine;
    const attention = engine ? engine.counts.needsAttention : 0;

    healthDot.className = "agm-health-dot";
    healthIconWrap.replaceChildren();

    if (!engine) {
      healthIconWrap.appendChild(icon("info-circle", { size: 16 }));
      healthText.textContent = t("nav.engineUnknown");
    } else if (!engine.running) {
      healthDot.classList.add("agm-health-dot--danger");
      healthIconWrap.appendChild(icon("alert-triangle", { size: 16 }));
      healthText.textContent = t("nav.engineStopped");
    } else if (attention > 0) {
      healthDot.classList.add("agm-health-dot--warning");
      healthIconWrap.appendChild(icon("alert-circle", { size: 16 }));
      healthText.textContent = t("nav.engineDegraded");
    } else {
      healthDot.classList.add("agm-health-dot--success");
      healthIconWrap.appendChild(icon("check", { size: 16 }));
      healthText.textContent = t("nav.engineHealthy");
    }

    const overviewBadge = navBadges.get("overview");
    if (overviewBadge) {
      const value = model.waitingOverviewCount || 0;
      if (value > 0) {
        overviewBadge.textContent = formatNumber(value);
        overviewBadge.setAttribute("aria-label", t("nav.waitingCount", { count: formatNumber(value) }));
        overviewBadge.classList.remove("agm-hidden");
      } else {
        overviewBadge.textContent = "";
        overviewBadge.classList.add("agm-hidden");
      }
    }
  }

  function updateFindingsCount(count) {
    const findingsBadge = navBadges.get("findings");
    if (!findingsBadge) {
      return;
    }
    if (typeof count === "number" && count > 0) {
      findingsBadge.textContent = formatNumber(count);
      findingsBadge.setAttribute("aria-label", t("nav.waitingCount", { count: formatNumber(count) }));
      findingsBadge.classList.remove("agm-hidden");
    } else {
      findingsBadge.textContent = "";
      findingsBadge.classList.add("agm-hidden");
    }
  }

  // One read at a time: an event that arrives during a read makes one more read after it.
  const findingsCountController = new AbortController();
  let findingsCountRunning = false;
  let findingsCountStale = false;

  async function refreshFindingsCount() {
    findingsCountStale = true;
    if (findingsCountRunning) {
      return;
    }
    findingsCountRunning = true;
    const { signal } = findingsCountController;
    try {
      while (findingsCountStale && !destroyed) {
        findingsCountStale = false;
        const count = await countUndecidedFindings(
          () => getProjects({ signal }),
          (runId, offset) => getFindings({ runId, limit: 50, offset }, { signal })
        );
        if (!destroyed) {
          updateFindingsCount(count);
        }
      }
    } catch {
      // A 401 is the session overlay's; a dropped read leaves the badge as it was.
    } finally {
      findingsCountRunning = false;
    }
  }

  function updateAlertsNavBadge(counts) {
    const alertsBadge = navBadges.get("alerts");
    if (!alertsBadge) {
      return;
    }
    const badgeInfo = selectAlertBadge(counts);
    alertsBadge.className = "agm-nav-count";
    if (badgeInfo.count > 0 && badgeInfo.tone) {
      alertsBadge.classList.add(`agm-nav-count--${badgeInfo.tone}`);
      alertsBadge.textContent = formatNumber(badgeInfo.count);
      const aria =
        badgeInfo.severity === "error"
          ? t("nav.alertsErrorCount", { count: formatNumber(badgeInfo.count) })
          : t("nav.alertsWarningCount", { count: formatNumber(badgeInfo.count) });
      alertsBadge.setAttribute("aria-label", aria);
    } else {
      alertsBadge.textContent = "";
      alertsBadge.removeAttribute("aria-label");
      alertsBadge.classList.add("agm-hidden");
    }
  }

  const unsubAlertsNav = alertsStore.subscribe((state) => {
    if (!destroyed) {
      updateAlertsNavBadge(state.counts);
    }
  });

  function setPageMeta(meta) {
    if (meta && meta.title) {
      pageTitle.textContent = meta.title;
      document.title = t("app.pageTitle", { screen: meta.title });
    }
    if (meta && Array.isArray(meta.breadcrumbs)) {
      renderBreadcrumbs(meta.breadcrumbs);
    }
  }

  function setHeaderActions(nodes) {
    headerActions.replaceChildren(...(nodes || []));
  }

  function renderBreadcrumbs(crumbs) {
    breadcrumbNav.replaceChildren();
    if (!crumbs || crumbs.length === 0) {
      breadcrumbNav.classList.add("agm-hidden");
      return;
    }
    breadcrumbNav.classList.remove("agm-hidden");
    crumbs.forEach((crumb, idx) => {
      if (idx > 0) {
        const sep = document.createElement("span");
        sep.className = "agm-breadcrumb-sep";
        sep.setAttribute("aria-hidden", "true");
        sep.appendChild(icon("chevron-right", { size: 16 }));
        breadcrumbNav.appendChild(sep);
      }
      const item = document.createElement("span");
      item.className = "agm-breadcrumb-item";
      if (crumb.path) {
        const anchor = document.createElement("a");
        anchor.className = "agm-breadcrumb-link";
        anchor.textContent = crumb.label;
        bindRouteLink(anchor, crumb.path);
        item.appendChild(anchor);
      } else {
        const current = document.createElement("span");
        current.textContent = crumb.label;
        current.setAttribute("aria-current", "page");
        item.appendChild(current);
      }
      breadcrumbNav.appendChild(item);
    });
  }

  function mountRoute(route) {
    if (destroyed) {
      return;
    }
    if (activeScreen && typeof activeScreen.destroy === "function") {
      activeScreen.destroy();
      activeScreen = null;
    }

    for (const [id, link] of navLinks.entries()) {
      if (route.nav === id) {
        link.setAttribute("aria-current", "page");
      } else {
        link.removeAttribute("aria-current");
      }
    }

    const meta = routeMeta(route);
    setPageMeta(meta);
    setHeaderActions([]);
    alertsBell.close();
    main.classList.remove("agm-main--wide");
    advisorPanel.setRoute(route);

    function refreshNavStatus() {
      getStatus()
        .then((statusDoc) => {
          if (!destroyed) {
            updateEngineHealth(statusDoc);
          }
        })
        .catch(() => {
          // 401 is handled by the session-ended overlay; network errors leave unknown state.
        });
    }

    if (route.name === "overview") {
      activeScreen = renderOverview({
        setHeaderActions,
        onStatusUpdate: updateEngineHealth,
        alertsStore,
      });
      main.replaceChildren(activeScreen.element);
    } else if (route.name === "alerts") {
      activeScreen = renderAlerts({
        setHeaderActions,
        alertsStore,
        isAdvisorConfigured: () => advisorPanel.isConfigured(),
        onAdvisorStateChange: (fn) => advisorPanel.onStateChange(fn),
        onAskAdvisor: handleAskAdvisor,
        onRunOperation: handleRunAlertOperation,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "projects") {
      activeScreen = renderProjects({
        setHeaderActions,
        eventBus,
        onFindingsCountUpdate: updateFindingsCount,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "project-detail") {
      activeScreen = renderProjectDetail({
        projectKey: route.params.projectKey,
        setHeaderActions,
        setPageMeta,
        eventBus,
      });
      main.classList.toggle("agm-main--wide", Boolean(activeScreen.wide));
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "run-detail") {
      activeScreen = renderRunDetail({
        runId: route.params.runId,
        onDecisionsChanged: refreshFindingsCount,
        hash: route.hash,
        setHeaderActions,
        setPageMeta,
        eventBus,
      });
      main.classList.toggle("agm-main--wide", Boolean(activeScreen.wide));
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "findings") {
      activeScreen = renderFindings({
        setHeaderActions,
        eventBus,
        onFindingsCountUpdate: updateFindingsCount,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "finding-detail") {
      activeScreen = renderFindingDetail({
        findingId: route.params.findingId,
        onDecisionsChanged: refreshFindingsCount,
        setHeaderActions,
        setPageMeta,
        eventBus,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "jobs") {
      activeScreen = renderJobs({
        setHeaderActions,
        eventBus,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "job-detail") {
      activeScreen = renderJobDetail({
        jobId: route.params.jobId,
        setHeaderActions,
        setPageMeta,
        eventBus,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "models") {
      activeScreen = renderModels({
        setHeaderActions,
        eventBus,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "usage") {
      activeScreen = renderUsage({
        setHeaderActions,
        eventBus,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "engine") {
      activeScreen = renderEngine({
        setHeaderActions,
        onStatusUpdate: updateEngineHealth,
        onEngineRestarting: options.onEngineRestarting,
        onEngineStopped: options.onEngineStopped,
        eventBus,
      });
      main.replaceChildren(activeScreen.element);
    } else if (route.name === "upkeep") {
      activeScreen = renderUpkeep({
        setHeaderActions,
        alertsStore,
        isAdvisorConfigured: () => advisorPanel.isConfigured(),
        onAdvisorStateChange: (fn) => advisorPanel.onStateChange(fn),
        onAskAdvisor: handleAskAdvisor,
        onRunOperation: handleRunAlertOperation,
        onEngineRestarting: options.onEngineRestarting,
        eventBus,
      });
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else if (route.name === "settings") {
      activeScreen = renderSettings({
        setHeaderActions,
        onAdvisorPreferenceChange: applyAdvisorPreference,
        onAdvisorChanged: () => advisorPanel.refresh(),
        eventBus,
      });
      main.classList.toggle("agm-main--wide", Boolean(activeScreen.wide));
      main.replaceChildren(activeScreen.element);
      refreshNavStatus();
    } else {
      main.replaceChildren(renderPlaceholderScreen());
      refreshNavStatus();
    }
  }

  const unsubBus = eventBus.subscribe((frame) => {
    if (destroyed || !frame || frame.event !== "job") {
      return;
    }
    refreshFindingsCount();
    getStatus()
      .then((statusDoc) => {
        if (!destroyed) {
          updateEngineHealth(statusDoc);
        }
      })
      .catch(() => {});
  });

  const unsubRoute = onRouteChange((route) => {
    mountRoute(route);
  });

  window.addEventListener("keydown", onGlobalKeyDown);
  window.addEventListener("resize", onWindowResize);

  syncAdvisorVisualState();
  mountRoute(currentRoute());
  refreshFindingsCount();

  return {
    element: wrapper,
    refreshActiveScreen() {
      eventBus.reconnect();
      advisorPanel.refresh();
      alertsStore.refresh();
      refreshFindingsCount();
      if (activeScreen && typeof activeScreen.refresh === "function") {
        activeScreen.refresh();
      } else {
        mountRoute(currentRoute());
      }
    },
    destroy() {
      destroyed = true;
      findingsCountController.abort();
      clearElevationTimer();
      unsubElevation();
      if (activeAlertOperationDialog) {
        activeAlertOperationDialog.close();
        activeAlertOperationDialog = null;
      }
      unsubBus();
      unsubAlertsNav();
      alertsBell.destroy();
      alertsStore.destroy();
      eventBus.destroy();
      advisorPanel.destroy();
      unsubRoute();
      window.removeEventListener("keydown", onGlobalKeyDown);
      window.removeEventListener("resize", onWindowResize);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
      if (activeScreen && typeof activeScreen.destroy === "function") {
        activeScreen.destroy();
        activeScreen = null;
      }
    },
  };
}
