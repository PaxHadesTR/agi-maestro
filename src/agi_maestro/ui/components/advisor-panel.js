/**
 * Advisor chat panel component (ADR 0018 §4, docs/gui-design.md).
 *
 * Replaces the part 2b placeholder inside the shell's right-hand advisor <aside>:
 * - Header with title, muted backend/model line, conversation menu (list with relative
 *   times, New conversation, inline rename, delete confirmation dialog) and hide button.
 * - Oldest-first message stream with text-only Markdown rendering, tool-call chips,
 *   typing indicator, turn failure/timeout/stopped states, smart auto-scroll and
 *   "new messages" pill.
 * - Streaming via fetch SSE (delta, tool, done), Stop button, and single reconnect on drop.
 * - Screen context chip above the composer with an attach/omit toggle.
 * - Composer textarea (Enter sends, Shift+Enter newline, 8000-char max with counter near
 *   limit, disabled while any tab has a running turn via GET /ui/api/advisor/state polling).
 * - Unconfigured advisor guidance with copyable `agimaestro advisor set` command.
 * - Empty conversation state with three localized suggestion buttons.
 */

import {
  ApiError,
  answerAdvisorPermission,
  createAdvisorConversation,
  createAdvisorTurn,
  deleteAdvisorConversation,
  dismissAdvisorProposal,
  getAdvisorConversation,
  getAdvisorConversations,
  getAdvisorPermissions,
  getAdvisorProposals,
  getAdvisorState,
  getElevatedUntil,
  getProjects,
  openAdvisorTurnStream,
  renameAdvisorConversation,
  setElevatedUntil,
  stopAdvisorTurn,
} from "../api.js";
import {
  ADVISOR_COUNTER_THRESHOLD,
  ADVISOR_DEFAULT_COMMAND,
  ADVISOR_MAX_MESSAGE_LENGTH,
  ADVISOR_MAX_TITLE_LENGTH,
  ADVISOR_PERMISSION_DECISIONS,
  ADVISOR_PERMISSION_MODES,
  ADVISOR_PERMISSION_SUMMARY_PREVIEW_LINES,
  advisorWorkspaceInvalid,
  advisorWorkspaceMissing,
  buildAdvisorPermissionAnswerPayload,
  buildScreenContext,
  formatBackendModelLabel,
  isActingPermissionMode,
  isDefaultConversationTitle,
  mapAdvisorConversation,
  mapAdvisorConversations,
  mapAdvisorConversationSummary,
  mapAdvisorPermissionRequests,
  mapAdvisorState,
  mapTurnStreamEvent,
  permissionModeLabelKey,
  permissionModeTone,
  permissionModeWarningKey,
  permissionRequestStatusKey,
  permissionRequestStatusTone,
  toolLabelKey,
  turnErrorCodeKey,
} from "../models/advisor.js";
import {
  DECISION_FAMILIES,
  OPERATION_CLASSES,
  PROPOSAL_POLL_MS,
  PROPOSAL_PREVIEW_LIMIT,
  buildConfigSetPayload,
  extractDecisionDeliveryJobId,
  isProposalActionable,
  mapAdvisorProposalsDocument,
  normalizeOperationClass,
  operationClassLabelKey,
} from "../models/decisions.js";
import { bindRouteLink, navigate } from "../router.js";
import {
  formatCountdown,
  formatDateTime,
  formatNumber,
  formatRelativeTime,
  formatTime,
  hasTranslation,
  parseTimestamp,
  t,
} from "../i18n.js";
import { badge } from "./badge.js";
import { button } from "./button.js";
import { formatDecisionTitle, openDecisionDialog } from "./decision-dialog.js";
import { dialog } from "./dialog.js";
import { errorBanner } from "./error-banner.js";
import { field } from "./field.js";
import { icon } from "./icon.js";
import { createLiveRefresh } from "./live-refresh.js";
import { renderMarkdown } from "./markdown.js";
import { closePathInputs, pathInput } from "./path-input.js";
import { toast } from "./toast.js";

const ACTIVE_CONVERSATION_KEY = "agm.advisor.conversationId";
const STATE_POLL_MS = 5000;
const RECONNECT_DELAY_MS = 500;
const BOTTOM_THRESHOLD_PX = 32;
const COUNTER_WARNING_THRESHOLD =
  ADVISOR_COUNTER_THRESHOLD +
  Math.round((ADVISOR_MAX_MESSAGE_LENGTH - ADVISOR_COUNTER_THRESHOLD) * 0.6);

const SUGGESTION_KEYS = [
  "advisor.suggestion1",
  "advisor.suggestion2",
  "advisor.suggestion3",
];

function readStoredConversationId() {
  try {
    return window.sessionStorage.getItem(ACTIVE_CONVERSATION_KEY) || null;
  } catch {
    return null;
  }
}

function writeStoredConversationId(id) {
  try {
    if (id) {
      window.sessionStorage.setItem(ACTIVE_CONVERSATION_KEY, id);
    } else {
      window.sessionStorage.removeItem(ACTIVE_CONVERSATION_KEY);
    }
  } catch {
    // Ignore blocked storage.
  }
}

async function copyCommandText(command) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(command);
      toast(t("advisor.commandCopied"), { tone: "success", duration: 2500 });
      return;
    }
  } catch {
    // Fall through to failure toast.
  }
  toast(t("advisor.commandCopyFailed"), { tone: "danger" });
}

function displayConversationTitle(title) {
  if (isDefaultConversationTitle(title)) {
    return t("advisor.newConversation");
  }
  return title;
}

function formatToolChipLabel(rawName) {
  const key = toolLabelKey(rawName);
  if (key && hasTranslation(key)) {
    return t(key);
  }
  return rawName;
}

function apiDetailLine(text) {
  const p = document.createElement("p");
  p.className = "agm-api-detail";
  const label = document.createElement("span");
  label.className = "agm-api-detail-label";
  label.textContent = `${t("common.detail")}: `;
  p.appendChild(label);
  p.appendChild(document.createTextNode(text));
  return p;
}

function localizedProposalTitle(proposal) {
  return formatDecisionTitle(
    proposal && proposal.family,
    proposal && proposal.payload,
    proposal && proposal.preview
  );
}

function proposalStateBadge(proposal) {
  if (!proposal) {
    return null;
  }
  if (proposal.status === "confirmed") {
    return badge(t("decisions.proposalStatusConfirmed"), { tone: "success", icon: "check" });
  }
  if (proposal.status === "dismissed") {
    return badge(t("decisions.proposalStatusDismissed"), { tone: "neutral", icon: "x" });
  }
  if (proposal.status === "expired") {
    return badge(t("decisions.proposalStatusExpired"), { tone: "neutral", icon: "alert-circle" });
  }
  if (proposal.stale) {
    return badge(t("decisions.proposalStatusStale"), { tone: "warning", icon: "alert-triangle" });
  }
  return null;
}

function routeDisplayTarget(screenContext) {
  if (!screenContext || !screenContext.payload) {
    return "";
  }
  if (screenContext.kind === "project" && screenContext.objectId) {
    return t("advisor.contextProject", { id: screenContext.objectId });
  }
  if (screenContext.kind === "run" && screenContext.objectId) {
    return t("advisor.contextRun", { id: screenContext.objectId });
  }
  if (screenContext.kind === "finding" && screenContext.objectId) {
    return t("advisor.contextFinding", { id: screenContext.objectId });
  }
  if (screenContext.kind === "job" && screenContext.objectId) {
    return t("advisor.contextJob", { id: screenContext.objectId });
  }
  if (screenContext.kind === "alert" && screenContext.alertLabel) {
    return t("advisor.contextAlert", { label: screenContext.alertLabel });
  }
  switch (screenContext.routeName) {
    case "overview":
      return t("nav.overview");
    case "alerts":
      return t("nav.alerts");
    case "projects":
      return t("nav.projects");
    case "findings":
      return t("nav.findings");
    case "jobs":
      return t("nav.jobs");
    case "models":
      return t("nav.models");
    case "usage":
      return t("nav.usage");
    case "engine":
      return t("nav.engine");
    case "upkeep":
      return t("nav.upkeep");
    case "settings":
      return t("nav.settings");
    default:
      return screenContext.payload.route || "";
  }
}

/**
 * Render the interactive advisor chat panel.
 *
 * @param {{
 *   onCollapse: () => void,
 *   initialRoute?: {name: string, nav: string|null, path: string, params: Record<string, string>},
 *   initialOpen?: boolean,
 *   onDecisionCommitted?: () => void,
 * }} options
 * @returns {{
 *   element: HTMLDivElement,
 *   setRoute: (route: any) => void,
 *   setOpen: (open: boolean) => void,
 *   refresh: () => void,
 *   destroy: () => void,
 * }}
 */
export function renderAdvisorPanel(options) {
  const onCollapse = typeof options.onCollapse === "function" ? options.onCollapse : () => {};
  const onDecisionCommitted =
    typeof options.onDecisionCommitted === "function" ? options.onDecisionCommitted : () => {};

  let destroyed = false;
  let panelOpen = options.initialOpen !== false;
  let advisorState = null;
  let loadError = false;
  let conversations = [];
  let activeConversation = null;
  let proposals = [];
  let loadingConversation = false;
  let conversationError = null;
  let menuOpen = false;
  let renamingId = null;
  let renameDraft = "";
  let renameError = null;
  let renameBusy = false;
  let creatingConversation = false;
  let activeDeleteDialog = null;
  let activeDecisionDialog = null;
  const dismissingProposalIds = new Set();
  const confirmedDeliveryJobIds = new Map();

  // Permission cards (ADR 0019 §3.3): the waiting requests of this conversation, keyed by request id.
  const permissionRequests = new Map();
  const answeringRequestIds = new Set();
  // The cards this tab answered itself: a closed card the owner answered here is not "answered in another tab".
  const answeredInThisTab = new Set();
  let activePasswordDialog = null;
  let permissionPollInFlight = false;
  let permissionTimer = null;

  let currentScreen = buildScreenContext(options.initialRoute || null);
  let contextOverride = null;
  let attachContext = true;
  let sending = false;
  let stopping = false;
  let composerError = null;
  // The workspace refusal (ADR 0019 §3.2): what the server answered, or what the state already says, so the panel can
  // guide the owner instead of showing the server's English sentence. `workspace` is the list at the moment of the
  // refusal, so a change to it clears the notice.
  let workspaceNotice = null;
  let workspaceSuggestion = null;
  let workspaceSuggestionRequested = false;
  const stateListeners = new Set();

  function activeScreenContext() {
    return contextOverride || currentScreen;
  }

  function notifyAdvisorState() {
    const snapshot = advisorState ? { ...advisorState } : null;
    for (const listener of stateListeners) {
      listener(snapshot);
    }
  }

  let stream = null;
  let isAtBottom = true;
  let hasUnreadBelow = false;
  let mdRafId = null;
  let statePollInFlight = false;
  let proposalsPollInFlight = false;
  let loadRequestToken = 0;
  let proposalsRequestToken = 0;

  const turnDomMap = new Map();

  const proposalsSectionEl = document.createElement("section");
  proposalsSectionEl.className = "agm-advisor-proposals agm-hidden";
  proposalsSectionEl.setAttribute("aria-label", t("decisions.proposalsHeading"));

  // --- Root container --------------------------------------------------------
  const root = document.createElement("div");
  root.className = "agm-advisor-content";

  // --- Header ----------------------------------------------------------------
  const head = document.createElement("div");
  head.className = "agm-advisor-head";

  const headLeft = document.createElement("div");
  headLeft.className = "agm-advisor-head-left";

  const titleGroup = document.createElement("div");
  titleGroup.className = "agm-advisor-title-group";
  titleGroup.appendChild(icon("message-circle", { size: 16 }));
  const titleEl = document.createElement("h2");
  titleEl.className = "agm-advisor-title";
  titleEl.textContent = t("advisor.title");
  titleGroup.appendChild(titleEl);

  const subtitleEl = document.createElement("div");
  subtitleEl.className = "agm-advisor-subtitle agm-truncate";

  // The current permission mode, at the top of the panel (ADR 0019 §3.1).
  const modeBadgeWrap = document.createElement("div");
  modeBadgeWrap.className = "agm-advisor-mode agm-hidden";
  modeBadgeWrap.setAttribute("role", "status");
  modeBadgeWrap.setAttribute("aria-live", "polite");

  headLeft.appendChild(titleGroup);
  headLeft.appendChild(subtitleEl);
  headLeft.appendChild(modeBadgeWrap);

  const headActions = document.createElement("div");
  headActions.className = "agm-advisor-head-actions";

  const menuBtn = button(t("advisor.conversationsMenu"), {
    kind: "ghost",
    iconName: "chevron-down",
    iconOnly: true,
    ariaLabel: t("advisor.conversationsMenu"),
    title: t("advisor.conversationsMenu"),
    className: "agm-advisor-menu-btn",
    onClick: () => {
      setMenuOpen(!menuOpen);
    },
  });
  menuBtn.setAttribute("aria-haspopup", "true");
  menuBtn.setAttribute("aria-expanded", "false");
  menuBtn.setAttribute("aria-controls", "agm-advisor-conv-menu");

  const collapseBtn = button(t("advisor.collapse"), {
    kind: "ghost",
    iconName: "sidebar-collapse",
    iconOnly: true,
    ariaLabel: t("advisor.collapse"),
    title: t("advisor.collapse"),
    onClick: () => {
      setMenuOpen(false);
      onCollapse();
    },
  });

  headActions.appendChild(menuBtn);
  headActions.appendChild(collapseBtn);
  head.appendChild(headLeft);
  head.appendChild(headActions);

  // Conversation menu popover (anchored under header).
  const menuPopover = document.createElement("div");
  menuPopover.id = "agm-advisor-conv-menu";
  menuPopover.className = "agm-advisor-menu agm-hidden";
  menuPopover.setAttribute("role", "region");
  menuPopover.setAttribute("aria-label", t("advisor.conversationsMenuLabel"));
  head.appendChild(menuPopover);

  root.appendChild(head);

  // --- Body (scrollable messages + floating new-messages pill) ---------------
  const bodyWrap = document.createElement("div");
  bodyWrap.className = "agm-advisor-body-wrap";

  const messagesEl = document.createElement("div");
  messagesEl.className = "agm-advisor-body";
  messagesEl.setAttribute("role", "log");
  messagesEl.setAttribute("aria-live", "polite");
  messagesEl.setAttribute("aria-relevant", "additions text");
  messagesEl.setAttribute("aria-label", t("advisor.messagesLabel"));
  messagesEl.tabIndex = 0;

  const newPillWrap = document.createElement("div");
  newPillWrap.className = "agm-advisor-new-pill-wrap agm-hidden";
  const newPillBtn = button(t("advisor.newMessages"), {
    kind: "secondary",
    iconName: "chevron-down",
    className: "agm-advisor-new-pill",
    onClick: () => {
      scrollToBottom();
    },
  });
  newPillWrap.appendChild(newPillBtn);

  bodyWrap.appendChild(messagesEl);
  bodyWrap.appendChild(newPillWrap);
  root.appendChild(bodyWrap);

  // --- Composer --------------------------------------------------------------
  const composer = document.createElement("div");
  composer.className = "agm-advisor-composer";

  const statusSlot = document.createElement("div");
  statusSlot.className = "agm-advisor-composer-status agm-hidden";

  // The workspace notice (ADR 0019 §3.2): an acting mode with no usable folder refuses every turn, so the panel says
  // what is missing before the owner types anything and offers the two fixes in place. It is built once and only
  // updated, so a folder the owner is typing survives the state poll.
  const workspaceNoticeEl = document.createElement("div");
  workspaceNoticeEl.className = "agm-advisor-workspace-notice agm-hidden";
  workspaceNoticeEl.setAttribute("role", "alert");

  const workspaceNoticeHead = document.createElement("div");
  workspaceNoticeHead.className = "agm-advisor-workspace-notice-head";
  workspaceNoticeHead.appendChild(icon("alert-triangle", { size: 16 }));
  const workspaceNoticeTitle = document.createElement("span");
  workspaceNoticeTitle.className = "agm-advisor-workspace-notice-title";
  workspaceNoticeTitle.textContent = t("advisor.workspaceNotice.title");
  workspaceNoticeHead.appendChild(workspaceNoticeTitle);
  workspaceNoticeEl.appendChild(workspaceNoticeHead);

  const workspaceNoticeBody = document.createElement("p");
  workspaceNoticeBody.className = "agm-advisor-workspace-notice-body";
  workspaceNoticeEl.appendChild(workspaceNoticeBody);

  const workspaceNoticeAdd = document.createElement("div");
  workspaceNoticeAdd.className = "agm-advisor-workspace-notice-add";
  const workspaceInput = document.createElement("input");
  workspaceInput.type = "text";
  workspaceInput.className = "agm-input agm-mono";
  workspaceInput.autocomplete = "off";
  workspaceInput.spellcheck = false;
  workspaceInput.placeholder = t("advisor.workspaceNotice.pathPlaceholder");
  workspaceInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      addWorkspaceFolder();
    }
  });
  const workspaceRow = pathInput(workspaceInput, {
    title: t("settings.advisorWorkspaceBrowseTitle"),
    onPicked: () => addWorkspaceFolder(),
  });
  const workspaceField = field(t("advisor.workspaceNotice.pathLabel"), workspaceRow, {
    id: "agm-advisor-workspace-path",
  });
  const workspaceAddBtn = button(t("advisor.workspaceNotice.add"), {
    kind: "primary",
    iconName: "folder",
    onClick: () => addWorkspaceFolder(),
  });
  workspaceNoticeAdd.appendChild(workspaceField);
  workspaceNoticeAdd.appendChild(workspaceAddBtn);
  workspaceNoticeEl.appendChild(workspaceNoticeAdd);

  const workspaceNoticeActions = document.createElement("div");
  workspaceNoticeActions.className = "agm-advisor-workspace-notice-actions";
  const workspaceSuggestionBtn = button(t("advisor.workspaceNotice.suggestion", { path: "" }), {
    kind: "secondary",
    iconName: "folder",
    className: "agm-advisor-workspace-suggestion agm-hidden",
    onClick: () => useSuggestedFolder(),
  });
  const workspaceReadBtn = button(t("advisor.workspaceNotice.switchToRead"), {
    kind: "secondary",
    iconName: "lock",
    onClick: () => switchToReadMode(),
  });
  workspaceNoticeActions.appendChild(workspaceSuggestionBtn);
  workspaceNoticeActions.appendChild(workspaceReadBtn);
  workspaceNoticeEl.appendChild(workspaceNoticeActions);

  const contextRow = document.createElement("div");
  contextRow.className = "agm-advisor-context-row agm-hidden";

  const contextChipBtn = document.createElement("button");
  contextChipBtn.type = "button";
  contextChipBtn.className = "agm-advisor-context-chip";
  contextChipBtn.setAttribute("aria-pressed", "true");
  contextChipBtn.addEventListener("click", () => {
    attachContext = !attachContext;
    renderContextChip();
  });
  contextRow.appendChild(contextChipBtn);

  const inputLabel = document.createElement("label");
  inputLabel.className = "agm-sr-only";
  inputLabel.htmlFor = "agm-advisor-input";
  inputLabel.textContent = t("advisor.inputLabel");

  const advisorInput = document.createElement("textarea");
  advisorInput.id = "agm-advisor-input";
  advisorInput.className = "agm-advisor-input";
  advisorInput.rows = 2;
  advisorInput.maxLength = ADVISOR_MAX_MESSAGE_LENGTH;
  advisorInput.placeholder = t("advisor.placeholder");

  const composerFooter = document.createElement("div");
  composerFooter.className = "agm-advisor-composer-footer";

  const charCounter = document.createElement("span");
  charCounter.className = "agm-advisor-char-count agm-tabular agm-hidden";
  charCounter.setAttribute("aria-live", "polite");

  const sendBtn = button(t("advisor.send"), {
    kind: "primary",
    iconName: "send",
    className: "agm-advisor-send-btn",
    onClick: () => {
      handleSend();
    },
  });

  composerFooter.appendChild(charCounter);
  composerFooter.appendChild(sendBtn);

  composer.appendChild(workspaceNoticeEl);
  composer.appendChild(statusSlot);
  composer.appendChild(contextRow);
  composer.appendChild(inputLabel);
  composer.appendChild(advisorInput);
  composer.appendChild(composerFooter);
  root.appendChild(composer);

  // --- Scroll helpers --------------------------------------------------------
  function computeIsAtBottom() {
    const distance = messagesEl.scrollHeight - messagesEl.scrollTop - messagesEl.clientHeight;
    return distance <= BOTTOM_THRESHOLD_PX;
  }

  function setUnreadPillVisible(visible) {
    hasUnreadBelow = Boolean(visible);
    newPillWrap.classList.toggle("agm-hidden", !hasUnreadBelow);
  }

  function scrollToBottom() {
    messagesEl.scrollTop = messagesEl.scrollHeight;
    isAtBottom = true;
    setUnreadPillVisible(false);
  }

  function handleContentAppended() {
    if (isAtBottom) {
      messagesEl.scrollTop = messagesEl.scrollHeight;
      setUnreadPillVisible(false);
    } else {
      setUnreadPillVisible(true);
    }
  }

  messagesEl.addEventListener("scroll", () => {
    isAtBottom = computeIsAtBottom();
    if (isAtBottom && hasUnreadBelow) {
      setUnreadPillVisible(false);
    }
  });

  // --- Running turn & availability helpers -----------------------------------
  function isPanelReady() {
    return Boolean(advisorState && advisorState.configured && advisorState.panelSupported);
  }

  function isBackendUnsupported() {
    return Boolean(advisorState && advisorState.configured && !advisorState.panelSupported);
  }

  function activeRunningTurnId() {
    if (stream && stream.turnId) {
      return stream.turnId;
    }
    return advisorState && advisorState.runningTurn ? advisorState.runningTurn : null;
  }

  function isTurnRunning() {
    return Boolean(activeRunningTurnId() || sending);
  }

  function abortStream() {
    if (mdRafId !== null) {
      window.cancelAnimationFrame(mdRafId);
      mdRafId = null;
    }
    if (!stream) {
      return;
    }
    if (stream.timerId !== null) {
      window.clearTimeout(stream.timerId);
    }
    try {
      stream.controller.abort();
    } catch {
      // Ignore already aborted controller.
    }
    stream = null;
  }

  // --- Header & context chip rendering ---------------------------------------
  function renderHeaderSubtitle() {
    renderModeBadge();
    if (!advisorState) {
      subtitleEl.textContent = "";
      subtitleEl.title = "";
      return;
    }
    if (!advisorState.configured) {
      subtitleEl.textContent = t("advisor.notConfiguredShort");
      subtitleEl.title = t("advisor.notConfiguredShort");
      return;
    }
    const label = formatBackendModelLabel(advisorState);
    if (!advisorState.panelSupported) {
      const unsupportedLabel = label
        ? `${label} · ${t("advisor.unsupportedShort")}`
        : t("advisor.unsupportedShort");
      subtitleEl.textContent = unsupportedLabel;
      subtitleEl.title = unsupportedLabel;
      return;
    }
    subtitleEl.textContent = label;
    subtitleEl.title = label;
  }

  // --- Permission mode badge and permission cards (ADR 0019 §3) --------------
  function isElevated() {
    const parsed = parseTimestamp(getElevatedUntil());
    return Boolean(parsed) && parsed.getTime() > Date.now();
  }

  function currentPermissionMode() {
    return advisorState && advisorState.permissionMode
      ? advisorState.permissionMode
      : ADVISOR_PERMISSION_MODES.READ;
  }

  function permissionModeLabel(mode) {
    const key = permissionModeLabelKey(mode);
    return key && hasTranslation(key) ? t(key) : String(mode || "");
  }

  function renderModeBadge() {
    modeBadgeWrap.replaceChildren();
    if (!advisorState || !advisorState.configured || !advisorState.panelSupported) {
      modeBadgeWrap.classList.add("agm-hidden");
      return;
    }
    const mode = currentPermissionMode();
    const acting = isActingPermissionMode(mode);
    const el = badge(t("advisor.modeBadge", { mode: permissionModeLabel(mode) }), {
      tone: permissionModeTone(mode),
      icon: acting ? "alert-triangle" : "lock",
      className: "agm-advisor-mode-badge",
    });
    const warningKey = permissionModeWarningKey(mode);
    if (warningKey && hasTranslation(warningKey)) {
      el.title = t(warningKey);
    }
    modeBadgeWrap.appendChild(el);
    modeBadgeWrap.classList.remove("agm-hidden");
  }

  // --- The workspace notice (ADR 0019 §3.2) ----------------------------------
  //
  // An acting mode works only in the folders the owner lists, so a mode with no usable folder refuses every turn. The
  // panel says what is missing before the owner types anything (the state carries the mode and the folders), and when
  // the server refuses a send it says the same thing in the owner's language instead of the server's English sentence.
  // Both fixes are here: add a folder, or switch the advisor back to Read.

  function workspaceFolders() {
    return advisorState && Array.isArray(advisorState.workspace) ? advisorState.workspace : [];
  }

  function workspaceBlocked() {
    if (!advisorState || !advisorState.configured || !advisorState.panelSupported) {
      return false;
    }
    if (!isActingPermissionMode(currentPermissionMode())) {
      return false;
    }
    return advisorWorkspaceMissing(advisorState) || Boolean(workspaceNotice);
  }

  function syncWorkspaceNotice() {
    // The state is the source of truth: an acting mode whose folders the rule refuses shows the "invalid folder"
    // notice on open and after every refresh, before the owner types anything, and the notice clears itself once a
    // later state says the folders are fine (ADR 0019 §3.2).
    if (advisorWorkspaceInvalid(advisorState)) {
      workspaceNotice = {
        reason: "invalid",
        refused: advisorState.workspaceRefused.slice(),
        workspace: workspaceFolders(),
      };
      return;
    }
    if (!workspaceNotice) {
      return;
    }
    // The owner changed the list (or the mode) since the refusal: the notice is about a state that no longer holds.
    const folders = workspaceFolders();
    const same =
      folders.length === workspaceNotice.workspace.length &&
      folders.every((folder, index) => folder === workspaceNotice.workspace[index]);
    if (!same) {
      workspaceNotice = null;
    }
  }

  function renderWorkspaceNotice() {
    const blocked = workspaceBlocked();
    workspaceNoticeEl.classList.toggle("agm-hidden", !blocked);
    if (!blocked) {
      return;
    }
    const mode = permissionModeLabel(currentPermissionMode());
    const invalid = Boolean(workspaceNotice && workspaceNotice.reason === "invalid");
    // The refused folders are named by path, never by the server's English sentence: the sentence is the API's own
    // message, and the notice says the rule in the owner's language (ADR 0019 §3.2).
    const refused = workspaceNotice && Array.isArray(workspaceNotice.refused) ? workspaceNotice.refused : [];
    workspaceNoticeBody.textContent = invalid
      ? t("advisor.workspaceNotice.invalid", {
          mode,
          folders: (refused.length > 0 ? refused : workspaceFolders()).join(", "),
        })
      : t("advisor.workspaceNotice.missing", { mode });
    workspaceSuggestionBtn.classList.toggle("agm-hidden", !workspaceSuggestion);
    if (workspaceSuggestion) {
      const label = workspaceSuggestionBtn.querySelector("span");
      if (label) {
        label.textContent = t("advisor.workspaceNotice.suggestion", { path: workspaceSuggestion });
      }
      workspaceSuggestionBtn.title = workspaceSuggestion;
    }
    loadWorkspaceSuggestion();
  }

  /**
   * The project's repository, when the panel has a project context: one cheap read of the projects document, asked
   * once, so the owner can add the folder the advisor most likely needs with one click.
   */
  async function loadWorkspaceSuggestion() {
    if (workspaceSuggestion || workspaceSuggestionRequested) {
      return;
    }
    const screenCtx = activeScreenContext();
    const projectKey = screenCtx && screenCtx.payload ? screenCtx.payload.project_key : null;
    if (!projectKey) {
      return;
    }
    workspaceSuggestionRequested = true;
    try {
      const doc = await getProjects();
      if (destroyed) {
        return;
      }
      const projects = doc && Array.isArray(doc.projects) ? doc.projects : [];
      const match = projects.find((item) => item && item.project_key === projectKey);
      const repoPath = match && typeof match.repo_path === "string" ? match.repo_path.trim() : "";
      if (!repoPath || workspaceFolders().includes(repoPath)) {
        return;
      }
      workspaceSuggestion = repoPath;
      renderWorkspaceNotice();
    } catch {
      // A suggestion is a convenience: a read that fails leaves the folder field, which always works.
    }
  }

  function openConfigSetDecision(key, value) {
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: DECISION_FAMILIES.CONFIG_SET,
      payload: buildConfigSetPayload(key, value),
      onCommitted: async () => {
        if (destroyed) {
          return;
        }
        workspaceNotice = null;
        workspaceInput.value = "";
        workspaceField.clearError();
        await pollState({ allowReattach: false });
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  function addWorkspaceFolder() {
    workspaceField.clearError();
    const value = (workspaceInput.value || "").trim();
    if (!value) {
      workspaceField.setError(t("advisor.workspaceNotice.addRequired"));
      workspaceInput.focus();
      return;
    }
    const folders = workspaceFolders();
    if (folders.includes(value)) {
      workspaceField.setError(t("advisor.workspaceNotice.addDuplicate"));
      workspaceInput.focus();
      return;
    }
    openConfigSetDecision("advisor.workspace", [...folders, value]);
  }

  function useSuggestedFolder() {
    if (!workspaceSuggestion) {
      return;
    }
    const folders = workspaceFolders();
    if (folders.includes(workspaceSuggestion)) {
      return;
    }
    openConfigSetDecision("advisor.workspace", [...folders, workspaceSuggestion]);
  }

  function switchToReadMode() {
    openConfigSetDecision("advisor.permission_mode", ADVISOR_PERMISSION_MODES.READ);
  }

  function permissionRemainingText(request) {
    if (!request.waiting) {
      const statusKey = permissionRequestStatusKey(request.status);
      return statusKey && hasTranslation(statusKey) ? t(statusKey) : "";
    }
    const expires = parseTimestamp(request.expiresAt);
    if (!expires) {
      return "";
    }
    const remainingMs = expires.getTime() - Date.now();
    if (remainingMs <= 0) {
      return t("advisor.permission.expired");
    }
    return t("advisor.permission.timeLeft", { time: formatCountdown(remainingMs) });
  }

  function permissionStatusIcon(status) {
    if (status === "allowed") {
      return "check";
    }
    if (status === "denied") {
      return "x";
    }
    if (status === "waiting") {
      return "alert-triangle";
    }
    return "alert-circle";
  }

  function permissionRequestsForTurn(turnId) {
    const list = [];
    for (const request of permissionRequests.values()) {
      if (request.turnId === turnId) {
        list.push(request);
      }
    }
    return list.sort((a, b) => String(a.createdAt || "").localeCompare(String(b.createdAt || "")));
  }

  function upsertPermissionRequest(request) {
    if (!request || !request.requestId) {
      return;
    }
    const previous = permissionRequests.get(request.requestId);
    permissionRequests.set(request.requestId, previous ? { ...previous, ...request } : request);
  }

  function applyPermissionAnswer(requestId, status, scope = null) {
    if (!requestId) {
      return;
    }
    const existing = permissionRequests.get(requestId);
    if (!existing) {
      return;
    }
    permissionRequests.set(requestId, {
      ...existing,
      status: status || "allowed",
      scope: scope || existing.scope,
      waiting: false,
    });
    renderTurnPermissionCards(existing.turnId);
    syncPermissionTimer();
  }

  function buildPermissionCard(request) {
    const cardEl = document.createElement("article");
    cardEl.className = request.waiting
      ? "agm-permission-card agm-permission-card--waiting"
      : "agm-permission-card agm-permission-card--closed";
    cardEl.dataset.requestId = request.requestId;

    const headRow = document.createElement("div");
    headRow.className = "agm-permission-head";

    const toolEl = document.createElement("span");
    toolEl.className = "agm-permission-tool agm-mono";
    toolEl.textContent = request.toolName || t("advisor.permission.unknownTool");
    headRow.appendChild(toolEl);

    const badges = document.createElement("div");
    badges.className = "agm-inline-badges";
    const statusKey = permissionRequestStatusKey(request.status);
    if (statusKey && hasTranslation(statusKey)) {
      badges.appendChild(
        badge(t(statusKey), {
          tone: permissionRequestStatusTone(request.status),
          icon: permissionStatusIcon(request.status),
        })
      );
    }
    headRow.appendChild(badges);
    cardEl.appendChild(headRow);

    const summaryEl = document.createElement("pre");
    summaryEl.className = "agm-permission-summary agm-mono";
    summaryEl.textContent = request.summary || "";
    cardEl.appendChild(summaryEl);

    // Why Auto asked (ADR 0020 §2): the locked class the action matched, so the owner knows what the rule saw.
    if (request.lockedReason) {
      const lockedEl = document.createElement("p");
      lockedEl.className = "agm-permission-locked";
      lockedEl.textContent = t("advisor.permission.lockedReason", { reason: request.lockedReason });
      cardEl.appendChild(lockedEl);
    }

    const summaryLines = String(request.summary || "").split("\n").length;
    if (summaryLines > ADVISOR_PERMISSION_SUMMARY_PREVIEW_LINES) {
      summaryEl.classList.add("agm-permission-summary--clamped");
      let expanded = false;
      const toggleBtn = button(t("advisor.permission.showAll"), {
        kind: "ghost",
        className: "agm-permission-show-all",
        onClick: () => {
          expanded = !expanded;
          summaryEl.classList.toggle("agm-permission-summary--clamped", !expanded);
          const labelSpan = toggleBtn.lastElementChild;
          if (labelSpan) {
            labelSpan.textContent = expanded
              ? t("advisor.permission.showLess")
              : t("advisor.permission.showAll");
          }
        },
      });
      cardEl.appendChild(toggleBtn);
    }

    const metaRow = document.createElement("div");
    metaRow.className = "agm-permission-meta";
    const remainingEl = document.createElement("span");
    remainingEl.className = "agm-permission-remaining agm-tabular";
    remainingEl.dataset.requestId = request.requestId;
    remainingEl.textContent = permissionRemainingText(request);
    metaRow.appendChild(remainingEl);
    if (request.createdAt) {
      const createdEl = document.createElement("span");
      createdEl.className = "agm-permission-created";
      createdEl.textContent = t("advisor.permission.requestedAt", {
        time: formatTime(request.createdAt),
      });
      metaRow.appendChild(createdEl);
    }
    cardEl.appendChild(metaRow);

    if (request.waiting) {
      const busy = answeringRequestIds.has(request.requestId);
      const actionsRow = document.createElement("div");
      actionsRow.className = "agm-permission-actions";
      actionsRow.appendChild(
        button(t("advisor.permission.allowOnce"), {
          kind: "primary",
          iconName: "check",
          busy,
          onClick: () => handleAnswerPermission(request, ADVISOR_PERMISSION_DECISIONS.ALLOW_ONCE),
        })
      );
      // "Allow for this turn" needs a turn that still runs: a card of an ended turn is allowed once, and the
      // program starts a continuation turn for it (ADR 0020 §3). A locked action of Auto is allowed once or denied
      // and never for the rest of the turn, because one allow would cover every later locked action too (ADR 0020
      // §2): the server refuses that answer, so the button is not offered.
      if (!request.turnEnded && !request.lockedReason) {
        actionsRow.appendChild(
          button(t("advisor.permission.allowTurn"), {
            kind: "secondary",
            iconName: "check",
            disabled: busy,
            onClick: () => handleAnswerPermission(request, ADVISOR_PERMISSION_DECISIONS.ALLOW_TURN),
          })
        );
      }
      actionsRow.appendChild(
        button(t("advisor.permission.deny"), {
          kind: "danger",
          iconName: "x",
          disabled: busy,
          onClick: () => handleAnswerPermission(request, ADVISOR_PERMISSION_DECISIONS.DENY),
        })
      );
      cardEl.appendChild(actionsRow);
      if (request.turnEnded) {
        const endedNote = document.createElement("p");
        endedNote.className = "agm-permission-note agm-permission-note--ended";
        endedNote.textContent = t("advisor.permission.turnEndedNote", {
          turn: request.turnId || "",
          conversation: request.sessionId || "",
        });
        cardEl.appendChild(endedNote);
      }
    } else {
      // A card the owner answered in this tab says nothing about another tab; only one this tab never answered
      // (another tab's answer, or an expiry) carries the note.
      if (!answeredInThisTab.has(request.requestId)) {
        const note = document.createElement("p");
        note.className = "agm-permission-note";
        note.textContent = t("advisor.permission.readOnlyNote");
        cardEl.appendChild(note);
      }
    }

    return cardEl;
  }

  function renderTurnPermissionCards(turnId) {
    if (!turnId) {
      return;
    }
    const refs = turnDomMap.get(turnId);
    if (!refs || !refs.permissionsEl) {
      return;
    }
    const requests = permissionRequestsForTurn(turnId);
    refs.permissionsEl.replaceChildren();
    refs.permissionsEl.classList.toggle("agm-hidden", requests.length === 0);
    for (const request of requests) {
      refs.permissionsEl.appendChild(buildPermissionCard(request));
    }
  }

  function renderAllPermissionCards() {
    for (const turnId of turnDomMap.keys()) {
      renderTurnPermissionCards(turnId);
    }
  }

  function updatePermissionCountdowns() {
    const nodes = root.querySelectorAll(".agm-permission-remaining");
    for (const node of nodes) {
      if (!(node instanceof HTMLElement)) {
        continue;
      }
      const request = permissionRequests.get(node.dataset.requestId || "");
      if (request) {
        node.textContent = permissionRemainingText(request);
      }
    }
  }

  function syncPermissionTimer() {
    const hasWaiting = Array.from(permissionRequests.values()).some((item) => item.waiting);
    if (!hasWaiting) {
      if (permissionTimer !== null) {
        window.clearInterval(permissionTimer);
        permissionTimer = null;
      }
      return;
    }
    if (permissionTimer !== null) {
      return;
    }
    permissionTimer = window.setInterval(() => {
      if (destroyed) {
        if (permissionTimer !== null) {
          window.clearInterval(permissionTimer);
          permissionTimer = null;
        }
        return;
      }
      updatePermissionCountdowns();
    }, 1000);
  }

  async function refreshPermissions() {
    if (destroyed || !isPanelReady()) {
      return;
    }
    // Every turn of the conversation on screen, not only the ones that already carry a card: a reload or a
    // conversation switch must show the allowed, denied and expired cards of past turns too. The list is rebuilt
    // from the rendered turns on every pass, so a conversation the owner left is never polled again.
    const turnIds = Array.from(turnDomMap.keys());
    try {
      const waitingDoc = await getAdvisorPermissions();
      if (destroyed) {
        return;
      }
      for (const request of mapAdvisorPermissionRequests(waitingDoc).requests) {
        upsertPermissionRequest(request);
      }
      for (const turnId of turnIds) {
        const turnDoc = await getAdvisorPermissions({ turn: turnId });
        if (destroyed) {
          return;
        }
        for (const request of mapAdvisorPermissionRequests(turnDoc).requests) {
          upsertPermissionRequest(request);
        }
      }
      prunePermissionRequests(turnIds);
      renderAllPermissionCards();
      syncPermissionTimer();
    } catch {
      // Quietly ignore transient failures; the stream still delivers new cards.
    }
  }

  function prunePermissionRequests(turnIds) {
    // A card of a turn this conversation does not show is dropped, so switching conversations never grows the map.
    const keep = new Set(turnIds);
    for (const [requestId, request] of permissionRequests) {
      if (!keep.has(request.turnId)) {
        permissionRequests.delete(requestId);
        answeredInThisTab.delete(requestId);
      }
    }
  }

  async function pollPermissions() {
    if (destroyed || permissionPollInFlight || !panelOpen || !isPanelReady()) {
      return;
    }
    permissionPollInFlight = true;
    try {
      await refreshPermissions();
    } finally {
      permissionPollInFlight = false;
    }
  }

  async function submitPermissionAnswer(request, decision, password) {
    answeringRequestIds.add(request.requestId);
    renderTurnPermissionCards(request.turnId);
    try {
      const response = await answerAdvisorPermission(
        request.requestId,
        buildAdvisorPermissionAnswerPayload(decision, request.nonce, password)
      );
      if (destroyed) {
        return;
      }
      if (response && typeof response.elevated_until === "string") {
        setElevatedUntil(response.elevated_until);
      }
      const status =
        response && typeof response.status === "string" && response.status.trim()
          ? response.status.trim().toLowerCase()
          : decision === ADVISOR_PERMISSION_DECISIONS.DENY
            ? "denied"
            : "allowed";
      applyPermissionAnswer(
        request.requestId,
        status,
        response && typeof response.scope === "string" ? response.scope : null
      );
      answeredInThisTab.add(request.requestId);
      // An allow that started no continuation turn says why: the action is approved but nothing will run it until
      // the owner fixes the mode (ADR 0020 §3).
      const refused =
        response && typeof response.continuation_refused === "string"
          ? response.continuation_refused.trim()
          : "";
      if (refused === "read_mode") {
        toast(t("advisor.permission.continuationRefusedReadMode"), { tone: "warning" });
      } else if (refused) {
        toast(t("advisor.permission.continuationRefusedUnavailable"), { tone: "warning" });
      } else {
        toast(t("advisor.permission.answeredToast"), { tone: "success" });
      }
    } catch (error) {
      if (destroyed) {
        return;
      }
      if (error instanceof ApiError) {
        if (error.status === 409 && error.data && typeof error.data.continuation_refused === "string") {
          // The allow was refused before the card was answered: nothing can run the action until the mode (or the
          // workspace) allows a continuation turn, and the card still waits, so the owner answers it again.
          toast(
            t(
              error.data.continuation_refused.trim() === "read_mode"
                ? "advisor.permission.continuationRefusedReadMode"
                : "advisor.permission.continuationRefusedUnavailable"
            ),
            { tone: "warning" }
          );
          await refreshPermissions();
          return;
        }
        if (error.status === 409) {
          toast(t("advisor.permission.answeredElsewhere"), { tone: "warning" });
          await refreshPermissions();
          return;
        }
        if (error.status === 410) {
          applyPermissionAnswer(request.requestId, "expired", null);
          toast(t("advisor.permission.expiredToast"), { tone: "warning" });
          return;
        }
        if (
          (error.status === 403 && error.code === "wrong_password") ||
          (error.status === 401 && error.code === "password_required") ||
          error.status === 423 ||
          error.code === "locked"
        ) {
          // The password step shows the attempts left, asks again, or renders the lock; a generic toast here would
          // hide the one thing the owner can act on.
          throw error;
        }
      }
      toast(t("advisor.permission.answerFailed"), { tone: "danger" });
    } finally {
      answeringRequestIds.delete(request.requestId);
      if (!destroyed) {
        renderTurnPermissionCards(request.turnId);
        syncPermissionTimer();
      }
    }
  }

  async function handleAnswerPermission(request, decision) {
    if (!request || !request.waiting || answeringRequestIds.has(request.requestId)) {
      return;
    }
    if (!isElevated()) {
      openPermissionPasswordStep(request, decision);
      return;
    }
    try {
      await submitPermissionAnswer(request, decision, null);
    } catch {
      // The elevation window closed between the check and the answer: ask for the password instead.
      openPermissionPasswordStep(request, decision);
    }
  }

  function openPermissionPasswordStep(request, decision) {
    openPasswordStep({
      title: t("advisor.permission.passwordTitle"),
      body: t("advisor.permission.passwordBody"),
      submitLabel: t("advisor.permission.passwordSubmit"),
      onSubmit: (password) => submitPermissionAnswer(request, decision, password),
    });
  }

  /**
   * The password step the operations use: one `type="password"` field, `autocomplete="current-password"`, the
   * attempts left on a wrong password, the lock countdown, and the value cleared on close and never stored.
   */
  function openPasswordStep({ title, body, submitLabel, onSubmit }) {
    if (activePasswordDialog) {
      activePasswordDialog.close();
      activePasswordDialog = null;
    }
    let closed = false;
    let submitting = false;
    let lockTimer = null;
    let passwordInput = null;
    let passwordField = null;
    let errorBannerEl = null;
    let errorTextEl = null;
    let submitBtn = null;
    let cancelBtn = null;

    const bodyEl = document.createElement("div");
    bodyEl.className = "agm-decision-dialog-body";

    const form = document.createElement("form");
    form.className = "agm-decision-form";
    form.noValidate = true;

    const intro = document.createElement("p");
    intro.className = "agm-decision-intro";
    intro.textContent = body;
    form.appendChild(intro);

    errorBannerEl = document.createElement("div");
    errorBannerEl.className = "agm-banner agm-banner--danger agm-hidden";
    errorBannerEl.setAttribute("role", "alert");
    errorBannerEl.appendChild(icon("alert-triangle", { size: 16 }));
    const errContent = document.createElement("div");
    errContent.className = "agm-banner-content";
    errorTextEl = document.createElement("div");
    errContent.appendChild(errorTextEl);
    errorBannerEl.appendChild(errContent);
    form.appendChild(errorBannerEl);

    passwordInput = document.createElement("input");
    passwordInput.type = "password";
    passwordInput.name = "password";
    passwordInput.autocomplete = "current-password";
    passwordInput.placeholder = t("signin.passwordPlaceholder");
    passwordInput.addEventListener("input", () => {
      errorBannerEl.classList.add("agm-hidden");
    });
    passwordField = field(t("decisions.passwordLabel"), passwordInput, {
      id: "agm-advisor-password",
    });
    form.appendChild(passwordField);

    function clearLockTimer() {
      if (lockTimer !== null) {
        window.clearInterval(lockTimer);
        lockTimer = null;
      }
    }

    function setBusy(nextBusy) {
      submitting = Boolean(nextBusy);
      dlg.setBusy(submitting);
      if (passwordInput) {
        passwordInput.disabled = submitting;
      }
      if (cancelBtn) {
        cancelBtn.disabled = submitting;
      }
      if (submitBtn) {
        submitBtn.disabled = submitting;
        if (submitting) {
          submitBtn.setAttribute("aria-busy", "true");
        } else {
          submitBtn.removeAttribute("aria-busy");
        }
      }
    }

    function renderLocked(lockedUntilIso) {
      clearLockTimer();
      passwordInput = null;
      passwordField = null;
      setBusy(false);
      bodyEl.replaceChildren();

      const banner = document.createElement("div");
      banner.className = "agm-banner agm-banner--danger";
      banner.setAttribute("role", "alert");
      banner.appendChild(icon("lock", { size: 16 }));
      const content = document.createElement("div");
      content.className = "agm-banner-content";
      const msg = document.createElement("div");
      msg.className = "agm-banner-title";
      const countdown = document.createElement("div");
      countdown.className = "agm-banner-meta";
      content.appendChild(msg);
      content.appendChild(countdown);
      banner.appendChild(content);
      bodyEl.appendChild(banner);

      const parsed = parseTimestamp(lockedUntilIso);
      function updateLockText() {
        if (!parsed || parsed.getTime() <= Date.now()) {
          clearLockTimer();
          msg.textContent = t("decisions.lockedBannerGeneric");
          countdown.textContent = "";
          return;
        }
        msg.textContent = t("decisions.lockedBanner", { time: formatTime(parsed) });
        countdown.textContent = t("signin.lockedCountdown", {
          remaining: formatCountdown(parsed.getTime() - Date.now()),
        });
      }
      updateLockText();
      if (parsed && parsed.getTime() > Date.now()) {
        lockTimer = window.setInterval(() => {
          if (closed) {
            clearLockTimer();
            return;
          }
          updateLockText();
        }, 1000);
      }

      dlg.setActions([
        button(t("common.close"), {
          kind: "secondary",
          onClick: () => dlg.close(),
        }),
      ]);
      dlg.focusFirst();
    }

    async function handleSubmit() {
      if (closed || submitting || !passwordInput) {
        return;
      }
      passwordField.clearError();
      errorBannerEl.classList.add("agm-hidden");
      const password = passwordInput.value;
      if (!password) {
        passwordField.setError(t("decisions.errorPasswordRequired"));
        passwordInput.focus();
        return;
      }
      setBusy(true);
      try {
        await onSubmit(password);
        passwordInput.value = "";
        if (closed) {
          return;
        }
        dlg.close();
      } catch (error) {
        if (passwordInput) {
          passwordInput.value = "";
        }
        if (closed) {
          return;
        }
        setBusy(false);
        if (error instanceof ApiError) {
          if (error.status === 423 || error.code === "locked") {
            renderLocked(error.data && error.data.locked_until ? error.data.locked_until : null);
            return;
          }
          if (error.status === 403 && error.code === "wrong_password") {
            const rawLeft = error.data ? error.data.attempts_left : null;
            const hasNumericLeft =
              typeof rawLeft === "number" && Number.isFinite(rawLeft) && rawLeft >= 0;
            const msg = !hasNumericLeft
              ? t("decisions.wrongPasswordGeneric")
              : rawLeft === 1
                ? t("signin.wrongPasswordOne")
                : t("signin.wrongPassword", { count: formatNumber(rawLeft) });
            if (passwordField) {
              passwordField.setError(msg);
            }
            if (passwordInput) {
              passwordInput.focus();
            }
            return;
          }
          if (error.status === 401 && error.code === "password_required") {
            if (passwordField) {
              passwordField.setError(t("decisions.errorPasswordRequired"));
            }
            if (passwordInput) {
              passwordInput.focus();
            }
            return;
          }
          if (error.status === 401) {
            dlg.close();
            return;
          }
        }
        errorTextEl.textContent = t("advisor.permission.passwordFailed");
        errorBannerEl.classList.remove("agm-hidden");
      }
    }

    form.addEventListener("submit", (event) => {
      event.preventDefault();
      handleSubmit();
    });
    bodyEl.appendChild(form);

    const dlg = dialog(title, bodyEl, [], {
      onClose: () => {
        closed = true;
        if (passwordInput) {
          passwordInput.value = "";
        }
        passwordInput = null;
        passwordField = null;
        clearLockTimer();
        if (activePasswordDialog === dlg) {
          activePasswordDialog = null;
        }
      },
    });

    cancelBtn = button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => {
        if (!submitting) {
          dlg.close();
        }
      },
    });
    submitBtn = button(submitLabel, {
      kind: "primary",
      iconName: "lock",
      onClick: () => handleSubmit(),
    });
    dlg.setActions([cancelBtn, submitBtn]);
    activePasswordDialog = dlg;
    dlg.open();
    window.queueMicrotask(() => {
      if (!closed && passwordInput && !passwordInput.disabled) {
        passwordInput.focus();
      }
    });
  }

  function openTurnPasswordStep(trimmed) {
    const mode = currentPermissionMode();
    openPasswordStep({
      title: t("advisor.permission.turnPasswordTitle"),
      body: t("advisor.permission.turnPasswordBody", { mode: permissionModeLabel(mode) }),
      submitLabel: t("advisor.permission.turnPasswordSubmit"),
      onSubmit: (password) => performSend(trimmed, password),
    });
  }

  function renderContextChip() {
    const ready = isPanelReady();
    const screenCtx = activeScreenContext();
    const target = routeDisplayTarget(screenCtx);
    if (!ready || !screenCtx.payload || !target) {
      contextRow.classList.add("agm-hidden");
      return;
    }

    contextRow.classList.remove("agm-hidden");
    contextChipBtn.replaceChildren();
    contextChipBtn.setAttribute("aria-pressed", attachContext ? "true" : "false");
    contextChipBtn.classList.toggle("agm-advisor-context-chip--off", !attachContext);
    contextChipBtn.title = attachContext
      ? t("advisor.contextToggleOn")
      : t("advisor.contextToggleOff");

    const labelSpan = document.createElement("span");
    labelSpan.className = "agm-advisor-context-chip-text agm-truncate";
    labelSpan.textContent = attachContext
      ? t("advisor.contextLabel", { target })
      : t("advisor.contextExcluded", { target });
    contextChipBtn.appendChild(labelSpan);
    contextChipBtn.appendChild(icon(attachContext ? "x" : "plus", { size: 16 }));
  }

  function updateCharCounterAndSendState() {
    const raw = advisorInput.value || "";
    const len = raw.length;
    const nearLimit = len >= ADVISOR_COUNTER_THRESHOLD;
    const overLimit = len > ADVISOR_MAX_MESSAGE_LENGTH;

    if (nearLimit) {
      charCounter.classList.remove("agm-hidden");
      charCounter.textContent = t("advisor.charCounter", {
        count: formatNumber(len),
        max: formatNumber(ADVISOR_MAX_MESSAGE_LENGTH),
      });
      charCounter.classList.toggle("agm-advisor-char-count--danger", overLimit || len === ADVISOR_MAX_MESSAGE_LENGTH);
      charCounter.classList.toggle(
        "agm-advisor-char-count--warning",
        !overLimit && len < ADVISOR_MAX_MESSAGE_LENGTH && len >= COUNTER_WARNING_THRESHOLD
      );
    } else {
      charCounter.classList.add("agm-hidden");
      charCounter.textContent = "";
    }

    const ready = isPanelReady();
    const busy = isTurnRunning();
    const canType = ready && !busy && !loadError;
    // An acting mode with no usable folder refuses every turn, so the composer does not offer to send one: the notice
    // above it says what is missing and offers the two fixes (ADR 0019 §3.2).
    const blocked = workspaceBlocked();

    advisorInput.disabled = !canType;
    sendBtn.disabled = !canType || blocked || !raw.trim() || overLimit;
  }

  function renderComposerStatus() {
    statusSlot.replaceChildren();
    renderWorkspaceNotice();
    const configured = Boolean(advisorState && advisorState.configured);
    const runningId = activeRunningTurnId();

    if (composerError) {
      const errRow = document.createElement("div");
      errRow.className = "agm-advisor-status-bar agm-advisor-status-bar--danger";
      errRow.setAttribute("role", "alert");
      errRow.appendChild(icon("alert-triangle", { size: 16 }));
      const txt = document.createElement("span");
      txt.textContent = composerError;
      errRow.appendChild(txt);
      statusSlot.appendChild(errRow);
    }

    if (runningId) {
      const runRow = document.createElement("div");
      runRow.className = "agm-advisor-status-bar";
      const info = document.createElement("div");
      info.className = "agm-advisor-status-info";
      info.appendChild(icon("info-circle", { size: 16 }));
      const label = document.createElement("span");
      const isLocal = Boolean(stream && stream.turnId === runningId);
      label.textContent = isLocal ? t("advisor.runningHere") : t("advisor.runningElsewhere");
      info.appendChild(label);

      const stopBtn = button(stopping ? t("advisor.stopping") : t("advisor.stopTurn"), {
        kind: "danger",
        iconName: "square",
        busy: stopping,
        className: "agm-advisor-stop-btn",
        onClick: () => {
          handleStopTurn(runningId);
        },
      });
      runRow.appendChild(info);
      runRow.appendChild(stopBtn);
      statusSlot.appendChild(runRow);
    } else if (advisorState && !configured) {
      const unconfRow = document.createElement("div");
      unconfRow.className = "agm-advisor-status-bar";
      unconfRow.appendChild(icon("info-circle", { size: 16 }));
      const reason = document.createElement("span");
      reason.textContent = t("advisor.unconfiguredReason");
      unconfRow.appendChild(reason);
      statusSlot.appendChild(unconfRow);
    } else if (isBackendUnsupported()) {
      const unsupportedRow = document.createElement("div");
      unsupportedRow.className = "agm-advisor-status-bar";
      unsupportedRow.appendChild(icon("info-circle", { size: 16 }));
      const reason = document.createElement("span");
      reason.textContent = t("advisor.unsupportedReason");
      unsupportedRow.appendChild(reason);
      statusSlot.appendChild(unsupportedRow);
    }

    statusSlot.classList.toggle("agm-hidden", statusSlot.childElementCount === 0);
  }

  function syncComposerState() {
    renderContextChip();
    renderComposerStatus();
    updateCharCounterAndSendState();
  }

  // --- Conversation menu -----------------------------------------------------
  function setMenuOpen(nextOpen, { restoreFocus = false } = {}) {
    const value = Boolean(nextOpen);
    if (menuOpen === value) {
      return;
    }
    menuOpen = value;
    menuBtn.setAttribute("aria-expanded", menuOpen ? "true" : "false");
    menuPopover.classList.toggle("agm-hidden", !menuOpen);
    if (menuOpen) {
      renamingId = null;
      renameError = null;
      renderConversationMenu();
      const firstFocusable = menuPopover.querySelector("button:not([disabled])");
      if (firstFocusable instanceof HTMLElement) {
        firstFocusable.focus();
      }
    } else {
      renamingId = null;
      renameError = null;
      if (restoreFocus) {
        menuBtn.focus();
      }
    }
  }

  // A re-render drops the menu's buttons, so the keyboard focus is put back on the same conversation's rename button.
  function focusRenameButton(conversationId) {
    const buttons = menuPopover.querySelectorAll("[data-rename-id]");
    for (const btn of buttons) {
      if (btn instanceof HTMLElement && btn.dataset.renameId === conversationId) {
        btn.focus();
        break;
      }
    }
  }

  function renderConversationMenu() {
    if (!menuOpen) {
      return;
    }
    menuPopover.replaceChildren();

    const headerRow = document.createElement("div");
    headerRow.className = "agm-advisor-menu-head";

    const newBtn = button(t("advisor.newConversation"), {
      kind: "secondary",
      iconName: "plus",
      busy: creatingConversation,
      disabled: !isPanelReady(),
      className: "agm-advisor-menu-new",
      onClick: () => {
        handleNewConversation();
      },
    });
    headerRow.appendChild(newBtn);
    menuPopover.appendChild(headerRow);

    if (conversations.length === 0) {
      const emptyNote = document.createElement("p");
      emptyNote.className = "agm-advisor-menu-empty";
      emptyNote.textContent = t("advisor.conversationsEmpty");
      menuPopover.appendChild(emptyNote);
      return;
    }

    const list = document.createElement("ul");
    list.className = "agm-advisor-conv-list";

    for (const conv of conversations) {
      const li = document.createElement("li");
      const isActive = Boolean(activeConversation && activeConversation.id === conv.id);
      li.className = `agm-advisor-conv-item${isActive ? " agm-advisor-conv-item--active" : ""}`;

      if (renamingId === conv.id) {
        const form = document.createElement("form");
        form.className = "agm-advisor-rename-form";
        form.addEventListener("submit", (event) => {
          event.preventDefault();
          handleRenameSubmit(conv.id, renameInput.value);
        });

        const renameInput = document.createElement("input");
        renameInput.type = "text";
        renameInput.className = "agm-input agm-advisor-rename-input";
        renameInput.maxLength = ADVISOR_MAX_TITLE_LENGTH;
        renameInput.value = renameDraft;
        renameInput.disabled = renameBusy;
        renameInput.setAttribute("aria-label", t("advisor.renameInputLabel"));
        renameInput.addEventListener("input", () => {
          renameDraft = renameInput.value;
          if (renameError) {
            renameError = null;
            const errEl = form.querySelector(".agm-advisor-rename-error");
            if (errEl) {
              errEl.remove();
            }
          }
        });
        renameInput.addEventListener("keydown", (event) => {
          if (event.key === "Escape") {
            event.preventDefault();
            event.stopPropagation();
            renamingId = null;
            renameError = null;
            renderConversationMenu();
            focusRenameButton(conv.id);
          }
        });

        const row = document.createElement("div");
        row.className = "agm-advisor-rename-row";
        row.appendChild(renameInput);

        const saveBtn = button(t("advisor.renameSave"), {
          kind: "ghost",
          type: "submit",
          iconName: "check",
          iconOnly: true,
          busy: renameBusy,
          ariaLabel: t("advisor.renameSave"),
          title: t("advisor.renameSave"),
        });
        const cancelBtn = button(t("advisor.renameCancel"), {
          kind: "ghost",
          iconName: "x",
          iconOnly: true,
          disabled: renameBusy,
          ariaLabel: t("advisor.renameCancel"),
          title: t("advisor.renameCancel"),
          onClick: () => {
            renamingId = null;
            renameError = null;
            renderConversationMenu();
            focusRenameButton(conv.id);
          },
        });
        row.appendChild(saveBtn);
        row.appendChild(cancelBtn);
        form.appendChild(row);

        if (renameError) {
          const err = document.createElement("div");
          err.className = "agm-advisor-rename-error";
          err.setAttribute("role", "alert");
          err.textContent = renameError;
          form.appendChild(err);
        }

        li.appendChild(form);
        list.appendChild(li);

        window.setTimeout(() => {
          if (!destroyed && renamingId === conv.id) {
            renameInput.focus();
            renameInput.select();
          }
        }, 0);
        continue;
      }

      const selectBtn = document.createElement("button");
      selectBtn.type = "button";
      selectBtn.className = "agm-advisor-conv-select";
      selectBtn.dataset.convSelect = conv.id;
      if (isActive) {
        selectBtn.setAttribute("aria-current", "true");
      }
      selectBtn.addEventListener("click", () => {
        setMenuOpen(false);
        selectConversation(conv.id, { focusInput: true });
      });

      const titleSpan = document.createElement("span");
      titleSpan.className = "agm-advisor-conv-title agm-truncate";
      const shownTitle = displayConversationTitle(conv.title);
      titleSpan.textContent = shownTitle;
      titleSpan.title = shownTitle;

      const metaSpan = document.createElement("span");
      metaSpan.className = "agm-advisor-conv-time";
      const ts = conv.updatedAt || conv.createdAt;
      metaSpan.textContent = ts ? formatRelativeTime(ts) : "";
      if (ts) {
        metaSpan.title = formatDateTime(ts);
      }

      selectBtn.appendChild(titleSpan);
      selectBtn.appendChild(metaSpan);

      const itemActions = document.createElement("div");
      itemActions.className = "agm-advisor-conv-actions";

      const renameBtn = button(t("advisor.renameConversation"), {
        kind: "ghost",
        iconName: "edit",
        iconOnly: true,
        ariaLabel: t("advisor.renameConversation"),
        title: t("advisor.renameConversation"),
        className: "agm-advisor-conv-action-btn",
        onClick: (event) => {
          event.stopPropagation();
          renamingId = conv.id;
          renameDraft = displayConversationTitle(conv.title);
          renameError = null;
          renderConversationMenu();
        },
      });
      renameBtn.dataset.renameId = conv.id;

      const deleteBtn = button(t("advisor.deleteConversation"), {
        kind: "ghost",
        iconName: "trash",
        iconOnly: true,
        ariaLabel: t("advisor.deleteConversation"),
        title: t("advisor.deleteConversation"),
        className: "agm-advisor-conv-action-btn agm-advisor-conv-delete-btn",
        onClick: (event) => {
          event.stopPropagation();
          setMenuOpen(false);
          openDeleteConfirmDialog(conv);
        },
      });

      itemActions.appendChild(renameBtn);
      itemActions.appendChild(deleteBtn);

      li.appendChild(selectBtn);
      li.appendChild(itemActions);
      list.appendChild(li);
    }

    menuPopover.appendChild(list);
  }

  function handleMenuKeyDown(event) {
    if (!menuOpen) {
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      setMenuOpen(false, { restoreFocus: true });
      return;
    }
    if (renamingId) {
      return;
    }
    if (event.key === "ArrowDown" || event.key === "ArrowUp" || event.key === "Home" || event.key === "End") {
      const items = Array.from(
        menuPopover.querySelectorAll(".agm-advisor-menu-new, .agm-advisor-conv-select")
      ).filter((el) => el instanceof HTMLElement && !el.disabled);
      if (items.length === 0) {
        return;
      }
      const currentIdx = items.indexOf(document.activeElement);
      let nextIdx = 0;
      if (event.key === "Home") {
        nextIdx = 0;
      } else if (event.key === "End") {
        nextIdx = items.length - 1;
      } else if (event.key === "ArrowDown") {
        nextIdx = currentIdx === -1 ? 0 : (currentIdx + 1) % items.length;
      } else {
        nextIdx = currentIdx <= 0 ? items.length - 1 : currentIdx - 1;
      }
      event.preventDefault();
      items[nextIdx].focus();
    }
  }

  menuPopover.addEventListener("keydown", handleMenuKeyDown);

  function onDocumentClick(event) {
    if (!menuOpen) {
      return;
    }
    const target = event.target;
    if (target instanceof Node && !menuPopover.contains(target) && !menuBtn.contains(target)) {
      setMenuOpen(false);
    }
  }

  document.addEventListener("click", onDocumentClick);

  // --- Turn DOM builders -----------------------------------------------------
  function renderToolChips(toolsEl, toolCalls) {
    toolsEl.replaceChildren();
    if (!Array.isArray(toolCalls) || toolCalls.length === 0) {
      toolsEl.classList.add("agm-hidden");
      return;
    }
    toolsEl.classList.remove("agm-hidden");
    for (const call of toolCalls) {
      const chip = document.createElement("li");
      chip.className = "agm-advisor-tool-chip";
      chip.textContent = formatToolChipLabel(call.name);
      chip.title = call.name;
      toolsEl.appendChild(chip);
    }
  }

  function appendTurnErrorBlock(errorEl, primaryText, serverDetailText, toneClass, useAlertRole) {
    const primary = document.createElement("div");
    primary.className = "agm-advisor-turn-error-text";
    primary.textContent = primaryText;
    errorEl.appendChild(primary);
    if (serverDetailText && serverDetailText !== primaryText) {
      errorEl.appendChild(apiDetailLine(serverDetailText));
    }
    errorEl.className = `agm-advisor-turn-error ${toneClass}`;
    if (useAlertRole) {
      errorEl.setAttribute("role", "alert");
    }
  }

  function renderTurnStatusAndError(statusEl, errorEl, turn, reconnecting = false) {
    statusEl.replaceChildren();
    errorEl.replaceChildren();
    errorEl.className = "agm-advisor-turn-error agm-hidden";
    errorEl.removeAttribute("role");

    const status = String(turn.status || "OK").toUpperCase();
    const codeKey = turnErrorCodeKey(turn.errorCode);
    const localizedCodeMsg = codeKey && hasTranslation(codeKey) ? t(codeKey) : null;

    if (status === "RUNNING") {
      if (reconnecting) {
        statusEl.appendChild(
          badge(t("advisor.streamReconnecting"), { tone: "warning", icon: "refresh" })
        );
      } else {
        statusEl.appendChild(
          badge(t("advisor.statusRunning"), { tone: "accent", icon: "refresh" })
        );
      }
    } else if (status === "FAILED") {
      statusEl.appendChild(
        badge(t("advisor.statusFailed"), { tone: "danger", icon: "alert-triangle" })
      );
      const primary =
        turn.clientError || localizedCodeMsg || t("advisor.errorFailedDefault");
      const detail = turn.clientError ? "" : turn.error || "";
      appendTurnErrorBlock(errorEl, primary, detail, "agm-advisor-turn-error--danger", true);
    } else if (status === "TIMEOUT") {
      statusEl.appendChild(
        badge(t("advisor.statusTimeout"), { tone: "warning", icon: "alert-circle" })
      );
      const primary = localizedCodeMsg || t("advisor.errorTimeoutDefault");
      appendTurnErrorBlock(errorEl, primary, turn.error || "", "agm-advisor-turn-error--warning", true);
    } else if (status === "STOPPED") {
      statusEl.appendChild(
        badge(t("advisor.statusStopped"), { tone: "neutral", icon: "info-circle" })
      );
      if (localizedCodeMsg || turn.error) {
        const primary = localizedCodeMsg || t("advisor.errorStoppedDefault");
        appendTurnErrorBlock(
          errorEl,
          primary,
          turn.error || "",
          "agm-advisor-turn-error--neutral",
          false
        );
      }
    }

    statusEl.classList.toggle("agm-hidden", statusEl.childElementCount === 0);
  }

  function buildTurnNode(turn) {
    const group = document.createElement("article");
    group.className = "agm-advisor-turn";
    if (turn.turnId) {
      group.dataset.turnId = turn.turnId;
    }

    // Owner's message
    const userMsg = document.createElement("div");
    userMsg.className = "agm-advisor-msg agm-advisor-msg--user";

    const userMeta = document.createElement("div");
    userMeta.className = "agm-advisor-msg-meta";
    const userRole = document.createElement("span");
    userRole.className = "agm-advisor-msg-role";
    userRole.textContent = t("advisor.roleOwner");
    userMeta.appendChild(userRole);
    if (turn.createdAt) {
      const userTime = document.createElement("span");
      userTime.className = "agm-advisor-msg-time";
      userTime.textContent = formatRelativeTime(turn.createdAt);
      userTime.title = formatDateTime(turn.createdAt);
      userMeta.appendChild(userTime);
    }

    // A continuation turn is the turn an allowed card started (ADR 0020 §3): the panel says so, so the owner reads
    // the turn as the action they approved rather than as a new question.
    if (turn.continuationOf) {
      const continuationBadge = badge(t("advisor.continuationBadge"), {
        tone: "success",
        icon: "check",
        className: "agm-advisor-continuation-badge",
      });
      continuationBadge.title = t("advisor.continuationHint", { request: turn.continuationOf });
      userMeta.appendChild(continuationBadge);
    }

    const userText = document.createElement("div");
    userText.className = "agm-advisor-user-text";
    userText.textContent = turn.question;

    userMsg.appendChild(userMeta);
    userMsg.appendChild(userText);
    group.appendChild(userMsg);

    // Advisor's answer
    const assistantMsg = document.createElement("div");
    assistantMsg.className = "agm-advisor-msg agm-advisor-msg--assistant";

    const assistantMeta = document.createElement("div");
    assistantMeta.className = "agm-advisor-msg-meta";
    const assistantRole = document.createElement("span");
    assistantRole.className = "agm-advisor-msg-role";
    assistantRole.textContent = t("advisor.roleAdvisor");
    assistantMeta.appendChild(assistantRole);

    const statusEl = document.createElement("div");
    statusEl.className = "agm-advisor-turn-status agm-hidden";
    assistantMeta.appendChild(statusEl);
    assistantMsg.appendChild(assistantMeta);

    const typingEl = document.createElement("div");
    typingEl.className = "agm-advisor-typing";
    const dots = document.createElement("span");
    dots.className = "agm-advisor-typing-dots";
    dots.setAttribute("aria-hidden", "true");
    for (let i = 0; i < 3; i += 1) {
      const dot = document.createElement("span");
      dot.className = "agm-advisor-typing-dot";
      dots.appendChild(dot);
    }
    const typingLabel = document.createElement("span");
    typingLabel.textContent = t("advisor.thinking");
    typingEl.appendChild(dots);
    typingEl.appendChild(typingLabel);

    const answerEl = document.createElement("div");
    answerEl.className = "agm-advisor-answer";

    const isRunning = String(turn.status || "").toUpperCase() === "RUNNING";
    const hasAnswer = Boolean(turn.answer && turn.answer.length > 0);
    typingEl.classList.toggle("agm-hidden", !isRunning || hasAnswer);
    if (hasAnswer) {
      answerEl.appendChild(renderMarkdown(turn.answer));
    }

    const errorEl = document.createElement("div");
    errorEl.className = "agm-advisor-turn-error agm-hidden";

    const toolsEl = document.createElement("ul");
    toolsEl.className = "agm-advisor-tools agm-hidden";
    toolsEl.setAttribute("aria-label", t("advisor.toolsUsedLabel"));

    renderToolChips(toolsEl, turn.toolCalls);
    renderTurnStatusAndError(
      statusEl,
      errorEl,
      turn,
      Boolean(stream && stream.turnId === turn.turnId && stream.reconnecting)
    );

    assistantMsg.appendChild(typingEl);
    assistantMsg.appendChild(answerEl);
    assistantMsg.appendChild(errorEl);
    assistantMsg.appendChild(toolsEl);
    group.appendChild(assistantMsg);

    // The permission cards of this turn, at the point of the turn they belong to (ADR 0019 §3.3).
    const permissionsEl = document.createElement("div");
    permissionsEl.className = "agm-advisor-permissions agm-hidden";
    permissionsEl.setAttribute("aria-label", t("advisor.permission.cardsLabel"));
    group.appendChild(permissionsEl);

    if (turn.turnId) {
      turnDomMap.set(turn.turnId, {
        answerEl,
        typingEl,
        toolsEl,
        statusEl,
        errorEl,
        permissionsEl,
      });
      renderTurnPermissionCards(turn.turnId);
    }

    return group;
  }

  function updateTurnDom(turn, { reconnecting = false } = {}) {
    if (!turn || !turn.turnId) {
      return;
    }
    const refs = turnDomMap.get(turn.turnId);
    if (!refs) {
      renderBody();
      return;
    }
    const isRunning = String(turn.status || "").toUpperCase() === "RUNNING";
    const hasAnswer = Boolean(turn.answer && turn.answer.length > 0);
    refs.typingEl.classList.toggle("agm-hidden", !isRunning || hasAnswer);
    if (hasAnswer) {
      refs.answerEl.replaceChildren(renderMarkdown(turn.answer));
    } else {
      refs.answerEl.replaceChildren();
    }
    renderToolChips(refs.toolsEl, turn.toolCalls);
    renderTurnStatusAndError(refs.statusEl, refs.errorEl, turn, reconnecting);
    handleContentAppended();
  }

  function scheduleStreamingTurnRender(turn) {
    if (mdRafId !== null) {
      return;
    }
    mdRafId = window.requestAnimationFrame(() => {
      mdRafId = null;
      if (destroyed) {
        return;
      }
      updateTurnDom(turn, {
        reconnecting: Boolean(stream && stream.turnId === turn.turnId && stream.reconnecting),
      });
    });
  }

  // --- Proposal cards rendering & actions ------------------------------------
  function openProposalConfirmDialog(proposal) {
    if (!proposal || !isProposalActionable(proposal)) {
      return;
    }
    if (activeDecisionDialog) {
      activeDecisionDialog.close();
      activeDecisionDialog = null;
    }
    activeDecisionDialog = openDecisionDialog({
      family: proposal.family,
      payload: proposal.payload || {},
      proposalId: proposal.proposalId,
      onCommitted: async (response) => {
        if (!destroyed) {
          if (proposal.family === DECISION_FAMILIES.DELIVERY_START) {
            const deliveryJobId = extractDecisionDeliveryJobId(response);
            if (deliveryJobId) {
              confirmedDeliveryJobIds.set(proposal.proposalId, deliveryJobId);
            }
          }
          await refreshProposals();
          onDecisionCommitted(proposal.family);
        }
      },
      onClose: () => {
        activeDecisionDialog = null;
      },
    });
  }

  async function handleDismissProposal(proposalId) {
    if (!proposalId || dismissingProposalIds.has(proposalId)) {
      return;
    }
    dismissingProposalIds.add(proposalId);
    renderProposalsSection();
    try {
      await dismissAdvisorProposal(proposalId);
      if (destroyed) {
        return;
      }
      proposals = proposals.map((item) =>
        item.proposalId === proposalId ? { ...item, status: "dismissed" } : item
      );
      toast(t("decisions.proposalDismissedToast"), { tone: "info" });
      renderProposalsSection();
      refreshProposals();
    } catch (error) {
      if (destroyed) {
        return;
      }
      if (!(error instanceof ApiError && error.status === 401)) {
        toast(t("decisions.proposalDismissFailed"), { tone: "danger" });
      }
    } finally {
      dismissingProposalIds.delete(proposalId);
      if (!destroyed) {
        renderProposalsSection();
      }
    }
  }

  function buildProposalCard(proposal) {
    const actionable = isProposalActionable(proposal);
    const previewClass = proposal.preview
      ? normalizeOperationClass(proposal.preview.operationClass, proposal.preview.critical)
      : OPERATION_CLASSES.ROUTINE;
    const isCritical = previewClass !== OPERATION_CLASSES.ROUTINE;
    const cardEl = document.createElement("article");
    cardEl.className = actionable
      ? "agm-proposal-card"
      : "agm-proposal-card agm-proposal-card--inactive";
    cardEl.dataset.proposalId = proposal.proposalId;

    const headRow = document.createElement("div");
    headRow.className = "agm-proposal-head";

    const titleEl = document.createElement("h3");
    titleEl.className = "agm-proposal-title";
    titleEl.textContent = localizedProposalTitle(proposal);
    headRow.appendChild(titleEl);

    const badges = document.createElement("div");
    badges.className = "agm-inline-badges";
    if (previewClass === OPERATION_CLASSES.OFFMACHINE) {
      badges.appendChild(
        badge(t(operationClassLabelKey(OPERATION_CLASSES.OFFMACHINE)), {
          tone: "danger",
          icon: "globe",
        })
      );
    } else if (isCritical) {
      badges.appendChild(badge(t("decisions.criticalBadge"), { tone: "danger", icon: "lock" }));
    }
    const stateBadge = proposalStateBadge(proposal);
    if (stateBadge) {
      badges.appendChild(stateBadge);
    }
    if (badges.childElementCount > 0) {
      headRow.appendChild(badges);
    }
    cardEl.appendChild(headRow);

    if (proposal.status === "pending" && proposal.stale) {
      const staleNote = document.createElement("p");
      staleNote.className = "agm-proposal-state-note";
      staleNote.textContent = t("decisions.proposalStaleNote");
      cardEl.appendChild(staleNote);
    }

    if (proposal.rationale) {
      const rationaleWrap = document.createElement("div");
      rationaleWrap.className = "agm-proposal-rationale";
      rationaleWrap.appendChild(renderMarkdown(proposal.rationale));
      cardEl.appendChild(rationaleWrap);
    }

    const previewWarnings =
      proposal.preview && Array.isArray(proposal.preview.warnings)
        ? proposal.preview.warnings
        : [];
    if (previewWarnings.length > 0) {
      const warnBox = document.createElement("div");
      warnBox.className = "agm-banner agm-banner--warning agm-proposal-warnings";
      warnBox.setAttribute("role", "status");
      warnBox.appendChild(icon("alert-triangle", { size: 16 }));
      const warnContent = document.createElement("div");
      warnContent.className = "agm-banner-content";
      for (const warningText of previewWarnings) {
        const line = document.createElement("div");
        line.textContent = warningText;
        warnContent.appendChild(line);
      }
      warnBox.appendChild(warnContent);
      cardEl.appendChild(warnBox);
    }

    const previewItems =
      proposal.preview && Array.isArray(proposal.preview.items) ? proposal.preview.items : [];
    if (previewItems.length > 0) {
      const shownItems = previewItems.slice(0, PROPOSAL_PREVIEW_LIMIT);
      const list = document.createElement("ul");
      list.className = "agm-proposal-items";
      for (const item of shownItems) {
        const li = document.createElement("li");
        li.className = "agm-proposal-item";
        const main = document.createElement("div");
        main.className = "agm-proposal-item-main";
        const lbl = document.createElement("span");
        lbl.className = "agm-proposal-item-label";
        lbl.textContent = item.label || item.id || t("common.unknown");
        main.appendChild(lbl);
        if (item.detail) {
          const det = document.createElement("span");
          det.className = "agm-proposal-item-detail agm-mono";
          det.textContent = item.detail;
          main.appendChild(det);
        }
        li.appendChild(main);
        if (item.before !== null || item.after !== null) {
          const diff = document.createElement("span");
          diff.className = "agm-decision-diff";
          if (item.before !== null) {
            const b = document.createElement("span");
            b.className = "agm-decision-diff-before";
            b.textContent = item.before;
            diff.appendChild(b);
          }
          if (item.after !== null) {
            const arrow = document.createElement("span");
            arrow.className = "agm-decision-diff-arrow";
            arrow.setAttribute("aria-hidden", "true");
            arrow.textContent = "→";
            diff.appendChild(arrow);
            const a = document.createElement("span");
            a.className = "agm-decision-diff-after";
            a.textContent = item.after;
            diff.appendChild(a);
          }
          li.appendChild(diff);
        }
        list.appendChild(li);
      }
      cardEl.appendChild(list);

      if (previewItems.length > PROPOSAL_PREVIEW_LIMIT) {
        const moreEl = document.createElement("div");
        moreEl.className = "agm-proposal-more";
        moreEl.textContent = t("decisions.proposalMoreItems", {
          count: formatNumber(previewItems.length - PROPOSAL_PREVIEW_LIMIT),
        });
        cardEl.appendChild(moreEl);
      }
    }

    if (proposal.expiresAt) {
      const meta = document.createElement("div");
      meta.className = "agm-proposal-meta";
      const formattedTime = formatDateTime(proposal.expiresAt);
      meta.textContent =
        proposal.status === "expired"
          ? t("decisions.proposalExpiredAt", { time: formattedTime })
          : t("decisions.proposalExpiresAt", { time: formattedTime });
      cardEl.appendChild(meta);
    }

    if (confirmedDeliveryJobIds.has(proposal.proposalId)) {
      const deliveryJobId = confirmedDeliveryJobIds.get(proposal.proposalId);
      const jobLinkRow = document.createElement("div");
      jobLinkRow.className = "agm-proposal-job-link";
      const jobLink = document.createElement("a");
      jobLink.className = "agm-table-link";
      jobLink.textContent = `${t("decisions.openDeliveryJob")}: `;
      const jobCode = document.createElement("code");
      jobCode.className = "agm-mono";
      jobCode.textContent = deliveryJobId;
      jobLink.appendChild(jobCode);
      bindRouteLink(jobLink, `/ui/jobs/${encodeURIComponent(deliveryJobId)}`);
      jobLinkRow.appendChild(jobLink);
      cardEl.appendChild(jobLinkRow);
    }

    if (actionable) {
      const isDismissing = dismissingProposalIds.has(proposal.proposalId);
      const actionsRow = document.createElement("div");
      actionsRow.className = "agm-proposal-actions";
      actionsRow.appendChild(
        button(t("decisions.proposalConfirm"), {
          kind: "primary",
          iconName: isCritical ? "lock" : "check",
          disabled: isDismissing,
          onClick: () => openProposalConfirmDialog(proposal),
        })
      );
      actionsRow.appendChild(
        button(t("decisions.proposalDismiss"), {
          kind: "secondary",
          iconName: "x",
          busy: isDismissing,
          onClick: () => handleDismissProposal(proposal.proposalId),
        })
      );
      cardEl.appendChild(actionsRow);
    }

    return cardEl;
  }

  function renderProposalsSection() {
    proposalsSectionEl.replaceChildren();
    if (!isPanelReady() || !activeConversation || proposals.length === 0) {
      proposalsSectionEl.classList.add("agm-hidden");
      return;
    }
    proposalsSectionEl.classList.remove("agm-hidden");
    const heading = document.createElement("h3");
    heading.className = "agm-advisor-proposals-heading";
    heading.textContent = t("decisions.proposalsHeading");
    proposalsSectionEl.appendChild(heading);

    const list = document.createElement("div");
    list.className = "agm-advisor-proposals-list";
    for (const proposal of proposals) {
      list.appendChild(buildProposalCard(proposal));
    }
    proposalsSectionEl.appendChild(list);
  }

  async function refreshProposals({ scrollIfAdded = false } = {}) {
    if (destroyed || !isPanelReady() || !activeConversation || !activeConversation.id) {
      proposals = [];
      renderProposalsSection();
      return;
    }
    const targetConvId = activeConversation.id;
    const token = ++proposalsRequestToken;
    try {
      const doc = await getAdvisorProposals(targetConvId);
      if (
        destroyed ||
        token !== proposalsRequestToken ||
        !activeConversation ||
        activeConversation.id !== targetConvId
      ) {
        return;
      }
      const prevCount = proposals.length;
      proposals = mapAdvisorProposalsDocument(doc).proposals;
      const hadContainer = messagesEl.contains(proposalsSectionEl);
      if (hadContainer) {
        renderProposalsSection();
        if (scrollIfAdded && proposals.length > prevCount) {
          handleContentAppended();
        }
      } else if (proposals.length > 0) {
        renderBody();
      }
    } catch {
      // Quietly ignore transient proposal fetch failures so chat stays usable.
    }
  }

  async function pollProposals() {
    if (
      destroyed ||
      proposalsPollInFlight ||
      !panelOpen ||
      !isPanelReady() ||
      !activeConversation ||
      !activeConversation.id
    ) {
      return;
    }
    proposalsPollInFlight = true;
    try {
      await refreshProposals();
    } finally {
      proposalsPollInFlight = false;
    }
  }

  // --- Body state rendering --------------------------------------------------
  function renderAdvisorUnavailableState({ title, body }) {
    const box = document.createElement("div");
    box.className = "agm-advisor-empty";

    const headRow = document.createElement("div");
    headRow.className = "agm-advisor-empty-head";
    headRow.appendChild(icon("info-circle", { size: 16 }));
    const titleSpan = document.createElement("span");
    titleSpan.textContent = title;
    headRow.appendChild(titleSpan);

    const desc = document.createElement("p");
    desc.textContent = body;

    const command = ADVISOR_DEFAULT_COMMAND;
    const cmdLine = document.createElement("div");
    cmdLine.className = "agm-command-line agm-advisor-command-line";
    const cmdCode = document.createElement("code");
    cmdCode.className = "agm-mono agm-command-code";
    cmdCode.textContent = command;
    const copyBtn = button(t("advisor.copyCommand"), {
      kind: "secondary",
      iconName: "copy",
      iconOnly: true,
      ariaLabel: t("advisor.copyCommand"),
      title: t("advisor.copyCommand"),
      onClick: () => copyCommandText(command),
    });
    cmdLine.appendChild(cmdCode);
    cmdLine.appendChild(copyBtn);

    box.appendChild(headRow);
    box.appendChild(desc);
    box.appendChild(cmdLine);

    // Without an advisor the text above says it all; the server's own sentence adds something only about a chosen one.
    if (advisorState && advisorState.configured && advisorState.hint && advisorState.hint !== command) {
      const hintLine = document.createElement("p");
      hintLine.className = "agm-api-detail";
      hintLine.textContent = advisorState.hint;
      box.appendChild(hintLine);
    }

    const actions = document.createElement("div");
    actions.className = "agm-advisor-unconfigured-actions";
    actions.appendChild(
      button(t("advisor.openSettings"), {
        kind: "primary",
        iconName: "settings",
        onClick: () => navigate("/ui/settings"),
      })
    );
    actions.appendChild(
      button(t("common.refresh"), {
        kind: "secondary",
        iconName: "refresh",
        onClick: () => loadInitial(),
      })
    );
    box.appendChild(actions);

    return box;
  }

  function renderEmptyConversationState() {
    const box = document.createElement("div");
    box.className = "agm-advisor-empty";

    const headRow = document.createElement("div");
    headRow.className = "agm-advisor-empty-head";
    headRow.appendChild(icon("message-circle", { size: 16 }));
    const titleSpan = document.createElement("span");
    titleSpan.textContent = t("advisor.emptyTitle");
    headRow.appendChild(titleSpan);

    const desc = document.createElement("p");
    desc.textContent = t("advisor.emptyBody");

    const suggestions = document.createElement("div");
    suggestions.className = "agm-advisor-suggestions";
    suggestions.setAttribute("role", "group");
    suggestions.setAttribute("aria-label", t("advisor.suggestionsLabel"));

    for (const key of SUGGESTION_KEYS) {
      const promptText = t(key);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "agm-advisor-suggestion-btn";
      btn.textContent = promptText;
      btn.addEventListener("click", () => {
        if (advisorInput.disabled) {
          return;
        }
        advisorInput.value = promptText;
        composerError = null;
        syncComposerState();
        advisorInput.focus();
      });
      suggestions.appendChild(btn);
    }

    box.appendChild(headRow);
    box.appendChild(desc);
    box.appendChild(suggestions);
    return box;
  }

  function renderBody({ forceBottom = false } = {}) {
    turnDomMap.clear();
    messagesEl.replaceChildren();

    if (loadError) {
      messagesEl.classList.add("agm-advisor-body--centered");
      messagesEl.appendChild(
        errorBanner(t("advisor.loadErrorTitle"), t("advisor.loadErrorBody"), () => loadInitial())
      );
      setUnreadPillVisible(false);
      return;
    }

    if (!advisorState) {
      messagesEl.classList.add("agm-advisor-body--centered");
      const loading = document.createElement("p");
      loading.className = "agm-advisor-loading";
      loading.textContent = t("advisor.loading");
      messagesEl.appendChild(loading);
      setUnreadPillVisible(false);
      return;
    }

    if (!advisorState.configured) {
      messagesEl.classList.add("agm-advisor-body--centered");
      messagesEl.appendChild(
        renderAdvisorUnavailableState({
          title: t("advisor.unconfiguredTitle"),
          body: t("advisor.unconfiguredBody"),
        })
      );
      setUnreadPillVisible(false);
      return;
    }

    if (!advisorState.panelSupported) {
      messagesEl.classList.add("agm-advisor-body--centered");
      messagesEl.appendChild(
        renderAdvisorUnavailableState({
          title: t("advisor.unsupportedTitle"),
          body: t("advisor.unsupportedBody"),
        })
      );
      setUnreadPillVisible(false);
      return;
    }

    if (loadingConversation) {
      messagesEl.classList.add("agm-advisor-body--centered");
      const loading = document.createElement("p");
      loading.className = "agm-advisor-loading";
      loading.textContent = t("app.loading");
      messagesEl.appendChild(loading);
      setUnreadPillVisible(false);
      return;
    }

    if (conversationError) {
      messagesEl.classList.add("agm-advisor-body--centered");
      messagesEl.appendChild(
        errorBanner(t("advisor.conversationLoadError"), conversationError, () => {
          if (activeConversation && activeConversation.id) {
            selectConversation(activeConversation.id);
          } else {
            loadInitial();
          }
        })
      );
      setUnreadPillVisible(false);
      return;
    }

    const turns = activeConversation && Array.isArray(activeConversation.turns)
      ? activeConversation.turns
      : [];

    if (turns.length === 0) {
      if (proposals.length > 0) {
        messagesEl.classList.remove("agm-advisor-body--centered");
        messagesEl.appendChild(renderEmptyConversationState());
        messagesEl.appendChild(proposalsSectionEl);
        renderProposalsSection();
      } else {
        messagesEl.classList.add("agm-advisor-body--centered");
        messagesEl.appendChild(renderEmptyConversationState());
      }
      setUnreadPillVisible(false);
      return;
    }

    messagesEl.classList.remove("agm-advisor-body--centered");
    const listWrap = document.createElement("div");
    listWrap.className = "agm-advisor-turns";
    for (const turn of turns) {
      listWrap.appendChild(buildTurnNode(turn));
    }
    messagesEl.appendChild(listWrap);
    messagesEl.appendChild(proposalsSectionEl);
    renderProposalsSection();

    if (forceBottom || isAtBottom) {
      scrollToBottom();
    }
  }

  // --- Actions: load, select, create, rename, delete -------------------------
  async function refreshConversationsList() {
    try {
      const doc = await getAdvisorConversations();
      if (destroyed) {
        return;
      }
      conversations = mapAdvisorConversations(doc).conversations;
      renderConversationMenu();
    } catch {
      // Keep last known conversation list.
    }
  }

  async function selectConversation(conversationId, { focusInput = false, attachRunning = true } = {}) {
    if (!conversationId) {
      activeConversation = null;
      proposals = [];
      writeStoredConversationId(null);
      conversationError = null;
      loadingConversation = false;
      renderBody();
      renderConversationMenu();
      return;
    }

    const token = ++loadRequestToken;
    loadingConversation = true;
    conversationError = null;
    proposals = [];
    renderBody();

    try {
      const doc = await getAdvisorConversation(conversationId);
      if (destroyed || token !== loadRequestToken) {
        return;
      }
      const mapped = mapAdvisorConversation(doc);
      if (!mapped) {
        activeConversation = null;
        writeStoredConversationId(null);
      } else {
        activeConversation = mapped;
        writeStoredConversationId(mapped.id);
      }
      loadingConversation = false;
      isAtBottom = true;
      renderBody({ forceBottom: true });
      renderConversationMenu();
      refreshProposals({ scrollIfAdded: true });
      refreshPermissions();

      // If this conversation holds the server's currently running turn, attach to its stream.
      if (
        attachRunning &&
        activeConversation &&
        advisorState &&
        advisorState.runningTurn
      ) {
        const match = activeConversation.turns.find(
          (turn) => turn.turnId === advisorState.runningTurn
        );
        if (match) {
          startTurnStream(activeConversation.id, match.turnId, 0);
        }
      }

      if (focusInput && !advisorInput.disabled) {
        advisorInput.focus();
      }
    } catch (error) {
      if (destroyed || token !== loadRequestToken) {
        return;
      }
      loadingConversation = false;
      if (error instanceof ApiError && error.status === 404) {
        writeStoredConversationId(null);
        conversations = conversations.filter((c) => c.id !== conversationId);
        if (conversations.length > 0) {
          await selectConversation(conversations[0].id);
          return;
        }
        activeConversation = null;
        conversationError = null;
        renderBody();
        renderConversationMenu();
        return;
      }
      conversationError = error && error.message ? error.message : t("advisor.loadErrorBody");
      renderBody();
    }
  }

  async function handleNewConversation() {
    if (creatingConversation || !isPanelReady()) {
      return;
    }
    creatingConversation = true;
    renderConversationMenu();
    try {
      const doc = await createAdvisorConversation();
      if (destroyed) {
        return;
      }
      const created = mapAdvisorConversationSummary(doc);
      if (created) {
        conversations = [created, ...conversations.filter((c) => c.id !== created.id)];
        activeConversation = { ...created, turns: [] };
        proposals = [];
        writeStoredConversationId(created.id);
        conversationError = null;
        composerError = null;
        setMenuOpen(false);
        renderBody({ forceBottom: true });
        syncComposerState();
        if (!advisorInput.disabled) {
          advisorInput.focus();
        }
      }
    } catch (error) {
      if (destroyed) {
        return;
      }
      if (error instanceof ApiError && error.status === 409) {
        if (error.code === "advisor_backend_unsupported") {
          setMenuOpen(false);
          applyUnsupportedBackendFromError(error);
          return;
        }
        if (error.code === "no_advisor") {
          setMenuOpen(false);
          composerError = t("advisor.errorNoAdvisor");
          syncComposerState();
          pollState();
          return;
        }
      }
      if (!(error instanceof ApiError && error.status === 401)) {
        toast(t("advisor.createFailed"), { tone: "danger" });
      }
    } finally {
      creatingConversation = false;
      if (!destroyed) {
        renderConversationMenu();
      }
    }
  }

  async function handleRenameSubmit(conversationId, rawTitle) {
    const trimmed = String(rawTitle || "").trim();
    if (!trimmed) {
      renameError = t("advisor.renameEmptyError");
      renderConversationMenu();
      return;
    }
    const bounded = trimmed.slice(0, ADVISOR_MAX_TITLE_LENGTH);
    renameBusy = true;
    renameError = null;
    renderConversationMenu();
    let renamed = false;
    try {
      const doc = await renameAdvisorConversation(conversationId, bounded);
      if (destroyed) {
        return;
      }
      const updated = mapAdvisorConversationSummary(doc);
      const nextTitle = updated ? updated.title : bounded;
      conversations = conversations.map((c) =>
        c.id === conversationId
          ? {
              ...c,
              title: nextTitle,
              updatedAt: updated && updated.updatedAt ? updated.updatedAt : c.updatedAt,
            }
          : c
      );
      if (activeConversation && activeConversation.id === conversationId) {
        activeConversation.title = nextTitle;
      }
      renamingId = null;
      renameError = null;
      renamed = true;
    } catch {
      renameError = t("advisor.renameFailed");
    } finally {
      renameBusy = false;
      if (!destroyed) {
        renderConversationMenu();
        if (renamed) {
          focusRenameButton(conversationId);
        }
      }
    }
  }

  function openDeleteConfirmDialog(conv) {
    if (activeDeleteDialog) {
      activeDeleteDialog.close();
      activeDeleteDialog = null;
    }
    const titleText = displayConversationTitle(conv.title);
    let busy = false;

    const cancelBtn = button(t("common.cancel"), {
      kind: "secondary",
      onClick: () => {
        if (!busy && dlg) {
          dlg.close();
        }
      },
    });

    const confirmBtn = button(t("advisor.deleteConfirm"), {
      kind: "danger",
      iconName: "trash",
      onClick: async () => {
        if (busy) {
          return;
        }
        busy = true;
        dlg.setBusy(true);
        cancelBtn.disabled = true;
        confirmBtn.disabled = true;
        confirmBtn.setAttribute("aria-busy", "true");
        const labelSpan = confirmBtn.lastElementChild;
        if (labelSpan) {
          labelSpan.textContent = t("advisor.deleting");
        }
        try {
          await deleteAdvisorConversation(conv.id);
          if (destroyed) {
            return;
          }
          conversations = conversations.filter((c) => c.id !== conv.id);
          toast(t("advisor.deletedToast"), { tone: "info" });
          dlg.close();

          if (activeConversation && activeConversation.id === conv.id) {
            if (stream && stream.conversationId === conv.id) {
              abortStream();
            }
            activeConversation = null;
            proposals = [];
            writeStoredConversationId(null);
            if (conversations.length > 0) {
              await selectConversation(conversations[0].id);
            } else {
              renderBody();
            }
          }
          syncComposerState();
        } catch {
          if (!destroyed) {
            busy = false;
            dlg.setBusy(false);
            cancelBtn.disabled = false;
            confirmBtn.disabled = false;
            confirmBtn.removeAttribute("aria-busy");
            if (labelSpan) {
              labelSpan.textContent = t("advisor.deleteConfirm");
            }
            toast(t("advisor.deleteFailed"), { tone: "danger" });
          }
        }
      },
    });

    const dlg = dialog(
      t("advisor.deleteDialogTitle"),
      t("advisor.deleteDialogBody", { title: titleText }),
      [cancelBtn, confirmBtn],
      {
        onClose: () => {
          if (activeDeleteDialog === dlg) {
            activeDeleteDialog = null;
          }
        },
      }
    );
    activeDeleteDialog = dlg;
    dlg.open();
  }

  // --- Streaming, send, and stop ---------------------------------------------
  function findTurnInActive(conversationId, turnId) {
    if (!activeConversation || activeConversation.id !== conversationId) {
      return null;
    }
    return activeConversation.turns.find((item) => item.turnId === turnId) || null;
  }

  function resetTurnForStream(turn) {
    turn.status = "RUNNING";
    turn.error = null;
    turn.errorCode = null;
    turn.clientError = null;
    turn.answer = "";
    turn.toolCalls = [];
  }

  /**
   * The server's own sentence for a refusal, when it sent one: a `409 workspace_required` and a `409
   * permission_mode_unsupported` both name the setting to change, and a generic failure would hide it.
   */
  function serverMessage(error) {
    const data = error && error.data && typeof error.data === "object" ? error.data : {};
    if (typeof data.message === "string" && data.message.trim()) {
      return data.message.trim();
    }
    if (typeof data.detail === "string" && data.detail.trim()) {
      return data.detail.trim();
    }
    return null;
  }

  function applyUnsupportedBackendFromError(error) {
    const data = error && error.data && typeof error.data === "object" ? error.data : {};
    const serverHint =
      typeof data.hint === "string" && data.hint.trim()
        ? data.hint.trim()
        : typeof data.detail === "string" && data.detail.trim()
          ? data.detail.trim()
          : null;
    const backend =
      typeof data.backend === "string" && data.backend.trim()
        ? data.backend.trim()
        : advisorState
          ? advisorState.backend
          : null;
    const model =
      typeof data.model === "string" && data.model.trim()
        ? data.model.trim()
        : advisorState
          ? advisorState.model
          : null;
    abortStream();
    advisorState = {
      configured: true,
      panelSupported: false,
      backend,
      model,
      hint: serverHint || (advisorState ? advisorState.hint : null),
      runningTurn: null,
    };
    notifyAdvisorState();
    conversations = [];
    activeConversation = null;
    proposals = [];
    composerError = null;
    renderHeaderSubtitle();
    renderBody();
    renderConversationMenu();
    syncComposerState();
    pollState();
  }

  function startTurnStream(conversationId, turnId, attempt = 0) {
    if (destroyed) {
      return;
    }
    const existingTurn = findTurnInActive(conversationId, turnId);
    if (
      existingTurn &&
      String(existingTurn.status || "").toUpperCase() === "FAILED" &&
      !(advisorState && advisorState.runningTurn === turnId)
    ) {
      return;
    }

    abortStream();
    // GET /ui/api/advisor/turns/<id>/stream always replays from turn start, so
    // reset the turn's status, answer, and tool chips before attaching.
    if (existingTurn) {
      resetTurnForStream(existingTurn);
      updateTurnDom(existingTurn, { reconnecting: false });
    }

    const controller = new AbortController();
    const currentStream = {
      controller,
      conversationId,
      turnId,
      receivedDone: false,
      reconnectAttempt: attempt,
      reconnecting: false,
      timerId: null,
    };
    stream = currentStream;
    syncComposerState();

    openAdvisorTurnStream(turnId, {
      signal: controller.signal,
      onEvent: (frame) => {
        if (destroyed || stream !== currentStream) {
          return;
        }
        const ev = mapTurnStreamEvent(frame.event, frame.data);
        const turn = findTurnInActive(conversationId, turnId);

        if (ev.type === "delta") {
          currentStream.reconnecting = false;
          if (turn && ev.text) {
            turn.answer += ev.text;
            scheduleStreamingTurnRender(turn);
          }
          return;
        }

        if (ev.type === "tool") {
          currentStream.reconnecting = false;
          if (turn && ev.name) {
            turn.toolCalls.push({ name: ev.name });
            updateTurnDom(turn);
          }
          return;
        }

        if (ev.type === "permission_request") {
          currentStream.reconnecting = false;
          if (ev.request) {
            upsertPermissionRequest(ev.request);
            renderTurnPermissionCards(ev.request.turnId || turnId);
            syncPermissionTimer();
          }
          return;
        }

        if (ev.type === "permission_answer") {
          currentStream.reconnecting = false;
          applyPermissionAnswer(ev.requestId, ev.status, ev.scope);
          return;
        }

        if (ev.type === "done") {
          currentStream.receivedDone = true;
          currentStream.reconnecting = false;
          if (mdRafId !== null) {
            window.cancelAnimationFrame(mdRafId);
            mdRafId = null;
          }
          if (turn) {
            turn.status = ev.status;
            turn.error = ev.error;
            turn.errorCode = ev.errorCode;
            turn.clientError = null;
            if (ev.answer !== null && (ev.answer.length > 0 || !turn.answer)) {
              turn.answer = ev.answer;
            }
            updateTurnDom(turn, { reconnecting: false });
          }
          stream = null;
          stopping = false;
          if (advisorState) {
            advisorState.runningTurn = null;
          }
          syncComposerState();
          refreshConversationsList();
          refreshProposals({ scrollIfAdded: true });
          refreshPermissions();
        }
      },
    })
      .then(() => {
        if (destroyed || stream !== currentStream) {
          return;
        }
        if (currentStream.receivedDone) {
          stream = null;
          syncComposerState();
          return;
        }
        handleStreamDrop(currentStream);
      })
      .catch((error) => {
        if (destroyed || stream !== currentStream) {
          return;
        }
        if (error && error.name === "AbortError") {
          return;
        }
        if (error instanceof ApiError && error.status === 401) {
          stream = null;
          syncComposerState();
          return;
        }
        handleStreamDrop(currentStream);
      });
  }

  function handleStreamDrop(droppedStream) {
    const { conversationId, turnId, reconnectAttempt } = droppedStream;
    const turn = findTurnInActive(conversationId, turnId);

    if (reconnectAttempt < 1) {
      droppedStream.reconnecting = true;
      if (turn) {
        updateTurnDom(turn, { reconnecting: true });
      }
      droppedStream.timerId = window.setTimeout(() => {
        if (destroyed || stream !== droppedStream) {
          return;
        }
        startTurnStream(conversationId, turnId, reconnectAttempt + 1);
      }, RECONNECT_DELAY_MS);
      return;
    }

    // Second failure: stop reconnecting and surface the stream error.
    if (mdRafId !== null) {
      window.cancelAnimationFrame(mdRafId);
      mdRafId = null;
    }
    stream = null;
    stopping = false;
    if (turn) {
      turn.status = "FAILED";
      turn.errorCode = null;
      turn.error = null;
      turn.clientError = t("advisor.streamDroppedError");
      updateTurnDom(turn, { reconnecting: false });
    }
    syncComposerState();
    pollState({ allowReattach: false });
  }

  async function handleSend() {
    if (!isPanelReady() || isTurnRunning()) {
      return;
    }
    // The notice is the block: an acting mode with no usable folder refuses every turn, so nothing is sent until the
    // owner adds a folder or switches to Read (ADR 0019 §3.2).
    if (workspaceBlocked()) {
      return;
    }
    const raw = advisorInput.value || "";
    const trimmed = raw.trim();
    if (!trimmed) {
      return;
    }
    if (raw.length > ADVISOR_MAX_MESSAGE_LENGTH) {
      composerError = t("advisor.charLimitExceeded", {
        max: formatNumber(ADVISOR_MAX_MESSAGE_LENGTH),
      });
      syncComposerState();
      return;
    }
    // An acting mode acts without a card in Auto and Full, so the turn itself needs the elevation window or the
    // password (ADR 0019 §3.4).
    if (isActingPermissionMode(currentPermissionMode()) && !isElevated()) {
      openTurnPasswordStep(trimmed);
      return;
    }
    await performSend(trimmed, null);
  }

  async function performSend(trimmed, password) {
    composerError = null;
    sending = true;
    syncComposerState();

    try {
      let targetConversation = activeConversation;
      if (!targetConversation) {
        const createdDoc = await createAdvisorConversation();
        if (destroyed) {
          return;
        }
        const summary = mapAdvisorConversationSummary(createdDoc);
        if (!summary) {
          throw new Error("Invalid conversation document");
        }
        conversations = [summary, ...conversations.filter((c) => c.id !== summary.id)];
        targetConversation = { ...summary, turns: [] };
        activeConversation = targetConversation;
        writeStoredConversationId(summary.id);
      }

      const screenCtx = activeScreenContext();
      const screenPayload = attachContext && screenCtx.payload ? screenCtx.payload : null;
      const turnDoc = await createAdvisorTurn(targetConversation.id, trimmed, screenPayload, {
        password,
      });
      if (destroyed) {
        return;
      }
      const turnId = turnDoc && typeof turnDoc.turn_id === "string" ? turnDoc.turn_id : "";
      if (!turnId) {
        throw new Error("Missing turn_id in response");
      }
      if (turnDoc && typeof turnDoc.elevated_until === "string") {
        setElevatedUntil(turnDoc.elevated_until);
      }

      advisorInput.value = "";
      contextOverride = null;
      sending = false;
      renderContextChip();

      const optimisticTurn = {
        turnId,
        createdAt: new Date().toISOString(),
        question: trimmed,
        answer: "",
        status: "RUNNING",
        toolCalls: [],
        screen: screenPayload,
        error: null,
        errorCode: null,
        clientError: null,
      };

      const wasEmpty = targetConversation.turns.length === 0;
      targetConversation.turns.push(optimisticTurn);
      targetConversation.turnCount = targetConversation.turns.length;

      if (advisorState) {
        advisorState.runningTurn = turnId;
      }

      if (wasEmpty) {
        renderBody({ forceBottom: true });
      } else {
        const turnsWrap = messagesEl.querySelector(".agm-advisor-turns");
        if (turnsWrap) {
          turnsWrap.appendChild(buildTurnNode(optimisticTurn));
          scrollToBottom();
        } else {
          renderBody({ forceBottom: true });
        }
      }

      startTurnStream(targetConversation.id, turnId, 0);
      refreshConversationsList();
    } catch (error) {
      if (destroyed) {
        return;
      }
      sending = false;
      if (error instanceof ApiError && error.status === 409) {
        if (error.code === "turn_running") {
          composerError = t("advisor.errorTurnRunning");
          pollState();
        } else if (error.code === "no_advisor") {
          composerError = t("advisor.errorNoAdvisor");
          pollState();
        } else if (error.code === "advisor_backend_unsupported") {
          applyUnsupportedBackendFromError(error);
          return;
        } else if (error.code === "workspace_required") {
          // The workspace refusal is the one the panel can fix in place: it says what is missing in the owner's
          // language and offers the folder field and "Switch to Read", never the server's English sentence.
          const data = error.data && typeof error.data === "object" ? error.data : {};
          workspaceNotice = {
            reason: data.reason === "invalid" ? "invalid" : "missing",
            refused: Array.isArray(data.refused) ? data.refused.map((item) => String(item)) : [],
            workspace: workspaceFolders(),
          };
          composerError = null;
        } else if (error.code === "permission_mode_unsupported") {
          // The server's own sentence names the setting to change; a generic failure would hide it.
          composerError = serverMessage(error) || t("advisor.sendFailed");
        } else {
          composerError = t("advisor.sendFailed");
        }
      } else if (
        password &&
        error instanceof ApiError &&
        (error.status === 423 || error.code === "locked")
      ) {
        // The password step renders the lock countdown; the composer keeps what the owner typed.
        syncComposerState();
        throw error;
      } else if (
        password &&
        error instanceof ApiError &&
        ((error.status === 403 && error.code === "wrong_password") ||
          (error.status === 401 && error.code === "password_required"))
      ) {
        // The password step shows the attempts left or asks again; the composer stays as it was.
        syncComposerState();
        throw error;
      } else if (
        !password &&
        error instanceof ApiError &&
        error.status === 401 &&
        error.code === "password_required"
      ) {
        // The server asked for the password the client did not expect to need: ask for it, then send again.
        syncComposerState();
        openTurnPasswordStep(trimmed);
        return;
      } else if (!(error instanceof ApiError && error.status === 401)) {
        composerError = t("advisor.sendFailed");
      }
      syncComposerState();
    }
  }

  async function handleStopTurn(turnId) {
    if (!turnId || stopping) {
      return;
    }
    stopping = true;
    syncComposerState();
    try {
      await stopAdvisorTurn(turnId);
    } catch {
      if (!destroyed) {
        stopping = false;
        toast(t("advisor.stopFailed"), { tone: "danger" });
        syncComposerState();
      }
    }
  }

  // --- Input keyboard & change listeners -------------------------------------
  advisorInput.addEventListener("input", () => {
    if (composerError) {
      composerError = null;
      renderComposerStatus();
    }
    updateCharCounterAndSendState();
  });

  advisorInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && !event.shiftKey && !event.isComposing) {
      event.preventDefault();
      handleSend();
    }
  });

  // --- Initial load & background state polling -------------------------------
  async function loadInitial() {
    loadError = false;
    composerError = null;
    renderBody();
    try {
      const stateDoc = await getAdvisorState();
      if (destroyed) {
        return;
      }
      advisorState = mapAdvisorState(stateDoc);
      notifyAdvisorState();
      syncWorkspaceNotice();
      renderHeaderSubtitle();

      if (!isPanelReady()) {
        conversations = [];
        activeConversation = null;
        proposals = [];
        renderBody();
        renderConversationMenu();
        syncComposerState();
        return;
      }

      const convDoc = await getAdvisorConversations();
      if (destroyed) {
        return;
      }
      conversations = mapAdvisorConversations(convDoc).conversations;
      renderConversationMenu();

      const storedId = readStoredConversationId();
      const targetId =
        storedId && conversations.some((c) => c.id === storedId)
          ? storedId
          : conversations.length > 0
            ? conversations[0].id
            : null;

      if (targetId) {
        await selectConversation(targetId);
      } else {
        activeConversation = null;
        renderBody();
      }
      syncComposerState();
    } catch (error) {
      if (destroyed) {
        return;
      }
      if (error instanceof ApiError && error.status === 401) {
        return;
      }
      loadError = true;
      renderBody();
      syncComposerState();
    }
  }

  async function pollState({ allowReattach = true } = {}) {
    if (destroyed || statePollInFlight) {
      return;
    }
    statePollInFlight = true;
    try {
      const prevConfigured = advisorState ? advisorState.configured : null;
      const prevPanelSupported = advisorState ? advisorState.panelSupported : null;
      const prevHint = advisorState ? advisorState.hint : null;
      const prevRunningTurn = advisorState ? advisorState.runningTurn : null;
      const prevReady = prevConfigured === true && prevPanelSupported === true;
      // A poll that answers a usable state after a failed load must load the conversation too, not only hide the banner.
      const hadLoadError = loadError;
      const stateDoc = await getAdvisorState();
      if (destroyed) {
        return;
      }
      advisorState = mapAdvisorState(stateDoc);
      notifyAdvisorState();
      syncWorkspaceNotice();
      const nextReady = isPanelReady();
      loadError = false;
      renderHeaderSubtitle();

      if (nextReady && (hadLoadError || (prevConfigured !== null && !prevReady))) {
        await loadInitial();
        return;
      }
      if (!nextReady) {
        const stateChanged =
          prevReady ||
          prevConfigured !== advisorState.configured ||
          prevPanelSupported !== advisorState.panelSupported ||
          prevHint !== advisorState.hint;
        if (stateChanged) {
          abortStream();
          activeConversation = null;
          conversations = [];
          proposals = [];
          renderBody();
          renderConversationMenu();
        }
        syncComposerState();
        return;
      }

      // A turn running in another tab just finished: reload conversation and list.
      if (prevRunningTurn && !advisorState.runningTurn && !stream) {
        stopping = false;
        await refreshConversationsList();
        if (activeConversation && activeConversation.id) {
          await selectConversation(activeConversation.id, { attachRunning: false });
        }
      }

      // If a turn is running in this active conversation and we aren't streaming it yet, attach.
      // Do not reattach a client-failed turn unless the server's state still names it as running_turn,
      // in which case startTurnStream resets its status badge to RUNNING and replays from empty.
      if (
        allowReattach &&
        advisorState.runningTurn &&
        !stream &&
        activeConversation
      ) {
        const runningMatch = activeConversation.turns.find(
          (turn) => turn.turnId === advisorState.runningTurn
        );
        if (runningMatch) {
          startTurnStream(activeConversation.id, runningMatch.turnId, 0);
        }
      }

      syncComposerState();
    } catch {
      // Quietly ignore transient poll failures; user-initiated actions still surface errors.
    } finally {
      statePollInFlight = false;
    }
  }

  const liveRefresh = createLiveRefresh(() => pollState(), {
    intervalMs: STATE_POLL_MS,
  });

  const proposalsRefresh = createLiveRefresh(() => pollProposals(), {
    intervalMs: PROPOSAL_POLL_MS,
  });

  const permissionsRefresh = createLiveRefresh(() => pollPermissions(), {
    intervalMs: STATE_POLL_MS,
  });

  renderHeaderSubtitle();
  syncComposerState();
  loadInitial();

  return {
    element: root,
    setRoute(route) {
      currentScreen = buildScreenContext(route);
      contextOverride = null;
      renderContextChip();
    },
    setOpen(nextOpen) {
      const value = Boolean(nextOpen);
      const becameOpen = value && !panelOpen;
      panelOpen = value;
      if (becameOpen && !destroyed && isPanelReady() && activeConversation && activeConversation.id) {
        refreshProposals();
        refreshPermissions();
      }
    },
    prefillMessage(text, screenContextOverride = null) {
      if (destroyed) {
        return;
      }
      contextOverride =
        screenContextOverride && screenContextOverride.payload ? screenContextOverride : null;
      attachContext = true;
      composerError = null;
      const value = typeof text === "string" ? text : "";
      advisorInput.value = value.slice(0, ADVISOR_MAX_MESSAGE_LENGTH);
      syncComposerState();
      if (!advisorInput.disabled) {
        advisorInput.focus();
        const end = advisorInput.value.length;
        advisorInput.setSelectionRange(end, end);
      }
    },
    isConfigured() {
      return advisorState ? Boolean(advisorState.configured) : true;
    },
    getState() {
      return advisorState ? { ...advisorState } : null;
    },
    onStateChange(listener) {
      stateListeners.add(listener);
      return () => stateListeners.delete(listener);
    },
    refresh() {
      if (!destroyed) {
        loadInitial();
      }
    },
    destroy() {
      destroyed = true;
      closePathInputs(root);
      abortStream();
      liveRefresh.destroy();
      proposalsRefresh.destroy();
      permissionsRefresh.destroy();
      if (permissionTimer !== null) {
        window.clearInterval(permissionTimer);
        permissionTimer = null;
      }
      stateListeners.clear();
      document.removeEventListener("click", onDocumentClick);
      if (activeDeleteDialog) {
        activeDeleteDialog.close();
        activeDeleteDialog = null;
      }
      if (activeDecisionDialog) {
        activeDecisionDialog.close();
        activeDecisionDialog = null;
      }
      if (activePasswordDialog) {
        activePasswordDialog.close();
        activePasswordDialog = null;
      }
    },
  };
}
