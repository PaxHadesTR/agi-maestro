/**
 * Same-origin HTTP API wrapper for the AGI Maestro web GUI (ADR 0018).
 *
 * - Always uses credentials: "same-origin".
 * - Sends X-AGI-Maestro: 1 and Content-Type: application/json on every non-GET request.
 * - Maps 401 on protected endpoints to the session-ended handler and 423 to the lock handler.
 * - Keeps the one-time setup token `agimaestro gui` puts in the URL's fragment, in sessionStorage only, and sends it
 *   with the first visit's password: the fragment never reaches the server, so the token stays out of every log.
 */

const sessionEndedListeners = new Set();
const lockListeners = new Set();
const elevationListeners = new Set();
let currentElevatedUntil = null;

// The key the setup token lives under for this tab: sessionStorage, so closing the tab drops it.
export const SETUP_TOKEN_STORAGE_KEY = "agm-setup-token";
// A browser that refuses sessionStorage still gets the token for this page, from memory.
let setupTokenInMemory = null;

export class ApiError extends Error {
  constructor(status, data, message) {
    super(message || (data && typeof data.error === "string" ? data.error : `HTTP ${status}`));
    this.name = "ApiError";
    this.status = status;
    this.data = data || {};
    this.code = data && typeof data.error === "string" ? data.error : "";
  }
}

export function onSessionEnded(listener) {
  sessionEndedListeners.add(listener);
  return () => sessionEndedListeners.delete(listener);
}

export function onLocked(listener) {
  lockListeners.add(listener);
  return () => lockListeners.delete(listener);
}

export function getElevatedUntil() {
  return currentElevatedUntil;
}

export function setElevatedUntil(isoOrNull) {
  const next = typeof isoOrNull === "string" && isoOrNull.trim() ? isoOrNull.trim() : null;
  if (currentElevatedUntil === next) {
    return;
  }
  currentElevatedUntil = next;
  for (const listener of elevationListeners) {
    listener(currentElevatedUntil);
  }
}

export function onElevationChange(listener) {
  elevationListeners.add(listener);
  listener(currentElevatedUntil);
  return () => elevationListeners.delete(listener);
}

function notifySessionEnded(error) {
  setElevatedUntil(null);
  for (const listener of sessionEndedListeners) {
    listener(error);
  }
}

function notifyLocked(lockedUntil, error) {
  setElevatedUntil(null);
  for (const listener of lockListeners) {
    listener(lockedUntil, error);
  }
}

function assertSameOriginPath(path) {
  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//")) {
    throw new Error("API requests must use an origin-relative path starting with '/'.");
  }
}

export async function request(path, options = {}) {
  assertSameOriginPath(path);
  const method = (options.method || "GET").toUpperCase();
  const handleAuthErrors = options.handleAuthErrors !== false;

  const headers = {
    Accept: "application/json",
  };
  const fetchInit = {
    method,
    credentials: "same-origin",
    headers,
  };
  if (options.signal) {
    fetchInit.signal = options.signal;
  }

  if (method !== "GET") {
    headers["X-AGI-Maestro"] = "1";
    headers["Content-Type"] = "application/json";
    fetchInit.body = JSON.stringify(options.body !== undefined ? options.body : {});
  }

  const response = await fetch(path, fetchInit);
  const contentType = response.headers.get("content-type") || "";
  let data = null;

  if (contentType.toLowerCase().includes("application/json")) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  } else {
    const text = await response.text().catch(() => "");
    data = text ? { detail: text } : null;
  }

  if (response.status === 423) {
    const error = new ApiError(423, data, "Sign-in is locked.");
    notifyLocked(data && data.locked_until ? data.locked_until : null, error);
    throw error;
  }

  if (response.status === 401) {
    const error = new ApiError(401, data, "Authentication required.");
    const isPasswordRequired = Boolean(data && data.error === "password_required");
    if (handleAuthErrors && !isPasswordRequired) {
      notifySessionEnded(error);
    }
    throw error;
  }

  if (!response.ok) {
    throw new ApiError(response.status, data);
  }

  return data;
}

export function getAuthState(options = {}) {
  return request("/ui/api/state", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: false,
  });
}

/**
 * The setup token this tab holds, or null when it holds none.
 */
export function getSetupToken() {
  try {
    const value = window.sessionStorage.getItem(SETUP_TOKEN_STORAGE_KEY);
    if (value && value.trim()) {
      return value.trim();
    }
  } catch {
    // Fall through to the in-memory copy.
  }
  return setupTokenInMemory;
}

/**
 * Forget the setup token: the password is set, so the token can never be used again.
 */
export function clearSetupToken() {
  setupTokenInMemory = null;
  try {
    window.sessionStorage.removeItem(SETUP_TOKEN_STORAGE_KEY);
  } catch {
    // A browser that refuses storage has nothing stored.
  }
}

/**
 * Take a `setup=<token>` fragment out of the address bar and keep it for this tab.
 *
 * The fragment is never sent to the server, so the token stays out of every request log; removing it with
 * `history.replaceState` keeps it out of the address bar, the history and a screenshot too. Any other hash content is
 * kept, and the router reads the hash only after this ran.
 *
 * @returns {string|null} the token, or null when the fragment carried none
 */
export function captureSetupToken() {
  const hash = typeof window.location.hash === "string" ? window.location.hash : "";
  if (!hash || hash.indexOf("setup=") === -1) {
    return null;
  }
  const kept = [];
  let token = null;
  for (const part of hash.replace(/^#/, "").split("&")) {
    if (part.startsWith("setup=")) {
      try {
        token = decodeURIComponent(part.slice("setup=".length));
      } catch {
        token = part.slice("setup=".length);
      }
    } else if (part) {
      kept.push(part);
    }
  }
  if (!token) {
    return null;
  }
  setupTokenInMemory = token;
  try {
    window.sessionStorage.setItem(SETUP_TOKEN_STORAGE_KEY, token);
  } catch {
    // The in-memory copy above still carries it for this page.
  }
  const rest = kept.length ? `#${kept.join("&")}` : "";
  window.history.replaceState(
    window.history.state,
    "",
    `${window.location.pathname}${window.location.search}${rest}`
  );
  return token;
}

export function setInitialPassword(password) {
  return request("/ui/api/password", {
    method: "POST",
    body: { password, setup_token: getSetupToken() },
    handleAuthErrors: false,
  });
}

export function createSession(password) {
  return request("/ui/api/session", {
    method: "POST",
    body: { password },
    handleAuthErrors: false,
  });
}

export function logout() {
  setElevatedUntil(null);
  return request("/ui/api/logout", {
    method: "POST",
    body: {},
    handleAuthErrors: false,
  });
}

export function elevateSession(password, options = {}) {
  return request("/ui/api/elevate", {
    method: "POST",
    body: { password },
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export async function refreshElevationState(options = {}) {
  try {
    const state = await getAuthState(options);
    if (state && typeof state === "object") {
      setElevatedUntil(state.elevated_until || null);
    }
    return state;
  } catch {
    return null;
  }
}

export function changePassword(current, next) {
  return request("/ui/api/password/change", {
    method: "POST",
    body: { current, new: next },
    handleAuthErrors: true,
  });
}

export function getStatus(options = {}) {
  return request("/api/v1/status", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

function buildQuery(params = {}) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

async function handleNonOkResponse(response, handleAuthErrors) {
  const contentType = response.headers.get("content-type") || "";
  let data = null;
  if (contentType.toLowerCase().includes("application/json")) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  } else {
    const text = await response.text().catch(() => "");
    data = text ? { detail: text } : null;
  }

  if (response.status === 423) {
    const error = new ApiError(423, data, "Sign-in is locked.");
    notifyLocked(data && data.locked_until ? data.locked_until : null, error);
    throw error;
  }

  if (response.status === 401) {
    const error = new ApiError(401, data, "Authentication required.");
    const isPasswordRequired = Boolean(data && data.error === "password_required");
    if (handleAuthErrors && !isPasswordRequired) {
      notifySessionEnded(error);
    }
    throw error;
  }

  throw new ApiError(response.status, data);
}

export async function requestText(path, options = {}) {
  assertSameOriginPath(path);
  const handleAuthErrors = options.handleAuthErrors !== false;
  const fetchInit = {
    method: "GET",
    credentials: "same-origin",
    headers: {
      Accept: options.accept || "text/markdown, text/plain;q=0.9",
    },
  };
  if (options.signal) {
    fetchInit.signal = options.signal;
  }
  const response = await fetch(path, fetchInit);
  if (!response.ok) {
    await handleNonOkResponse(response, handleAuthErrors);
  }
  return response.text();
}

export async function requestBlob(path, options = {}) {
  assertSameOriginPath(path);
  const handleAuthErrors = options.handleAuthErrors !== false;
  const fetchInit = {
    method: "GET",
    credentials: "same-origin",
    headers: {
      Accept: options.accept || "application/json",
    },
  };
  if (options.signal) {
    fetchInit.signal = options.signal;
  }
  const response = await fetch(path, fetchInit);
  if (!response.ok) {
    await handleNonOkResponse(response, handleAuthErrors);
  }
  return response.blob();
}

export function getProjects(options = {}) {
  return request("/api/v1/projects", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

/**
 * The Antigravity projects `agimaestro discover-projects` prints, each marked with the project already registered
 * for its folders (ADR 0019 §2.6). A GUI session only: the route lives under `/ui/api`, never under `/api/v1`.
 */
export function getDiscoveredProjects(options = {}) {
  return request("/ui/api/projects/discover", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

/**
 * Open the OS native folder picker via the Engine.
 *
 * Answers only when the user closes the window (up to 5 minutes): no client
 * timeout is applied; callers pass an AbortSignal to ignore late answers when
 * the dialog closes.
 */
export function pickFolder({ start = "", title = "" } = {}, options = {}) {
  const body = {};
  if (typeof start === "string" && start.trim()) {
    body.start = start.trim();
  }
  if (typeof title === "string" && title.trim()) {
    body.title = title.trim();
  }
  return request("/ui/api/folders/pick", {
    method: "POST",
    body,
    signal: options.signal,
    handleAuthErrors: true,
  });
}

/**
 * List child folders for the in-app fallback folder picker.
 */
export function listFolders(path = "", options = {}) {
  const query = buildQuery({ path: typeof path === "string" ? path : "" });
  return request(`/ui/api/folders${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

/**
 * Inspect a folder path for the Add project dialog (Git repo, branch,
 * suggested key/name, and whether it is already registered).
 */
export function describeFolder(path, options = {}) {
  const query = buildQuery({ path: typeof path === "string" ? path : "" });
  return request(`/ui/api/folders/describe${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getRuns(params = {}, options = {}) {
  const query = buildQuery({
    project: params.project,
    limit: params.limit,
  });
  return request(`/api/v1/runs${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getRun(runId, options = {}) {
  return request(`/api/v1/runs/${encodeURIComponent(runId)}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getFindings(params = {}, options = {}) {
  const query = buildQuery({
    run_id: params.runId,
    limit: params.limit,
    offset: params.offset,
  });
  return request(`/api/v1/findings${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getReport(runId, options = {}) {
  return requestText(`/api/v1/reports/${encodeURIComponent(runId)}`, {
    signal: options.signal,
    handleAuthErrors: true,
    accept: "text/markdown, text/plain;q=0.9",
  });
}

export function getReportSarifBlob(runId, params = {}, options = {}) {
  const query = buildQuery({
    include_advisories: params.includeAdvisories ? "1" : undefined,
  });
  return requestBlob(`/api/v1/reports/${encodeURIComponent(runId)}/sarif${query}`, {
    signal: options.signal,
    handleAuthErrors: true,
    accept: "application/sarif+json, application/json",
  });
}

export function getJobs(params = {}, options = {}) {
  const query = buildQuery({
    state: params.state,
    kind: params.kind,
    project: params.project,
    limit: params.limit,
  });
  return request(`/api/v1/jobs${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getJob(jobId, options = {}) {
  return request(`/api/v1/jobs/${encodeURIComponent(jobId)}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getSchedules(options = {}) {
  return request("/api/v1/schedules", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getModels(options = {}) {
  return request("/api/v1/models", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getAgents(options = {}) {
  return request("/api/v1/agents", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getUsage(params = {}, options = {}) {
  const query = buildQuery({
    period: params.period,
    by: params.by,
  });
  return request(`/api/v1/usage${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

/**
 * Ask the Engine to re-read every installed backend's quota now (ADR 0016 §2).
 *
 * The Usage screen's refresh button calls this before it reloads the document, so the reading it shows is the one
 * the readers answer now. The answer says how many samples were written per pool (`samples`), how many in total
 * (`written`), and whether the server answered its last answer instead of starting another read (`cached`). A GUI
 * session only: the route lives under `/ui/api`, never under `/api/v1`.
 */
export function refreshUsageQuota(options = {}) {
  return request("/ui/api/usage/quota-refresh", {
    method: "POST",
    body: {},
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getRuntimeSources(params = {}, options = {}) {
  const query = buildQuery({
    project: params.project,
  });
  return request(`/api/v1/runtime/sources${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getContext(params = {}, options = {}) {
  const query = buildQuery({
    project: params.project,
  });
  return request(`/api/v1/context${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getBenchmarks(params = {}, options = {}) {
  const query = buildQuery({
    project: params.project,
  });
  return request(`/api/v1/benchmarks${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getLearningRules(params = {}, options = {}) {
  const query = buildQuery({
    project: params.project,
  });
  return request(`/api/v1/learning/rules${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getFinding(findingId, options = {}) {
  return request(`/api/v1/findings/${encodeURIComponent(findingId)}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getProjectSettings(projectKey, options = {}) {
  return request(`/api/v1/projects/${encodeURIComponent(projectKey)}/settings`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getTools(options = {}) {
  return request("/api/v1/tools", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getSettings(options = {}) {
  return request("/api/v1/settings", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getApplyPolicy(params = {}, options = {}) {
  const query = buildQuery({
    project: params.project,
  });
  return request(`/api/v1/apply-policy${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getNotificationsWebhook(options = {}) {
  return request("/api/v1/notifications/webhook", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getMcpClients(options = {}) {
  return request("/api/v1/mcp/clients", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getAlerts(options = {}) {
  return request("/api/v1/alerts", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getUpkeep(params = {}, options = {}) {
  const query = buildQuery({
    limit: params.limit,
  });
  return request(`/ui/api/upkeep${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function dismissAlert(alertId, options = {}) {
  return request(`/ui/api/alerts/${encodeURIComponent(alertId)}/dismiss`, {
    method: "POST",
    body: {},
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function restoreAlert(alertId, options = {}) {
  return request(`/ui/api/alerts/${encodeURIComponent(alertId)}/restore`, {
    method: "POST",
    body: {},
    signal: options.signal,
    handleAuthErrors: true,
  });
}

/**
 * Shared fetch-based SSE stream reader (ADR 0018).
 *
 * Uses same-origin session cookies (never EventSource with a query token).
 * Emits parsed {event, data} frames and maps 401/423 to the global auth handlers.
 */
async function readSseStream(path, handlers = {}) {
  assertSameOriginPath(path);
  const signal = handlers.signal;
  const response = await fetch(path, {
    method: "GET",
    credentials: "same-origin",
    headers: { Accept: "text/event-stream" },
    signal,
  });

  if (!response.ok) {
    await handleNonOkResponse(response, true);
  }

  if (typeof handlers.onOpen === "function") {
    handlers.onOpen();
  }

  if (!response.body || typeof response.body.getReader !== "function") {
    if (typeof handlers.onClose === "function") {
      handlers.onClose();
    }
    return;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let eventName = "message";
  let dataLines = [];

  function dispatchFrame() {
    if (dataLines.length === 0) {
      eventName = "message";
      return;
    }
    const raw = dataLines.join("\n");
    const name = eventName || "message";
    eventName = "message";
    dataLines = [];
    let parsed = raw;
    try {
      parsed = JSON.parse(raw);
    } catch {
      // Keep raw string when payload is not JSON.
    }
    if (typeof handlers.onEvent === "function") {
      handlers.onEvent({ event: name, data: parsed });
    }
  }

  function processLine(line) {
    if (line === "") {
      dispatchFrame();
    } else if (line.startsWith(":")) {
      // SSE comment (keep-alive).
    } else if (line.startsWith("event:")) {
      eventName = line.slice(6).trim();
    } else if (line.startsWith("data:")) {
      dataLines.push(line[5] === " " ? line.slice(6) : line.slice(5));
    }
  }

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || "";
      for (const line of lines) {
        processLine(line);
      }
    }
    buffer += decoder.decode();
    if (buffer) {
      for (const line of buffer.split(/\r?\n/)) {
        processLine(line);
      }
    }
    dispatchFrame();
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Ignore already released reader.
    }
    if (typeof handlers.onClose === "function") {
      handlers.onClose();
    }
  }
}

/**
 * Subscribe to the Engine SSE stream (GET /api/v1/events) via fetch.
 *
 * Uses same-origin session cookies (never EventSource with a query token).
 * Emits parsed {event, data} frames for "job" and "notification" events.
 * Maps 401 to the global session-ended flow.
 */
export function openEventStream(handlers = {}) {
  return readSseStream("/api/v1/events", handlers);
}

export function getAdvisorState(options = {}) {
  return request("/ui/api/advisor/state", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getAdvisorConversations(options = {}) {
  return request("/ui/api/advisor/conversations", {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function createAdvisorConversation(title, options = {}) {
  const body = typeof title === "string" && title.trim() ? { title: title.trim() } : {};
  return request("/ui/api/advisor/conversations", {
    method: "POST",
    body,
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getAdvisorConversation(conversationId, options = {}) {
  return request(`/ui/api/advisor/conversations/${encodeURIComponent(conversationId)}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function renameAdvisorConversation(conversationId, title, options = {}) {
  return request(`/ui/api/advisor/conversations/${encodeURIComponent(conversationId)}/rename`, {
    method: "POST",
    body: { title },
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function deleteAdvisorConversation(conversationId, options = {}) {
  return request(`/ui/api/advisor/conversations/${encodeURIComponent(conversationId)}/delete`, {
    method: "POST",
    body: {},
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function createAdvisorTurn(conversationId, message, screen = null, options = {}) {
  const body = {
    message,
    screen: screen || null,
  };
  if (typeof options.password === "string" && options.password.length > 0) {
    body.password = options.password;
  }
  return request(`/ui/api/advisor/conversations/${encodeURIComponent(conversationId)}/turns`, {
    method: "POST",
    body,
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function stopAdvisorTurn(turnId, options = {}) {
  return request(`/ui/api/advisor/turns/${encodeURIComponent(turnId)}/stop`, {
    method: "POST",
    body: {},
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function openAdvisorTurnStream(turnId, handlers = {}) {
  return readSseStream(`/ui/api/advisor/turns/${encodeURIComponent(turnId)}/stream`, handlers);
}

export function previewOperation(family, payload, options = {}) {
  return request("/ui/api/ops/preview", {
    method: "POST",
    body: {
      family,
      payload,
    },
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function commitOperation(
  { family, payload, previewToken, password = null, proposalId = null },
  options = {}
) {
  const body = {
    family,
    payload,
    preview_token: previewToken,
  };
  if (typeof password === "string" && password.length > 0) {
    body.password = password;
  }
  if (typeof proposalId === "string" && proposalId.trim()) {
    body.proposal_id = proposalId.trim();
  }
  return request("/ui/api/ops/commit", {
    method: "POST",
    body,
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function previewDecision(family, payload, options = {}) {
  return request("/ui/api/decisions/preview", {
    method: "POST",
    body: {
      family,
      payload,
    },
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function commitDecision(
  { family, payload, previewToken, password = null, proposalId = null },
  options = {}
) {
  const body = {
    family,
    payload,
    preview_token: previewToken,
  };
  if (typeof password === "string" && password.length > 0) {
    body.password = password;
  }
  if (typeof proposalId === "string" && proposalId.trim()) {
    body.proposal_id = proposalId.trim();
  }
  return request("/ui/api/decisions/commit", {
    method: "POST",
    body,
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getAdvisorProposals(conversationId, options = {}) {
  const query = buildQuery({
    conversation: conversationId,
  });
  return request(`/ui/api/advisor/proposals${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function dismissAdvisorProposal(proposalId, options = {}) {
  return request(`/ui/api/advisor/proposals/${encodeURIComponent(proposalId)}/dismiss`, {
    method: "POST",
    body: {},
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function getAdvisorPermissions(params = {}, options = {}) {
  const query = buildQuery({
    turn: params.turn,
  });
  return request(`/ui/api/advisor/permissions${query}`, {
    method: "GET",
    signal: options.signal,
    handleAuthErrors: true,
  });
}

export function answerAdvisorPermission(requestId, body = {}, options = {}) {
  const payload = {
    decision: body.decision,
    nonce: body.nonce,
  };
  if (typeof body.password === "string" && body.password.length > 0) {
    payload.password = body.password;
  }
  return request(`/ui/api/advisor/permissions/${encodeURIComponent(requestId)}/answer`, {
    method: "POST",
    body: payload,
    signal: options.signal,
    handleAuthErrors: true,
  });
}
