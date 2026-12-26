/**
 * View-model mappings for Settings -> Integrations (MCP clients and embeddings)
 * (ADR 0019 §2.1, ADR 0016 §4, ADR 0013 §4).
 *
 * Wire field names match the real builders:
 * - MCP clients: mcp_auth.list_clients() PUBLIC_COLUMNS (never token or token_hash)
 * - Embeddings: embedding_settings.choice_document() (carried by GET /api/v1/status)
 * - Notifications: `agimaestro notify webhook show`'s document (carried by the settings or the status
 *   document), reduced to the webhook's scheme and host only (ADR 0019 §2.4)
 */

export const SUPPORTED_MCP_CLIENTS = Object.freeze([
  "antigravity",
  "claude-code",
  "codex",
  "vibe",
  "agy",
]);
// `generic` is not offered: its registration shows the token once, and the GUI never shows a secret (ADR 0019 §2.4);
// `agimaestro mcp register --client generic` stays in the terminal.

// The three choices of ADR 0016 §4 and ADR 0021 §1. `remote` is offered only when the owner configured a provider:
// the program never selects it itself, and the form says so.
export const EMBEDDING_PROVIDERS = Object.freeze(["deterministic", "local", "remote"]);

/**
 * The presets of ADR 0021 §2, in the order the form offers them.
 *
 * `remote_embeddings.PRESETS` is the same tuple: the form offers exactly what the server accepts, so a preset the
 * GUI sends is never refused. `cloudflare` needs the account id its address carries, and `custom` needs both the
 * address and the model.
 */
export const EMBEDDING_PRESETS = Object.freeze(["cloudflare", "openai", "gemini", "mistral", "custom"]);
export const EMBEDDING_PRESET_ACCOUNT = "cloudflare";
export const EMBEDDING_PRESET_CUSTOM = "custom";
export const EMBEDDING_DAILY_LIMIT_MIN = 1;
export const EMBEDDING_DAILY_LIMIT_MAX = 1000000;

/**
 * The webhook formats the terminal's `notify webhook set --format` accepts, and the one a plain command stores.
 *
 * `notifications.WEBHOOK_FORMATS` and `notifications.DEFAULT_WEBHOOK_FORMAT` are the same two values: the form offers
 * exactly what the server accepts, so a format the GUI sends is never refused (ADR 0019 §2.1).
 */
export const WEBHOOK_FORMATS = Object.freeze(["generic", "ntfy", "discord"]);
export const DEFAULT_WEBHOOK_FORMAT = "generic";

/** A scheme and an authority, and nothing after the authority: the only part of a webhook address the GUI may show. */
const WEBHOOK_ORIGIN_RE = /^([a-z][a-z0-9+.-]*):\/\/([^/?#\s]+)/i;

export const MCP_CLIENTS_KEYS = Object.freeze({
  root: Object.freeze({
    clients: "clients",
  }),
  client: Object.freeze({
    clientId: "client_id",
    name: "name",
    kind: "kind",
    createdAt: "created_at",
    lastUsedAt: "last_used_at",
    expiresAt: "expires_at",
    revokedAt: "revoked_at",
  }),
});

export const NOTIFICATIONS_KEYS = Object.freeze({
  root: Object.freeze({
    webhook: "webhook",
    origin: "origin",
    format: "format",
  }),
});

export const EMBEDDINGS_KEYS = Object.freeze({
  root: Object.freeze({
    choice: "choice",
    answered: "answered",
    provider: "provider",
    model: "model",
    notice: "notice",
    remote: "remote",
  }),
  // The configured provider's record (ADR 0021 §2): never its key.
  remote: Object.freeze({
    configured: "configured",
    name: "name",
    preset: "preset",
    baseUrl: "base_url",
    model: "model",
    host: "host",
    dailyLimit: "daily_limit",
    keyPresent: "key_present",
    requestsToday: "requests_today",
    limitReached: "limit_reached",
    interchangeable: "interchangeable",
  }),
});

function asObject(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : null;
}

function asText(value) {
  if (value === null || value === undefined) {
    return "";
  }
  return String(value).trim();
}

/**
 * The authority of a webhook address, or "" when it has none.
 *
 * The authority is what stands between `scheme://` and the first `/`, `?` or `#`. It is read here once, so the
 * userinfo check and the origin share one reading of the address.
 */
function webhookAuthority(value) {
  const match = WEBHOOK_ORIGIN_RE.exec(asText(value));
  return match ? match[2] : "";
}

/**
 * Whether a webhook address carries a user name or a password (a `user:secret@` part before the host).
 *
 * The server refuses such an address (`notifications.validate_webhook_url`), and the GUI refuses it before the
 * request: the authority's userinfo is a secret, and no title, dialog, error or toast may render any part of it
 * (ADR 0019 §2.4).
 */
export function webhookHasUserinfo(value) {
  return webhookAuthority(value).indexOf("@") !== -1;
}

/**
 * A webhook address as the GUI may name it: its scheme and host only (ADR 0019 §2.4).
 *
 * `scheme://host` and nothing else. The path, the query, the port and the userinfo are dropped here, so no screen,
 * dialog, toast or log line can carry them even when the server hands over the masked form. An address whose
 * authority carries a user name or a password answers "" — it is refused, never shortened — so a caller that renders
 * the origin falls back to its own label instead of showing `user:secret`.
 */
export function webhookOrigin(value) {
  const raw = asText(value);
  if (!raw) {
    return "";
  }
  const match = WEBHOOK_ORIGIN_RE.exec(raw);
  if (!match) {
    return "";
  }
  const authority = match[2];
  if (authority.indexOf("@") !== -1) {
    return "";
  }
  const host = authority.charAt(0) === "[" ? authority.slice(0, authority.indexOf("]") + 1) : authority.split(":")[0];
  if (!host || host === "[]") {
    return "";
  }
  return match[1].toLowerCase() + "://" + host.toLowerCase();
}

export function mapMcpClientsDocument(doc) {
  const root = asObject(doc);
  let rawClients = [];
  let supported = [...SUPPORTED_MCP_CLIENTS];

  if (Array.isArray(doc)) {
    rawClients = doc;
  } else if (root) {
    if (Array.isArray(root[MCP_CLIENTS_KEYS.root.clients])) {
      rawClients = root[MCP_CLIENTS_KEYS.root.clients];
    } else if (Array.isArray(root.mcp_clients)) {
      rawClients = root.mcp_clients;
    }
    if (Array.isArray(root.supported_clients) && root.supported_clients.length > 0) {
      const cleaned = root.supported_clients.map((item) => asText(item)).filter(Boolean);
      if (cleaned.length > 0) {
        supported = cleaned;
      }
    }
  }

  const clients = rawClients
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => {
      const revokedAt = row[MCP_CLIENTS_KEYS.client.revokedAt] || null;
      return {
        clientId: asText(row[MCP_CLIENTS_KEYS.client.clientId]),
        name: asText(row[MCP_CLIENTS_KEYS.client.name]),
        kind: asText(row[MCP_CLIENTS_KEYS.client.kind]),
        createdAt: row[MCP_CLIENTS_KEYS.client.createdAt] || null,
        lastUsedAt: row[MCP_CLIENTS_KEYS.client.lastUsedAt] || null,
        expiresAt: row[MCP_CLIENTS_KEYS.client.expiresAt] || null,
        revokedAt,
        active: !revokedAt,
      };
    });

  return {
    clients,
    activeCount: clients.filter((c) => c.active).length,
    supportedClients: supported,
  };
}

/**
 * Map `embedding_settings.choice_document()` into the Settings screen's view model (ADR 0016 §4, ADR 0021 §2).
 *
 * `remote` is the configured provider's record — its name, preset, address, model, daily limit, the requests it made
 * today and whether it is interchangeable with the local model — and it never carries the key: the server does not
 * send one, and nothing here would keep it.
 */
export function mapEmbeddingsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      choice: "deterministic",
      answered: false,
      provider: "deterministic",
      model: "",
      notice: "",
      reason: "",
      remote: mapEmbeddingsRemote(null),
    };
  }
  const choiceRaw = asText(root[EMBEDDINGS_KEYS.root.choice]).toLowerCase();
  const choice = EMBEDDING_PROVIDERS.includes(choiceRaw) ? choiceRaw : "deterministic";
  return {
    choice,
    answered: Boolean(root[EMBEDDINGS_KEYS.root.answered]),
    provider: asText(root[EMBEDDINGS_KEYS.root.provider]) || choice,
    model: asText(root[EMBEDDINGS_KEYS.root.model]),
    notice: asText(root[EMBEDDINGS_KEYS.root.notice]),
    reason: asText(root.reason),
    remote: mapEmbeddingsRemote(root[EMBEDDINGS_KEYS.root.remote]),
  };
}

/** The configured remote provider's record, or an empty one: never a key, and never a guess (ADR 0021 §2). */
export function mapEmbeddingsRemote(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      configured: false,
      name: "",
      preset: "",
      baseUrl: "",
      model: "",
      host: "",
      dailyLimit: 0,
      keyPresent: false,
      requestsToday: 0,
      limitReached: false,
      interchangeable: false,
    };
  }
  const limit = Number(root[EMBEDDINGS_KEYS.remote.dailyLimit]);
  const requests = Number(root[EMBEDDINGS_KEYS.remote.requestsToday]);
  return {
    configured: root[EMBEDDINGS_KEYS.remote.configured] === true,
    name: asText(root[EMBEDDINGS_KEYS.remote.name]),
    preset: asText(root[EMBEDDINGS_KEYS.remote.preset]),
    baseUrl: asText(root[EMBEDDINGS_KEYS.remote.baseUrl]),
    model: asText(root[EMBEDDINGS_KEYS.remote.model]),
    host: asText(root[EMBEDDINGS_KEYS.remote.host]),
    dailyLimit: Number.isFinite(limit) ? limit : 0,
    keyPresent: root[EMBEDDINGS_KEYS.remote.keyPresent] === true,
    requestsToday: Number.isFinite(requests) ? requests : 0,
    limitReached: root[EMBEDDINGS_KEYS.remote.limitReached] === true,
    interchangeable: root[EMBEDDINGS_KEYS.remote.interchangeable] === true,
  };
}

/**
 * Map `GET /api/v1/notifications/webhook` into the Settings screen's view model.
 *
 * The document is `{"webhook": bool, "origin": str|null, "format": str|null}`: the server answers the scheme and the
 * host only, and the origin is normalized once more here, so the address's path and query cannot reach the page
 * (ADR 0019 §2.4).
 */
export function mapNotificationsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return { configured: false, origin: "", format: "" };
  }
  const origin = webhookOrigin(root[NOTIFICATIONS_KEYS.root.origin]);
  const configured = root[NOTIFICATIONS_KEYS.root.webhook] === true || Boolean(origin);
  return {
    configured,
    origin: configured ? origin : "",
    format: asText(root[NOTIFICATIONS_KEYS.root.format]),
  };
}
