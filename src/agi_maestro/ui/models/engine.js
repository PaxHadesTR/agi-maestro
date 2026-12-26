/**
 * View-model mappings for the Engine and tools screen (/ui/engine).
 *
 * Wire field names match the real builders:
 * - GET /api/v1/tools: EngineApi.tools_document() / tool_runner.tools_status()
 * - GET /api/v1/status: EngineApi.status_document() / engine_document() (via status-model.js)
 */

import { mapStatusDocument } from "../status-model.js";

/** What starts the Engine at login on each platform, as a person knows it. */
export const AUTOSTART_MECHANISM_KEYS = Object.freeze({
  windows: "engine.mechanism.windows",
  linux: "engine.mechanism.linux",
  macos: "engine.mechanism.macos",
});

/** The Windows Task Scheduler's result codes that say something to a person (`osplatform.TASK_RESULT_TEXT`). */
export const TASK_RESULT_KEYS = Object.freeze({
  0: "engine.taskResult.ok",
  267009: "engine.taskResult.running",
  267011: "engine.taskResult.notYet",
  267014: "engine.taskResult.stopped",
  2147750687: "engine.taskResult.alreadyRunning",
});

/**
 * An operation's result, or a maintenance run's counts, as "Label: value" pairs: a field the catalog knows by its
 * label, any other by its name in words; yes/no for a boolean and the length for a list. Nested objects are left out.
 */
export function formatResultFields(fields, { translate, hasTranslation, formatNumber }) {
  if (!fields || typeof fields !== "object") {
    return "";
  }
  const parts = [];
  for (const [key, value] of Object.entries(fields)) {
    let text = null;
    if (typeof value === "boolean") {
      text = translate(value ? "common.yes" : "common.no");
    } else if (typeof value === "number") {
      text = formatNumber(value);
    } else if (typeof value === "string") {
      text = value;
    } else if (Array.isArray(value)) {
      text = formatNumber(value.length);
    }
    if (text === null) {
      continue;
    }
    const catalogKey = `engine.resultKey.${key}`;
    const label = hasTranslation(catalogKey) ? translate(catalogKey) : key.replace(/_/g, " ");
    parts.push(`${label}: ${text}`);
  }
  return parts.join(" · ");
}

export const TOOLS_KEYS = Object.freeze({
  root: Object.freeze({
    runtime: "runtime",
    tools: "tools",
  }),
  runtime: Object.freeze({
    available: "available",
    command: "command",
    serverVersion: "server_version",
    translatePaths: "translate_paths",
  }),
  tool: Object.freeze({
    name: "name",
    version: "version",
    pinnedVersion: "pinned_version",
    image: "image",
    imagePresent: "image_present",
    holder: "holder",
    holderName: "holder_name",
    binary: "binary",
    pathAvailable: "path_available",
    mode: "mode",
    reason: "reason",
    optional: "optional",
    containerOnly: "container_only",
    approxSizeMb: "approx_size_mb",
    sourceUrl: "source_url",
    assets: "assets",
  }),
  asset: Object.freeze({
    name: "name",
    version: "version",
    url: "url",
    sha256: "sha256",
    kind: "kind",
    member: "member",
    memberSha256: "member_sha256",
    platform: "platform",
    present: "present",
    reason: "reason",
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

function finiteNumber(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/**
 * Shorten an @sha256: pinned image reference while keeping the repo/tag readable.
 */
export function formatShortImagePin(image) {
  const raw = asText(image);
  if (!raw) {
    return "";
  }
  const digestIdx = raw.indexOf("@sha256:");
  if (digestIdx !== -1) {
    const prefix = raw.slice(0, digestIdx);
    const hex = raw.slice(digestIdx + "@sha256:".length);
    if (hex.length > 12) {
      return `${prefix}@sha256:${hex.slice(0, 12)}…`;
    }
    return raw;
  }
  return raw.length > 52 ? `${raw.slice(0, 52)}…` : raw;
}

export function formatShortDigest(digest) {
  const raw = asText(digest);
  if (!raw) {
    return "";
  }
  return raw.length > 12 ? `${raw.slice(0, 12)}…` : raw;
}

export function mapToolsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      runtime: { available: false, command: [], serverVersion: "", translatePaths: false },
      tools: [],
      assets: [],
    };
  }

  const rawRuntime = asObject(root[TOOLS_KEYS.root.runtime]) || {};
  const runtime = {
    available: Boolean(rawRuntime[TOOLS_KEYS.runtime.available]),
    command: Array.isArray(rawRuntime[TOOLS_KEYS.runtime.command])
      ? rawRuntime[TOOLS_KEYS.runtime.command].map((v) => String(v))
      : [],
    serverVersion: asText(rawRuntime[TOOLS_KEYS.runtime.serverVersion]),
    translatePaths: Boolean(rawRuntime[TOOLS_KEYS.runtime.translatePaths]),
  };

  const rawTools = Array.isArray(root[TOOLS_KEYS.root.tools]) ? root[TOOLS_KEYS.root.tools] : [];
  const assets = [];
  const tools = rawTools
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => {
      const name = asText(row[TOOLS_KEYS.tool.name]);
      const rawAssets = Array.isArray(row[TOOLS_KEYS.tool.assets]) ? row[TOOLS_KEYS.tool.assets] : [];
      const mappedAssets = rawAssets
        .map((item) => asObject(item))
        .filter(Boolean)
        .map((asset) => {
          const mapped = {
            toolName: name,
            name: asText(asset[TOOLS_KEYS.asset.name]),
            version: asText(asset[TOOLS_KEYS.asset.version]),
            url: asText(asset[TOOLS_KEYS.asset.url]),
            sha256: asText(asset[TOOLS_KEYS.asset.sha256]),
            kind: asText(asset[TOOLS_KEYS.asset.kind]),
            member: asText(asset[TOOLS_KEYS.asset.member]),
            memberSha256: asText(asset[TOOLS_KEYS.asset.memberSha256]),
            platform: asText(asset[TOOLS_KEYS.asset.platform]),
            present: Boolean(asset[TOOLS_KEYS.asset.present]),
            reason: asText(asset[TOOLS_KEYS.asset.reason]),
          };
          assets.push(mapped);
          return mapped;
        });

      const imagePresentRaw = row[TOOLS_KEYS.tool.imagePresent];
      const imagePresent =
        imagePresentRaw === true ? true : imagePresentRaw === false ? false : null;

      return {
        name,
        version: asText(row[TOOLS_KEYS.tool.version]),
        pinnedVersion: asText(row[TOOLS_KEYS.tool.pinnedVersion]),
        image: asText(row[TOOLS_KEYS.tool.image]),
        imagePresent,
        holder: asText(row[TOOLS_KEYS.tool.holder]).toLowerCase() || "unknown",
        holderName: asText(row[TOOLS_KEYS.tool.holderName]),
        binary: asText(row[TOOLS_KEYS.tool.binary]),
        pathAvailable: Boolean(row[TOOLS_KEYS.tool.pathAvailable]),
        mode: asText(row[TOOLS_KEYS.tool.mode]).toLowerCase() || "not available",
        reason: asText(row[TOOLS_KEYS.tool.reason]),
        optional: Boolean(row[TOOLS_KEYS.tool.optional]),
        containerOnly: Boolean(row[TOOLS_KEYS.tool.containerOnly]),
        approxSizeMb: finiteNumber(row[TOOLS_KEYS.tool.approxSizeMb]),
        sourceUrl: asText(row[TOOLS_KEYS.tool.sourceUrl]),
        assets: mappedAssets,
      };
    });

  return { runtime, tools, assets };
}

/**
 * Map Engine status, optional autostart metadata, and optional maintenance runs
 * from GET /api/v1/status (via STATUS_KEYS in status-model.js).
 *
 * `autostart` is the status model's own object: it carries `probeFailed` when the platform
 * could not answer, which the screen reads as "unknown" rather than as an absent entry.
 */
export function mapEnginePageStatus(statusDoc) {
  const base = mapStatusDocument(statusDoc);
  const engine = base.engine;

  return {
    engine,
    autostart: engine ? engine.autostart : null,
    maintenanceRuns: engine ? engine.maintenanceRuns : null,
  };
}

export function collectMissingToolNames(toolsModel) {
  const tools = toolsModel && Array.isArray(toolsModel.tools) ? toolsModel.tools : [];
  return tools
    .filter((row) => row && row.name && row.imagePresent === false)
    .map((row) => row.name);
}

export function collectMissingAssets(toolsModel) {
  const assets = toolsModel && Array.isArray(toolsModel.assets) ? toolsModel.assets : [];
  return assets.filter((row) => row && !row.present);
}

export function hasMissingToolsOrAssets(toolsModel) {
  return collectMissingToolNames(toolsModel).length > 0 || collectMissingAssets(toolsModel).length > 0;
}
