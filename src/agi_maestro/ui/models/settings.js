/**
 * View-model mapping for the Settings screen (/ui/settings) (ADR 0019 §2.3).
 *
 * Wire field names match the real builder:
 * - GET /api/v1/settings: EngineApi.settings_document() /
 *   gui_settings.settings_document()
 *
 * Supports both the full grouped contract (`groups`: keys | list | map) and
 * the flat `settings` list for backwards compatibility.
 */

export const SETTINGS_KEYS = Object.freeze({
  root: Object.freeze({
    settings: "settings",
    groups: "groups",
    count: "count",
  }),
  setting: Object.freeze({
    key: "key",
    value: "value",
    defaultValue: "default",
    source: "source",
    reason: "reason",
    setAt: "set_at",
    type: "type",
    applies: "applies",
    description: "description",
  }),
  settingBounds: Object.freeze({
    minimum: "minimum",
    maximum: "maximum",
  }),
  settingChoices: Object.freeze({
    choices: "choices",
  }),
});

export const SETTINGS_GROUPS_KEYS = Object.freeze({
  root: Object.freeze({
    groups: "groups",
  }),
  group: Object.freeze({
    table: "table",
    label: "label",
    kind: "kind",
  }),
  keysGroup: Object.freeze({
    settings: "settings",
  }),
  listGroup: Object.freeze({
    items: "items",
    itemSchema: "item_schema",
  }),
  mapGroup: Object.freeze({
    entries: "entries",
    entrySchema: "entry_schema",
  }),
  schemaField: Object.freeze({
    name: "name",
    type: "type",
    required: "required",
    description: "description",
  }),
  schemaFieldChoices: Object.freeze({
    choices: "choices",
  }),
});

export const SETTING_GROUP_KINDS = Object.freeze({
  KEYS: "keys",
  LIST: "list",
  MAP: "map",
});

export const SETTING_TYPES = Object.freeze({
  INTEGER: "integer",
  NUMBER: "number",
  BOOLEAN: "boolean",
  STRING: "string",
  CHOICE: "choice",
  STRING_LIST: "string_list",
  PATH: "path",
  URL: "url",
});

export const SETTINGS_GROUP_ORDER = Object.freeze([
  "engine",
  "audit",
  "limits",
  "learning",
  "notifications",
  "maintenance",
  "runtime",
  "retention",
  "ui",
  "paths",
  "policy",
  "repair",
  "advisor",
  "benchmark",
  "embeddings",
  "rubrics",
  "benchmarks",
  "ui_flows",
  "profiles",
  "budget",
  "quota.reserve",
  "backends",
]);

export const SETTINGS_GROUP_LABEL_KEYS = Object.freeze({
  engine: "settings.groupEngine",
  audit: "settings.groupAudit",
  limits: "settings.groupLimits",
  learning: "settings.groupLearning",
  notifications: "settings.groupNotifications",
  maintenance: "settings.groupMaintenance",
  runtime: "settings.groupRuntime",
  retention: "settings.groupRetention",
  ui: "settings.groupUi",
  paths: "settings.group.paths",
  discovery: "settings.group.discovery",
  policy: "settings.group.policy",
  repair: "settings.group.repair",
  upkeep: "settings.group.upkeep",
  update: "settings.group.update",
  tray: "settings.group.tray",
  advisor: "settings.group.advisor",
  benchmark: "settings.group.benchmark",
  embeddings: "settings.group.embeddings",
  rubrics: "settings.group.rubrics",
  benchmarks: "settings.group.benchmarks",
  ui_flows: "settings.group.ui_flows",
  profiles: "settings.group.profiles",
  budget: "settings.group.budget",
  quota: "settings.group.quota_reserve",
  "quota.reserve": "settings.group.quota_reserve",
  backends: "settings.group.backends",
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

export const SETTINGS_APPLIES = Object.freeze({
  ENGINE_RESTART: "engine_restart",
  IMMEDIATE: "immediate",
  NEXT_RUN: "next_run",
  NEXT_JOB: "next_job",
});

export function isPathOrUrlType(type) {
  const norm = asText(type).toLowerCase();
  return norm === SETTING_TYPES.PATH || norm === SETTING_TYPES.URL;
}

export function settingAppliesCatalogKey(applies) {
  switch (asText(applies).toLowerCase()) {
    case SETTINGS_APPLIES.ENGINE_RESTART:
      return "settings.appliesEngineRestart";
    case SETTINGS_APPLIES.IMMEDIATE:
      return "settings.appliesImmediate";
    case SETTINGS_APPLIES.NEXT_RUN:
      return "settings.appliesNextRun";
    case SETTINGS_APPLIES.NEXT_JOB:
      return "settings.appliesNextJob";
    default:
      return null;
  }
}

export function settingGroupLabelKey(table) {
  const norm = asText(table);
  if (!norm) {
    return null;
  }
  if (Object.prototype.hasOwnProperty.call(SETTINGS_GROUP_LABEL_KEYS, norm)) {
    return SETTINGS_GROUP_LABEL_KEYS[norm];
  }
  return null;
}

export function extractSettingChoices(doc, dottedKey) {
  const mapped = mapSettingsDocument(doc);
  const entry = mapped.settings.find((item) => item.key === dottedKey);
  return entry && Array.isArray(entry.choices) ? entry.choices : [];
}

export function extractSettingValue(doc, dottedKey) {
  const mapped = mapSettingsDocument(doc);
  const entry = mapped.settings.find((item) => item.key === dottedKey);
  return entry ? entry.value : undefined;
}

export function normalizeStringList(rawValue) {
  if (Array.isArray(rawValue)) {
    return rawValue.map((item) => asText(item)).filter(Boolean);
  }
  if (typeof rawValue === "string") {
    return rawValue
      .split(/[\n,]/)
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [];
}

export function parseSettingEditorValue(row, rawValue) {
  if (!row) {
    return { ok: false, errorKey: "settings.errorInvalidValue" };
  }
  const type = asText(row.type).toLowerCase();
  if (type === SETTING_TYPES.CHOICE || (row.choices && row.choices.length > 0)) {
    const val = String(rawValue ?? "").trim();
    if (!val || (!row.choices.includes(val) && val !== String(row.value ?? ""))) {
      return { ok: false, errorKey: "settings.errorInvalidChoice" };
    }
    return { ok: true, value: val };
  }
  if (type === SETTING_TYPES.BOOLEAN) {
    return { ok: true, value: Boolean(rawValue) };
  }
  if (type === SETTING_TYPES.STRING_LIST) {
    return { ok: true, value: normalizeStringList(rawValue) };
  }
  if (type === SETTING_TYPES.INTEGER || type === SETTING_TYPES.NUMBER) {
    const trimmed = asText(rawValue);
    if (!trimmed) {
      return { ok: false, errorKey: "settings.errorNumberRequired" };
    }
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed)) {
      return { ok: false, errorKey: "settings.errorNumberInvalid" };
    }
    if (type === SETTING_TYPES.INTEGER && !Number.isInteger(parsed)) {
      return { ok: false, errorKey: "settings.errorIntegerRequired" };
    }
    if (row.minimum !== null && row.minimum !== undefined && parsed < row.minimum) {
      return { ok: false, errorKey: "settings.errorNumberMin", params: { min: row.minimum } };
    }
    if (row.maximum !== null && row.maximum !== undefined && parsed > row.maximum) {
      return { ok: false, errorKey: "settings.errorNumberMax", params: { max: row.maximum } };
    }
    return { ok: true, value: parsed };
  }
  if (type === SETTING_TYPES.PATH || type === SETTING_TYPES.URL) {
    return { ok: true, value: asText(rawValue) };
  }
  return { ok: true, value: String(rawValue ?? "") };
}

export function parseSchemaFieldValue(fieldSpec, rawValue) {
  if (!fieldSpec) {
    return { ok: false, errorKey: "settings.errorInvalidValue" };
  }
  const type = asText(fieldSpec.type).toLowerCase() || SETTING_TYPES.STRING;
  const required = Boolean(fieldSpec.required);
  const choices = Array.isArray(fieldSpec.choices) ? fieldSpec.choices : [];

  if (type === SETTING_TYPES.BOOLEAN) {
    return { ok: true, value: Boolean(rawValue) };
  }
  if (type === SETTING_TYPES.STRING_LIST) {
    const list = normalizeStringList(rawValue);
    if (required && list.length === 0) {
      return { ok: false, errorKey: "settings.errorRequiredField" };
    }
    return { ok: true, value: list, omit: !required && list.length === 0 };
  }
  if (type === SETTING_TYPES.CHOICE || choices.length > 0) {
    const val = asText(rawValue);
    if (!val) {
      if (required) {
        return { ok: false, errorKey: "settings.errorRequiredField" };
      }
      return { ok: true, value: undefined, omit: true };
    }
    if (choices.length > 0 && !choices.includes(val)) {
      return { ok: false, errorKey: "settings.errorInvalidChoice" };
    }
    return { ok: true, value: val };
  }
  if (type === SETTING_TYPES.INTEGER || type === SETTING_TYPES.NUMBER) {
    const trimmed = asText(rawValue);
    if (!trimmed) {
      if (required) {
        return { ok: false, errorKey: "settings.errorNumberRequired" };
      }
      return { ok: true, value: undefined, omit: true };
    }
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed)) {
      return { ok: false, errorKey: "settings.errorNumberInvalid" };
    }
    if (type === SETTING_TYPES.INTEGER && !Number.isInteger(parsed)) {
      return { ok: false, errorKey: "settings.errorIntegerRequired" };
    }
    if (fieldSpec.minimum !== null && fieldSpec.minimum !== undefined && parsed < fieldSpec.minimum) {
      return { ok: false, errorKey: "settings.errorNumberMin", params: { min: fieldSpec.minimum } };
    }
    if (fieldSpec.maximum !== null && fieldSpec.maximum !== undefined && parsed > fieldSpec.maximum) {
      return { ok: false, errorKey: "settings.errorNumberMax", params: { max: fieldSpec.maximum } };
    }
    return { ok: true, value: parsed };
  }
  if (
    type === "object" ||
    type === "list" ||
    type === "json" ||
    type === "table" ||
    type === "table_list"
  ) {
    const trimmed = asText(rawValue);
    if (!trimmed) {
      if (required) {
        return { ok: false, errorKey: "settings.errorRequiredField" };
      }
      return { ok: true, value: undefined, omit: true };
    }
    try {
      const parsed = JSON.parse(trimmed);
      if (type === "table" && !asObject(parsed)) {
        return { ok: false, errorKey: "settings.errorJsonInvalid" };
      }
      if (
        type === "table_list" &&
        (!Array.isArray(parsed) || !parsed.every((item) => Boolean(asObject(item))))
      ) {
        return { ok: false, errorKey: "settings.errorJsonInvalid" };
      }
      return { ok: true, value: parsed };
    } catch {
      return { ok: false, errorKey: "settings.errorJsonInvalid" };
    }
  }
  const text = asText(rawValue);
  if (!text) {
    if (required) {
      return { ok: false, errorKey: "settings.errorRequiredField" };
    }
    return { ok: true, value: undefined, omit: true };
  }
  return { ok: true, value: text };
}

export function settingGroupKey(dottedKey) {
  const key = asText(dottedKey);
  const dotIdx = key.indexOf(".");
  if (dotIdx > 0) {
    return key.slice(0, dotIdx);
  }
  return "other";
}

export function settingLabelCatalogKey(dottedKey) {
  return `settings.key.${dottedKey}`;
}

/**
 * The catalog key of one setting's description: the server sends the English sentence, and the screen says it in the
 * owner's language when the catalog has it (ADR 0018).
 */
export function settingDescriptionCatalogKey(dottedKey) {
  return `settings.desc.${dottedKey}`;
}

/**
 * The catalog keys of one schema field's description, most specific first.
 *
 * A `list` or `map` group's schema is declared field by field, so `settings.fieldDesc.<table>.<field>` names it. The
 * `backends` schema is generated from the registry instead — one field per key a backend declares — so its
 * description is chosen by type, and `settings.fieldDesc.<table>.<type>` is the stable key that covers a key a
 * backend adds later.
 */
export function fieldDescriptionCatalogKeys(table, spec) {
  const tableId = asText(table);
  const name = asText(spec && spec.name);
  if (!tableId || !name) {
    return [];
  }
  const keys = [`settings.fieldDesc.${tableId}.${name}`];
  const type = asText(spec.type).toLowerCase();
  if (type) {
    keys.push(`settings.fieldDesc.${tableId}.${type}`);
  }
  return keys;
}

export function valuesDiffer(value, defaultValue) {
  if (value === defaultValue) {
    return false;
  }
  if (value === null || defaultValue === null || value === undefined || defaultValue === undefined) {
    return value !== defaultValue;
  }
  if (typeof value === "object" || typeof defaultValue === "object") {
    try {
      return JSON.stringify(value) !== JSON.stringify(defaultValue);
    } catch {
      return true;
    }
  }
  return value !== defaultValue;
}

function mapKeySetting(row, groupTable = null) {
  const key = asText(row[SETTINGS_KEYS.setting.key]);
  const value = row[SETTINGS_KEYS.setting.value];
  const defaultValue = row[SETTINGS_KEYS.setting.defaultValue];
  const minimum = finiteNumber(row[SETTINGS_KEYS.settingBounds.minimum]);
  const maximum = finiteNumber(row[SETTINGS_KEYS.settingBounds.maximum]);
  const rawChoices = row[SETTINGS_KEYS.settingChoices.choices];
  const choices = Array.isArray(rawChoices) ? rawChoices.map((v) => String(v)) : [];
  const rawType = asText(row[SETTINGS_KEYS.setting.type]).toLowerCase() || SETTING_TYPES.STRING;

  return {
    key,
    group: groupTable || settingGroupKey(key),
    value,
    defaultValue,
    source: asText(row[SETTINGS_KEYS.setting.source]).toLowerCase() || "default",
    // A value the program tuned for itself carries why it chose it and when (ADR 0025 §2).
    reason: asText(row[SETTINGS_KEYS.setting.reason]),
    setAt: asText(row[SETTINGS_KEYS.setting.setAt]) || null,
    type: rawType,
    applies: asText(row[SETTINGS_KEYS.setting.applies]).toLowerCase() || null,
    description: asText(row[SETTINGS_KEYS.setting.description]),
    minimum,
    maximum,
    choices,
    differsFromDefault: valuesDiffer(value, defaultValue),
  };
}

function mapSchemaFields(rawSchema) {
  if (!Array.isArray(rawSchema)) {
    return [];
  }
  return rawSchema
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((entry) => {
      const rawChoices = entry[SETTINGS_GROUPS_KEYS.schemaFieldChoices.choices];
      return {
        name: asText(entry[SETTINGS_GROUPS_KEYS.schemaField.name]),
        type: asText(entry[SETTINGS_GROUPS_KEYS.schemaField.type]).toLowerCase() || SETTING_TYPES.STRING,
        required: Boolean(entry[SETTINGS_GROUPS_KEYS.schemaField.required]),
        choices: Array.isArray(rawChoices) ? rawChoices.map((v) => String(v)) : [],
        description: asText(entry[SETTINGS_GROUPS_KEYS.schemaField.description]),
        minimum: finiteNumber(entry.minimum),
        maximum: finiteNumber(entry.maximum),
      };
    })
    .filter((f) => Boolean(f.name));
}

function normalizeGroupKind(rawKind, rawGroup) {
  const lowered = asText(rawKind).toLowerCase();
  if (
    lowered === SETTING_GROUP_KINDS.KEYS ||
    lowered === SETTING_GROUP_KINDS.LIST ||
    lowered === SETTING_GROUP_KINDS.MAP
  ) {
    return lowered;
  }
  if (Array.isArray(rawGroup[SETTINGS_GROUPS_KEYS.listGroup.items])) {
    return SETTING_GROUP_KINDS.LIST;
  }
  if (asObject(rawGroup[SETTINGS_GROUPS_KEYS.mapGroup.entries])) {
    return SETTING_GROUP_KINDS.MAP;
  }
  return SETTING_GROUP_KINDS.KEYS;
}

export function filterSettingsGroups(groups, query, resolveLabel) {
  const needle = asText(query).toLowerCase();
  if (!needle) {
    return groups;
  }
  const filtered = [];
  for (const group of groups || []) {
    const groupText = `${group.table} ${group.label} ${resolveLabel ? resolveLabel(group) : ""}`.toLowerCase();
    const groupMatches = groupText.includes(needle);

    if (group.kind === SETTING_GROUP_KINDS.KEYS) {
      const matchingSettings = group.items.filter((row) => {
        const label = resolveLabel ? resolveLabel(null, row.key) : "";
        const haystack = `${row.key} ${label} ${row.description || ""}`.toLowerCase();
        return haystack.includes(needle);
      });
      if (matchingSettings.length > 0) {
        filtered.push({
          ...group,
          items: matchingSettings,
          settings: matchingSettings,
        });
      } else if (groupMatches) {
        filtered.push(group);
      }
      continue;
    }

    if (group.kind === SETTING_GROUP_KINDS.LIST) {
      const schemaText = group.itemSchema
        .map((f) => `${f.name} ${f.description}`)
        .join(" ")
        .toLowerCase();
      const matchingItems = group.listItems.filter((item) => {
        try {
          return JSON.stringify(item).toLowerCase().includes(needle);
        } catch {
          return false;
        }
      });
      if (groupMatches || schemaText.includes(needle)) {
        filtered.push(group);
      } else if (matchingItems.length > 0) {
        filtered.push({
          ...group,
          listItems: matchingItems,
        });
      }
      continue;
    }

    if (group.kind === SETTING_GROUP_KINDS.MAP) {
      const schemaText = group.entrySchema
        .map((f) => `${f.name} ${f.description}`)
        .join(" ")
        .toLowerCase();
      const matchingEntries = {};
      let matchCount = 0;
      for (const [entryKey, entryVal] of Object.entries(group.entries || {})) {
        let entryText = entryKey.toLowerCase();
        try {
          entryText += ` ${JSON.stringify(entryVal).toLowerCase()}`;
        } catch {
          // Ignore non-serializable values.
        }
        if (entryText.includes(needle)) {
          matchingEntries[entryKey] = entryVal;
          matchCount += 1;
        }
      }
      if (groupMatches || schemaText.includes(needle)) {
        filtered.push(group);
      } else if (matchCount > 0) {
        filtered.push({
          ...group,
          entries: matchingEntries,
        });
      }
    }
  }
  return filtered;
}

export function mapSettingsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return { settings: [], groups: [], count: 0, modifiedCount: 0 };
  }

  const rawGroups = Array.isArray(root[SETTINGS_GROUPS_KEYS.root.groups])
    ? root[SETTINGS_GROUPS_KEYS.root.groups]
    : null;

  if (rawGroups && rawGroups.length > 0) {
    const allKeySettings = [];
    const groups = rawGroups
      .map((item) => asObject(item))
      .filter(Boolean)
      .map((rawGroup) => {
        const table = asText(rawGroup[SETTINGS_GROUPS_KEYS.group.table]);
        const label = asText(rawGroup[SETTINGS_GROUPS_KEYS.group.label]) || table;
        const kind = normalizeGroupKind(rawGroup[SETTINGS_GROUPS_KEYS.group.kind], rawGroup);

        if (kind === SETTING_GROUP_KINDS.LIST) {
          const listItems = Array.isArray(rawGroup[SETTINGS_GROUPS_KEYS.listGroup.items])
            ? rawGroup[SETTINGS_GROUPS_KEYS.listGroup.items]
                .map((entry) => asObject(entry))
                .filter(Boolean)
            : [];
          const itemSchema = mapSchemaFields(rawGroup[SETTINGS_GROUPS_KEYS.listGroup.itemSchema]);
          return {
            id: table,
            table,
            label,
            kind,
            items: [],
            settings: [],
            listItems,
            itemSchema,
            entries: {},
            entrySchema: [],
            entryCount: listItems.length,
            modifiedCount: 0,
          };
        }

        if (kind === SETTING_GROUP_KINDS.MAP) {
          const rawEntries = asObject(rawGroup[SETTINGS_GROUPS_KEYS.mapGroup.entries]) || {};
          const entries = {};
          for (const [k, v] of Object.entries(rawEntries)) {
            const obj = asObject(v);
            if (obj) {
              entries[k] = obj;
            }
          }
          const entrySchema = mapSchemaFields(rawGroup[SETTINGS_GROUPS_KEYS.mapGroup.entrySchema]);
          return {
            id: table,
            table,
            label,
            kind,
            items: [],
            settings: [],
            listItems: [],
            itemSchema: [],
            entries,
            entrySchema,
            entryCount: Object.keys(entries).length,
            modifiedCount: 0,
          };
        }

        const rawKeySettings = Array.isArray(rawGroup[SETTINGS_GROUPS_KEYS.keysGroup.settings])
          ? rawGroup[SETTINGS_GROUPS_KEYS.keysGroup.settings]
          : [];
        const mappedSettings = rawKeySettings
          .map((item) => asObject(item))
          .filter(Boolean)
          .map((row) => mapKeySetting(row, table));
        for (const s of mappedSettings) {
          allKeySettings.push(s);
        }
        return {
          id: table,
          table,
          label,
          kind: SETTING_GROUP_KINDS.KEYS,
          items: mappedSettings,
          settings: mappedSettings,
          listItems: [],
          itemSchema: [],
          entries: {},
          entrySchema: [],
          entryCount: mappedSettings.length,
          modifiedCount: mappedSettings.filter((s) => s.differsFromDefault).length,
        };
      })
      .filter((g) => Boolean(g.table));

    const modifiedCount = allKeySettings.filter((item) => item.differsFromDefault).length;
    const count = finiteNumber(root[SETTINGS_KEYS.root.count]);
    return {
      settings: allKeySettings,
      groups,
      count: count !== null ? count : allKeySettings.length,
      modifiedCount,
    };
  }

  // Fallback for legacy flat settings document.
  const rawList = Array.isArray(root[SETTINGS_KEYS.root.settings])
    ? root[SETTINGS_KEYS.root.settings]
    : [];

  const settings = rawList
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => mapKeySetting(row));

  const groupMap = new Map();
  for (const item of settings) {
    if (!groupMap.has(item.group)) {
      groupMap.set(item.group, []);
    }
    groupMap.get(item.group).push(item);
  }

  const orderedGroupIds = [];
  for (const gid of SETTINGS_GROUP_ORDER) {
    if (groupMap.has(gid)) {
      orderedGroupIds.push(gid);
    }
  }
  for (const gid of groupMap.keys()) {
    if (!orderedGroupIds.includes(gid)) {
      orderedGroupIds.push(gid);
    }
  }

  const groups = orderedGroupIds.map((id) => {
    const items = groupMap.get(id);
    return {
      id,
      table: id,
      label: id,
      kind: SETTING_GROUP_KINDS.KEYS,
      items,
      settings: items,
      listItems: [],
      itemSchema: [],
      entries: {},
      entrySchema: [],
      entryCount: items.length,
      modifiedCount: items.filter((s) => s.differsFromDefault).length,
    };
  });

  const count = finiteNumber(root[SETTINGS_KEYS.root.count]);
  const modifiedCount = settings.filter((item) => item.differsFromDefault).length;

  return {
    settings,
    groups,
    count: count !== null ? count : settings.length,
    modifiedCount,
  };
}
