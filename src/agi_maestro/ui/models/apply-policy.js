/**
 * View-model mappings for the APPLY auto-approval policy (ADR 0019 §2.1, apply_policy.py).
 *
 * Wire field names match:
 * - GET /api/v1/apply-policy (and ?project=<key>): apply_policy.get_policy() / list_policies()
 * - POST /ui/api/ops/preview|commit with apply_policy.set / apply_policy.remove
 */

export const APPLY_POLICY_KEYS = Object.freeze({
  root: Object.freeze({
    projectKey: "project_key",
    effectivePolicy: "effective_policy",
    source: "source",
    stored: "stored",
    defaultPolicy: "default",
  }),
  storedEntry: Object.freeze({
    projectKey: "project_key",
    policy: "policy",
    updatedBy: "updated_by",
    updatedAt: "updated_at",
  }),
  policy: Object.freeze({
    enabled: "enabled",
    maxFindings: "max_findings",
    severities: "severities",
    categoriesAllow: "categories_allow",
    categoriesDeny: "categories_deny",
    checksAllow: "checks_allow",
    checksDeny: "checks_deny",
    evidenceClasses: "evidence_classes",
    pathsAllow: "paths_allow",
    pathsDeny: "paths_deny",
    maxChangedFiles: "max_changed_files",
    maxPerDay: "max_per_day",
    expiresAt: "expires_at",
    allowSingleModelVerification: "allow_single_model_verification",
    requireFamilyIndependence: "require_family_independence",
  }),
});

export const APPLY_POLICY_GLOBAL_KEY = "*";
export const APPLY_POLICY_SEVERITIES = Object.freeze(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]);
export const APPLY_POLICY_EVIDENCE_CLASSES = Object.freeze(["E1", "E2", "E3"]);
export const APPLY_POLICY_INT_MIN = 0;
export const APPLY_POLICY_INT_MAX = 1000;

export const DEFAULT_APPLY_POLICY = Object.freeze({
  enabled: false,
  maxFindings: 3,
  severities: Object.freeze(["LOW", "MEDIUM"]),
  categoriesAllow: Object.freeze([]),
  categoriesDeny: Object.freeze([]),
  checksAllow: Object.freeze([]),
  checksDeny: Object.freeze([]),
  evidenceClasses: Object.freeze(["E1", "E2", "E3"]),
  pathsAllow: Object.freeze([]),
  pathsDeny: Object.freeze([".github/**", "**/.env*", "**/*.pem", "**/*.key", "**/secrets/**"]),
  maxChangedFiles: 5,
  maxPerDay: 3,
  expiresAt: null,
  allowSingleModelVerification: false,
  requireFamilyIndependence: false,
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

function asInt(value, fallback) {
  return typeof value === "number" && Number.isInteger(value) ? value : fallback;
}

function asStringArray(value, fallback = []) {
  if (!Array.isArray(value)) {
    return [...fallback];
  }
  return value.map((item) => asText(item)).filter(Boolean);
}

export function mapPolicyFields(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return {
      ...DEFAULT_APPLY_POLICY,
      severities: [...DEFAULT_APPLY_POLICY.severities],
      categoriesAllow: [...DEFAULT_APPLY_POLICY.categoriesAllow],
      categoriesDeny: [...DEFAULT_APPLY_POLICY.categoriesDeny],
      checksAllow: [...DEFAULT_APPLY_POLICY.checksAllow],
      checksDeny: [...DEFAULT_APPLY_POLICY.checksDeny],
      evidenceClasses: [...DEFAULT_APPLY_POLICY.evidenceClasses],
      pathsAllow: [...DEFAULT_APPLY_POLICY.pathsAllow],
      pathsDeny: [...DEFAULT_APPLY_POLICY.pathsDeny],
    };
  }
  const K = APPLY_POLICY_KEYS.policy;
  const expiresRaw = obj[K.expiresAt];
  return {
    enabled: typeof obj[K.enabled] === "boolean" ? obj[K.enabled] : DEFAULT_APPLY_POLICY.enabled,
    maxFindings: asInt(obj[K.maxFindings], DEFAULT_APPLY_POLICY.maxFindings),
    severities: asStringArray(obj[K.severities], DEFAULT_APPLY_POLICY.severities).map((s) =>
      s.toUpperCase()
    ),
    categoriesAllow: asStringArray(obj[K.categoriesAllow], DEFAULT_APPLY_POLICY.categoriesAllow),
    categoriesDeny: asStringArray(obj[K.categoriesDeny], DEFAULT_APPLY_POLICY.categoriesDeny),
    checksAllow: asStringArray(obj[K.checksAllow], DEFAULT_APPLY_POLICY.checksAllow),
    checksDeny: asStringArray(obj[K.checksDeny], DEFAULT_APPLY_POLICY.checksDeny),
    evidenceClasses: asStringArray(
      obj[K.evidenceClasses],
      DEFAULT_APPLY_POLICY.evidenceClasses
    ).map((c) => c.toUpperCase()),
    pathsAllow: asStringArray(obj[K.pathsAllow], DEFAULT_APPLY_POLICY.pathsAllow),
    pathsDeny: asStringArray(obj[K.pathsDeny], DEFAULT_APPLY_POLICY.pathsDeny),
    maxChangedFiles: asInt(obj[K.maxChangedFiles], DEFAULT_APPLY_POLICY.maxChangedFiles),
    maxPerDay: asInt(obj[K.maxPerDay], DEFAULT_APPLY_POLICY.maxPerDay),
    expiresAt: typeof expiresRaw === "string" && expiresRaw.trim() ? expiresRaw.trim() : null,
    allowSingleModelVerification:
      typeof obj[K.allowSingleModelVerification] === "boolean"
        ? obj[K.allowSingleModelVerification]
        : DEFAULT_APPLY_POLICY.allowSingleModelVerification,
    requireFamilyIndependence:
      typeof obj[K.requireFamilyIndependence] === "boolean"
        ? obj[K.requireFamilyIndependence]
        : DEFAULT_APPLY_POLICY.requireFamilyIndependence,
  };
}

export function mapApplyPolicyDocument(doc, scopeProjectKey = null) {
  const targetKey = asText(scopeProjectKey) || APPLY_POLICY_GLOBAL_KEY;
  const root = asObject(doc);
  if (!root) {
    return {
      projectKey: targetKey,
      source: "default",
      hasStoredForScope: false,
      updatedBy: null,
      updatedAt: null,
      policy: mapPolicyFields(null),
    };
  }

  const storedList = Array.isArray(root[APPLY_POLICY_KEYS.root.stored])
    ? root[APPLY_POLICY_KEYS.root.stored].map((item) => asObject(item)).filter(Boolean)
    : [];
  const storedMatch = storedList.find(
    (entry) => asText(entry[APPLY_POLICY_KEYS.storedEntry.projectKey]) === targetKey
  );

  const effectiveObj = asObject(root[APPLY_POLICY_KEYS.root.effectivePolicy]);
  const directSource = asText(root[APPLY_POLICY_KEYS.root.source]);
  if (effectiveObj) {
    const hasStoredForScope = Boolean(storedMatch) || directSource === targetKey;
    return {
      projectKey: asText(root[APPLY_POLICY_KEYS.root.projectKey]) || targetKey,
      source: directSource || "default",
      hasStoredForScope,
      updatedBy: storedMatch ? asText(storedMatch[APPLY_POLICY_KEYS.storedEntry.updatedBy]) || null : null,
      updatedAt: storedMatch ? storedMatch[APPLY_POLICY_KEYS.storedEntry.updatedAt] || null : null,
      policy: mapPolicyFields(effectiveObj),
    };
  }

  if (storedMatch) {
    return {
      projectKey: targetKey,
      source: targetKey,
      hasStoredForScope: true,
      updatedBy: asText(storedMatch[APPLY_POLICY_KEYS.storedEntry.updatedBy]) || null,
      updatedAt: storedMatch[APPLY_POLICY_KEYS.storedEntry.updatedAt] || null,
      policy: mapPolicyFields(storedMatch[APPLY_POLICY_KEYS.storedEntry.policy]),
    };
  }

  if (targetKey !== APPLY_POLICY_GLOBAL_KEY) {
    const globalMatch = storedList.find(
      (entry) => asText(entry[APPLY_POLICY_KEYS.storedEntry.projectKey]) === APPLY_POLICY_GLOBAL_KEY
    );
    if (globalMatch) {
      return {
        projectKey: targetKey,
        source: APPLY_POLICY_GLOBAL_KEY,
        hasStoredForScope: false,
        updatedBy: asText(globalMatch[APPLY_POLICY_KEYS.storedEntry.updatedBy]) || null,
        updatedAt: globalMatch[APPLY_POLICY_KEYS.storedEntry.updatedAt] || null,
        policy: mapPolicyFields(globalMatch[APPLY_POLICY_KEYS.storedEntry.policy]),
      };
    }
  }

  const defaultObj = asObject(root[APPLY_POLICY_KEYS.root.defaultPolicy]);
  return {
    projectKey: targetKey,
    source: "default",
    hasStoredForScope: false,
    updatedBy: null,
    updatedAt: null,
    policy: mapPolicyFields(defaultObj),
  };
}

export function createApplyPolicyDraft(policyModel) {
  const p = policyModel && policyModel.policy ? policyModel.policy : mapPolicyFields(null);
  return {
    enabled: Boolean(p.enabled),
    maxFindingsText: String(p.maxFindings),
    maxChangedFilesText: String(p.maxChangedFiles),
    maxPerDayText: String(p.maxPerDay),
    severities: [...p.severities],
    categoriesAllow: [...p.categoriesAllow],
    categoriesDeny: [...p.categoriesDeny],
    checksAllow: [...p.checksAllow],
    checksDeny: [...p.checksDeny],
    evidenceClasses: [...p.evidenceClasses],
    pathsAllow: [...p.pathsAllow],
    pathsDeny: [...p.pathsDeny],
    expiresAtText: p.expiresAt || "",
    allowSingleModelVerification: Boolean(p.allowSingleModelVerification),
    requireFamilyIndependence: Boolean(p.requireFamilyIndependence),
  };
}

function parseBoundedInt(rawText) {
  const trimmed = asText(rawText);
  if (!trimmed) {
    return { ok: false, value: null };
  }
  const num = Number(trimmed);
  if (!Number.isInteger(num) || num < APPLY_POLICY_INT_MIN || num > APPLY_POLICY_INT_MAX) {
    return { ok: false, value: null };
  }
  return { ok: true, value: num };
}

export function validateApplyPolicyDraft(draft) {
  const errors = {};
  const maxFindings = parseBoundedInt(draft.maxFindingsText);
  if (!maxFindings.ok) {
    errors.max_findings = true;
  }
  const maxChangedFiles = parseBoundedInt(draft.maxChangedFilesText);
  if (!maxChangedFiles.ok) {
    errors.max_changed_files = true;
  }
  const maxPerDay = parseBoundedInt(draft.maxPerDayText);
  if (!maxPerDay.ok) {
    errors.max_per_day = true;
  }

  const expiresRaw = asText(draft.expiresAtText);
  let expiresAt = null;
  if (expiresRaw) {
    const ts = Date.parse(expiresRaw);
    if (Number.isNaN(ts)) {
      errors.expires_at = true;
    } else {
      expiresAt = expiresRaw;
    }
  }

  const wire = {
    enabled: Boolean(draft.enabled),
    max_findings: maxFindings.ok ? maxFindings.value : DEFAULT_APPLY_POLICY.maxFindings,
    max_changed_files: maxChangedFiles.ok ? maxChangedFiles.value : DEFAULT_APPLY_POLICY.maxChangedFiles,
    max_per_day: maxPerDay.ok ? maxPerDay.value : DEFAULT_APPLY_POLICY.maxPerDay,
    severities: (draft.severities || []).filter((s) => APPLY_POLICY_SEVERITIES.includes(s)),
    categories_allow: (draft.categoriesAllow || []).map((v) => asText(v)).filter(Boolean),
    categories_deny: (draft.categoriesDeny || []).map((v) => asText(v)).filter(Boolean),
    checks_allow: (draft.checksAllow || []).map((v) => asText(v)).filter(Boolean),
    checks_deny: (draft.checksDeny || []).map((v) => asText(v)).filter(Boolean),
    evidence_classes: (draft.evidenceClasses || []).filter((c) =>
      APPLY_POLICY_EVIDENCE_CLASSES.includes(c)
    ),
    paths_allow: (draft.pathsAllow || []).map((v) => asText(v)).filter(Boolean),
    paths_deny: (draft.pathsDeny || []).map((v) => asText(v)).filter(Boolean),
    expires_at: expiresAt,
    allow_single_model_verification: Boolean(draft.allowSingleModelVerification),
    require_family_independence: Boolean(draft.requireFamilyIndependence),
  };

  return {
    ok: Object.keys(errors).length === 0,
    errors,
    wire,
  };
}
