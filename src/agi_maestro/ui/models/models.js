/**
 * View-model mappings for the Models and agents screen (/ui/models).
 *
 * Wire field names match the real builders:
 * - GET /api/v1/models: model_catalog.catalog_overview() / routing_table_health() /
 *   measurement_overview() / RoutingTable.to_dict() / model_probes.probe_summary()
 * - GET /api/v1/agents: mcp_server._handle_agimaestro_agents_overview() /
 *   discovery.snapshot_to_dict() / advisor.AdvisorStatus.to_dict()
 */

export const MODELS_KEYS = Object.freeze({
  root: Object.freeze({
    catalogVersion: "catalog_version",
    host: "host",
    routingTable: "routing_table",
    tableHealth: "table_health",
    catalog: "catalog",
    measurements: "measurements",
    dispatchBackends: "dispatch_backends",
    proposal: "proposal",
    review: "review",
    history: "history",
    autoApprove: "auto_approve",
    routingCandidates: "routing_candidates",
  }),
  proposal: Object.freeze({
    versionId: "version_id",
    createdAt: "created_at",
    baseVersion: "base_version",
    assignments: "assignments",
    changes: "changes",
    approval: "approval",
  }),
  proposalChange: Object.freeze({
    tier: "tier",
    from: "from",
    to: "to",
  }),
  historyEntry: Object.freeze({
    versionId: "version_id",
    status: "status",
    assignments: "assignments",
    createdAt: "created_at",
    decidedAt: "decided_at",
    decidedBy: "decided_by",
    decisionNote: "decision_note",
  }),
  autoApprove: Object.freeze({
    enabled: "enabled",
    lastAutoApproval: "last_auto_approval",
  }),
  routingTable: Object.freeze({
    host: "host",
    version: "version",
    source: "source",
    approvedBy: "approved_by",
    approvedAt: "approved_at",
    assignments: "assignments",
    candidates: "candidates",
  }),
  tableHealth: Object.freeze({
    status: "status",
    host: "host",
    tableVersion: "table_version",
    missingModels: "missing_models",
    tiers: "tiers",
  }),
  healthTier: Object.freeze({
    tier: "tier",
    model: "model",
    inCatalog: "in_catalog",
    policyViolation: "policy_violation",
    candidates: "candidates",
  }),
  healthCandidate: Object.freeze({
    ref: "ref",
    family: "family",
    inCatalog: "in_catalog",
    policyViolation: "policy_violation",
    advisorReason: "advisor_reason",
  }),
  catalog: Object.freeze({
    backend: "backend",
    snapshotId: "snapshot_id",
    observedAt: "observed_at",
    modelCount: "model_count",
    lastCheckedAt: "last_checked_at",
    lastStatus: "last_status",
    lastError: "last_error",
    consecutiveErrors: "consecutive_errors",
    models: "models",
  }),
  catalogModel: Object.freeze({
    slug: "slug",
    displayModelName: "display_model_name",
    family: "family",
    effort: "effort",
    dispatchAllowedByPolicy: "dispatch_allowed_by_policy",
    tier: "tier",
    probe: "probe",
  }),
  probe: Object.freeze({
    status: "status",
    score: "score",
    recall: "recall",
    precision: "precision",
    fabricatedCount: "fabricated_count",
    latencySeconds: "latency_seconds",
    probedAt: "probed_at",
  }),
  measurement: Object.freeze({
    complete: "complete",
    findAccuracy: "find_accuracy",
    verifyAccuracy: "verify_accuracy",
    measuredAt: "measured_at",
  }),
  dispatchBackend: Object.freeze({
    backend: "backend",
    available: "available",
    detail: "detail",
  }),
  // The edit mode's candidate list (model_routing_proposals.routing_candidates): the models the proposal engine
  // would accept for a tier, with the facts the screen shows next to each, and the owner's pins as written.
  routingCandidates: Object.freeze({
    snapshotTakenAt: "snapshot_taken_at",
    candidates: "candidates",
    pins: "pins",
    error: "error",
  }),
  routingCandidate: Object.freeze({
    ref: "ref",
    family: "family",
    index: "index",
    indexLevel: "index_level",
    latencySeconds: "latency_seconds",
    tokensPerCall: "tokens_per_call",
    quotaPool: "quota_pool",
    quotaPercentLeft: "quota_percent_left",
    findAccuracy: "find_accuracy",
    verifyAccuracy: "verify_accuracy",
    line: "line",
    effort: "effort",
  }),
});

export const AGENTS_KEYS = Object.freeze({
  root: Object.freeze({
    snapshot: "snapshot",
    advisor: "advisor",
    hint: "hint",
  }),
  snapshot: Object.freeze({
    takenAt: "taken_at",
    host: "host",
    backends: "backends",
    models: "models",
    quota: "quota",
    eligibility: "eligibility",
  }),
  host: Object.freeze({
    os: "os",
    cpuCount: "cpu_count",
    memoryBytes: "memory_bytes",
    dataDir: "data_dir",
  }),
  backend: Object.freeze({
    backend: "backend",
    installed: "installed",
    executable: "executable",
    version: "version",
    loggedIn: "logged_in",
    plan: "plan",
    features: "features",
    notes: "notes",
    lastCheckedAt: "last_checked_at",
    updatedFrom: "updated_from",
  }),
  model: Object.freeze({
    ref: "ref",
    backend: "backend",
    providerModelId: "provider_model_id",
    family: "family",
    line: "line",
    effort: "effort",
    contextTokens: "context_tokens",
    priceIn: "price_usd_per_mtok_in",
    priceOut: "price_usd_per_mtok_out",
    quotaPool: "quota_pool",
  }),
  quota: Object.freeze({
    backend: "backend",
    pool: "pool",
    window: "window",
    percentLeft: "percent_left",
    resetsAt: "resets_at",
    source: "source",
  }),
  eligibility: Object.freeze({
    ref: "ref",
    state: "state",
    reason: "reason",
    detail: "detail",
  }),
  advisor: Object.freeze({
    backend: "backend",
    model: "model",
    candidate: "candidate",
    reason: "reason",
    quota: "quota",
    snapshotTakenAt: "snapshot_taken_at",
  }),
  advisorQuota: Object.freeze({
    pool: "pool",
    percentLeft: "percent_left",
    resetsAt: "resets_at",
    source: "source",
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

function asStringList(value) {
  if (Array.isArray(value)) {
    return value.map((item) => asText(item)).filter(Boolean);
  }
  const single = asText(value);
  return single ? [single] : [];
}

function mapAssignmentsMap(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return {};
  }
  const out = {};
  for (const [tier, refs] of Object.entries(obj)) {
    const key = asText(tier);
    if (key) {
      out[key] = asStringList(refs);
    }
  }
  return out;
}

function mapPendingProposal(raw) {
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const versionId = asText(obj[MODELS_KEYS.proposal.versionId]);
  if (!versionId) {
    return null;
  }
  const rawChanges = Array.isArray(obj[MODELS_KEYS.proposal.changes])
    ? obj[MODELS_KEYS.proposal.changes]
    : [];
  const changes = rawChanges
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((c) => ({
      tier: asText(c[MODELS_KEYS.proposalChange.tier]),
      from: asStringList(c[MODELS_KEYS.proposalChange.from]),
      to: asStringList(c[MODELS_KEYS.proposalChange.to]),
    }));

  return {
    versionId,
    createdAt: obj[MODELS_KEYS.proposal.createdAt] || null,
    baseVersion: asText(obj[MODELS_KEYS.proposal.baseVersion]) || null,
    assignments: mapAssignmentsMap(obj[MODELS_KEYS.proposal.assignments]),
    changes,
    approval: asText(obj[MODELS_KEYS.proposal.approval]),
  };
}

function mapHistoryEntries(rawList) {
  if (!Array.isArray(rawList)) {
    return [];
  }
  return rawList
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((row) => ({
      versionId: asText(row[MODELS_KEYS.historyEntry.versionId]),
      status: asText(row[MODELS_KEYS.historyEntry.status]).toUpperCase(),
      assignments: mapAssignmentsMap(row[MODELS_KEYS.historyEntry.assignments]),
      createdAt: row[MODELS_KEYS.historyEntry.createdAt] || null,
      decidedAt: row[MODELS_KEYS.historyEntry.decidedAt] || null,
      decidedBy: asText(row[MODELS_KEYS.historyEntry.decidedBy]) || null,
      decisionNote: asText(row[MODELS_KEYS.historyEntry.decisionNote]) || "",
    }))
    .filter((entry) => Boolean(entry.versionId));
}

function mapAutoApproveSummary(raw) {
  if (typeof raw === "boolean") {
    return { enabled: raw, lastAutoApproval: null };
  }
  const obj = asObject(raw);
  if (!obj) {
    return null;
  }
  const enabledRaw = obj[MODELS_KEYS.autoApprove.enabled];
  if (typeof enabledRaw !== "boolean") {
    return null;
  }
  return {
    enabled: enabledRaw,
    lastAutoApproval: asObject(obj[MODELS_KEYS.autoApprove.lastAutoApproval]),
  };
}

export function extractStatusAutoApprove(statusDoc) {
  const root = asObject(statusDoc);
  const models = root ? asObject(root.models) : null;
  if (!models) {
    return null;
  }
  return mapAutoApproveSummary(models[MODELS_KEYS.root.autoApprove]);
}

/** The empty answer of the edit mode's candidate list: no snapshot, no candidate, no pin. */
export function emptyRoutingCandidates() {
  return { snapshotTakenAt: null, candidates: [], pins: {}, error: null };
}

/**
 * Read `routing_candidates` (model_routing_proposals.routing_candidates): the models the edit mode may offer.
 *
 * A candidate is offered only when the server already decided it may run (ACTIVE in the latest discovery snapshot
 * and allowed by the policy — measured or not, ADR 0024 §4), so the screen never offers a model the proposal or the
 * approval would refuse. The pins travel with it, in the order the owner wrote them.
 */
export function mapRoutingCandidates(raw) {
  const root = asObject(raw);
  if (!root) {
    return emptyRoutingCandidates();
  }
  const candidates = (Array.isArray(root[MODELS_KEYS.routingCandidates.candidates])
    ? root[MODELS_KEYS.routingCandidates.candidates]
    : []
  )
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((entry) => ({
      ref: asText(entry[MODELS_KEYS.routingCandidate.ref]),
      family: asText(entry[MODELS_KEYS.routingCandidate.family]),
      index: finiteNumber(entry[MODELS_KEYS.routingCandidate.index]),
      indexLevel: asText(entry[MODELS_KEYS.routingCandidate.indexLevel]),
      latencySeconds: finiteNumber(entry[MODELS_KEYS.routingCandidate.latencySeconds]),
      tokensPerCall: finiteNumber(entry[MODELS_KEYS.routingCandidate.tokensPerCall]),
      quotaPool: asText(entry[MODELS_KEYS.routingCandidate.quotaPool]),
      quotaPercentLeft: finiteNumber(entry[MODELS_KEYS.routingCandidate.quotaPercentLeft]),
      findAccuracy: finiteNumber(entry[MODELS_KEYS.routingCandidate.findAccuracy]),
      verifyAccuracy: finiteNumber(entry[MODELS_KEYS.routingCandidate.verifyAccuracy]),
      line: asText(entry[MODELS_KEYS.routingCandidate.line]),
      effort: asText(entry[MODELS_KEYS.routingCandidate.effort]),
    }))
    .filter((entry) => Boolean(entry.ref));
  const pins = {};
  const rawPins = asObject(root[MODELS_KEYS.routingCandidates.pins]) || {};
  for (const [tier, refs] of Object.entries(rawPins)) {
    pins[asText(tier)] = asStringList(refs);
  }
  return {
    snapshotTakenAt: root[MODELS_KEYS.routingCandidates.snapshotTakenAt] || null,
    candidates,
    pins,
    error: asText(root[MODELS_KEYS.routingCandidates.error]) || null,
  };
}

/**
 * The edit mode's starting table: per tier, the candidates the table holds now, each marked with whether the owner
 * pinned it. A tier the table does not hold yet starts from its pins, so the screen always shows something editable.
 */
export function initialRoutingEditTable(assignments, pins, tiers) {
  const table = {};
  const assignmentMap = asObject(assignments) || {};
  const pinMap = asObject(pins) || {};
  for (const tier of tiers) {
    const assigned = asStringList(assignmentMap[tier]);
    const pinned = asStringList(pinMap[tier]);
    const seen = new Set();
    const entries = [];
    for (const ref of [...pinned, ...assigned]) {
      const key = ref.toLowerCase();
      if (!key || seen.has(key)) {
        continue;
      }
      seen.add(key);
      entries.push({ ref, pinned: pinned.some((one) => one.toLowerCase() === key) });
    }
    table[tier] = entries;
  }
  return table;
}

/** The refs of one tier's edited candidates, in order. */
export function routingTierRefs(entries) {
  return (Array.isArray(entries) ? entries : [])
    .map((entry) => asText(entry && entry.ref))
    .filter(Boolean);
}

/** The pins the edit mode would save: every tier's candidates the owner marked as pinned, in order. */
export function routingEditPins(editTable) {
  const table = {};
  for (const [tier, entries] of Object.entries(asObject(editTable) || {})) {
    table[tier] = (Array.isArray(entries) ? entries : [])
      .filter((entry) => entry && entry.pinned)
      .map((entry) => asText(entry.ref))
      .filter(Boolean);
  }
  return table;
}

/**
 * The tiers whose edited candidates differ from the active table, in order: what `routing.table.apply` sends.
 *
 * An untouched tier is left out, so the operation never asks the owner to confirm a tier they did not change.
 */
export function routingEditChanges(editTable, assignments) {
  const changed = {};
  const assignmentMap = asObject(assignments) || {};
  for (const [tier, entries] of Object.entries(asObject(editTable) || {})) {
    const refs = routingTierRefs(entries);
    const current = asStringList(assignmentMap[tier]);
    if (refs.length === 0) {
      continue;
    }
    if (refs.length !== current.length || refs.some((ref, index) => ref !== current[index])) {
      changed[tier] = refs;
    }
  }
  return changed;
}

/** The candidates that may be added to one tier: every eligible model its list does not hold yet. */
export function routingCandidatesToAdd(candidates, entries) {
  const taken = new Set(routingTierRefs(entries).map((ref) => ref.toLowerCase()));
  return (Array.isArray(candidates) ? candidates : []).filter(
    (candidate) => candidate && candidate.ref && !taken.has(candidate.ref.toLowerCase())
  );
}

export function mapModelsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      host: "",
      routingTable: null,
      tableHealth: { status: "UNKNOWN", missingModels: [], tiers: [] },
      catalog: null,
      measurements: new Map(),
      dispatchBackends: [],
      proposal: null,
      review: null,
      hasProposal: false,
      history: [],
      autoApprove: null,
      routingCandidates: emptyRoutingCandidates(),
    };
  }

  const rawTable = asObject(root[MODELS_KEYS.root.routingTable]);
  const routingTable = rawTable && asObject(rawTable[MODELS_KEYS.routingTable.assignments])
    ? {
        host: asText(rawTable[MODELS_KEYS.routingTable.host]),
        version: asText(rawTable[MODELS_KEYS.routingTable.version]),
        source: asText(rawTable[MODELS_KEYS.routingTable.source]),
        approvedBy: asText(rawTable[MODELS_KEYS.routingTable.approvedBy]),
        approvedAt: rawTable[MODELS_KEYS.routingTable.approvedAt] || null,
        // The tier -> ordered refs the table holds now: the edit mode compares against it, so "Apply once" offers
        // only the tiers that really changed (ADR 0011 §11).
        assignments: mapAssignmentsMap(rawTable[MODELS_KEYS.routingTable.assignments]),
      }
    : null;

  const rawHealth = asObject(root[MODELS_KEYS.root.tableHealth]) || {};
  const rawTiers = Array.isArray(rawHealth[MODELS_KEYS.tableHealth.tiers])
    ? rawHealth[MODELS_KEYS.tableHealth.tiers]
    : [];
  const tiers = rawTiers
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((tier) => {
      const rawCandidates = Array.isArray(tier[MODELS_KEYS.healthTier.candidates])
        ? tier[MODELS_KEYS.healthTier.candidates]
        : [];
      const candidates = rawCandidates
        .map((c) => asObject(c))
        .filter(Boolean)
        .map((c) => ({
          ref: asText(c[MODELS_KEYS.healthCandidate.ref]),
          family: asText(c[MODELS_KEYS.healthCandidate.family]),
          inCatalog: c[MODELS_KEYS.healthCandidate.inCatalog],
          policyViolation: asText(c[MODELS_KEYS.healthCandidate.policyViolation]) || null,
          advisorReason: asText(c[MODELS_KEYS.healthCandidate.advisorReason]) || "",
        }));
      return {
        tier: asText(tier[MODELS_KEYS.healthTier.tier]),
        model: asText(tier[MODELS_KEYS.healthTier.model]),
        inCatalog: tier[MODELS_KEYS.healthTier.inCatalog],
        policyViolation: asText(tier[MODELS_KEYS.healthTier.policyViolation]) || null,
        candidates,
      };
    });

  const tableHealth = {
    status: asText(rawHealth[MODELS_KEYS.tableHealth.status]).toUpperCase() || "UNKNOWN",
    tableVersion: asText(rawHealth[MODELS_KEYS.tableHealth.tableVersion]),
    missingModels: Array.isArray(rawHealth[MODELS_KEYS.tableHealth.missingModels])
      ? rawHealth[MODELS_KEYS.tableHealth.missingModels].map((m) => String(m))
      : [],
    tiers,
  };

  const rawMeasurements = asObject(root[MODELS_KEYS.root.measurements]) || {};
  const measurements = new Map();
  for (const [slug, rawM] of Object.entries(rawMeasurements)) {
    const m = asObject(rawM);
    if (!m) {
      continue;
    }
    measurements.set(slug, {
      complete: Boolean(m[MODELS_KEYS.measurement.complete]),
      findAccuracy: finiteNumber(m[MODELS_KEYS.measurement.findAccuracy]),
      verifyAccuracy: finiteNumber(m[MODELS_KEYS.measurement.verifyAccuracy]),
      measuredAt: m[MODELS_KEYS.measurement.measuredAt] || null,
    });
  }

  const rawCatalog = asObject(root[MODELS_KEYS.root.catalog]);
  let catalog = null;
  if (rawCatalog) {
    const rawModels = Array.isArray(rawCatalog[MODELS_KEYS.catalog.models])
      ? rawCatalog[MODELS_KEYS.catalog.models]
      : [];
    const models = rawModels
      .map((item) => asObject(item))
      .filter(Boolean)
      .map((entry) => {
        const slug = asText(entry[MODELS_KEYS.catalogModel.slug]);
        const rawProbe = asObject(entry[MODELS_KEYS.catalogModel.probe]);
        return {
          slug,
          displayModelName: asText(entry[MODELS_KEYS.catalogModel.displayModelName]) || slug,
          family: asText(entry[MODELS_KEYS.catalogModel.family]),
          effort: asText(entry[MODELS_KEYS.catalogModel.effort]),
          dispatchAllowedByPolicy: Boolean(entry[MODELS_KEYS.catalogModel.dispatchAllowedByPolicy]),
          tier: asText(entry[MODELS_KEYS.catalogModel.tier]) || null,
          probe: rawProbe
            ? {
                status: asText(rawProbe[MODELS_KEYS.probe.status]),
                score: finiteNumber(rawProbe[MODELS_KEYS.probe.score]),
                recall: finiteNumber(rawProbe[MODELS_KEYS.probe.recall]),
                precision: finiteNumber(rawProbe[MODELS_KEYS.probe.precision]),
                fabricatedCount: finiteNumber(rawProbe[MODELS_KEYS.probe.fabricatedCount]),
                latencySeconds: finiteNumber(rawProbe[MODELS_KEYS.probe.latencySeconds]),
                probedAt: rawProbe[MODELS_KEYS.probe.probedAt] || null,
              }
            : null,
          measurement: measurements.get(slug) || null,
        };
      });

    catalog = {
      backend: asText(rawCatalog[MODELS_KEYS.catalog.backend]),
      snapshotId: asText(rawCatalog[MODELS_KEYS.catalog.snapshotId]) || null,
      observedAt: rawCatalog[MODELS_KEYS.catalog.observedAt] || null,
      modelCount: finiteNumber(rawCatalog[MODELS_KEYS.catalog.modelCount]) ?? models.length,
      lastCheckedAt: rawCatalog[MODELS_KEYS.catalog.lastCheckedAt] || null,
      lastStatus: asText(rawCatalog[MODELS_KEYS.catalog.lastStatus]),
      lastError: asText(rawCatalog[MODELS_KEYS.catalog.lastError]),
      consecutiveErrors: finiteNumber(rawCatalog[MODELS_KEYS.catalog.consecutiveErrors]) ?? 0,
      models,
    };
  }

  const dispatchBackends = (Array.isArray(root[MODELS_KEYS.root.dispatchBackends])
    ? root[MODELS_KEYS.root.dispatchBackends]
    : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((b) => ({
      backend: asText(b[MODELS_KEYS.dispatchBackend.backend]),
      available: Boolean(b[MODELS_KEYS.dispatchBackend.available]),
      detail: asText(b[MODELS_KEYS.dispatchBackend.detail]),
    }));

  const proposal = mapPendingProposal(root[MODELS_KEYS.root.proposal]);
  const rawReview = asObject(root[MODELS_KEYS.root.review]);
  const review = rawReview && asText(rawReview.review_id)
    ? {
        reviewId: asText(rawReview.review_id),
        createdAt: rawReview.created_at || null,
        status: asText(rawReview.status).toUpperCase(),
        reasons: asStringList(rawReview.reasons),
        notes: asText(rawReview.notes),
        backend: asText(rawReview.backend) || null,
        model: asText(rawReview.model) || null,
        error: asText(rawReview.error) || null,
        applied: asText(rawReview.applied) || null,
      }
    : null;
  const rawHistory = Array.isArray(root[MODELS_KEYS.root.history])
    ? root[MODELS_KEYS.root.history]
    : Array.isArray(root.table_history)
      ? root.table_history
      : Array.isArray(root.versions)
        ? root.versions
        : [];
  const history = mapHistoryEntries(rawHistory);
  const autoApprove = mapAutoApproveSummary(root[MODELS_KEYS.root.autoApprove]);

  return {
    host: asText(root[MODELS_KEYS.root.host]),
    routingTable,
    tableHealth,
    catalog,
    measurements,
    dispatchBackends,
    proposal,
    review,
    hasProposal: Boolean(proposal),
    history,
    autoApprove,
    routingCandidates: mapRoutingCandidates(root[MODELS_KEYS.root.routingCandidates]),
  };
}

export function mapAgentsDocument(doc) {
  const root = asObject(doc);
  if (!root) {
    return {
      snapshot: null,
      advisor: { backend: null, model: null, candidate: false, reason: "", quota: [], snapshotTakenAt: null },
      hint: "",
    };
  }

  const rawAdvisor = asObject(root[AGENTS_KEYS.root.advisor]) || {};
  const advisorQuota = (Array.isArray(rawAdvisor[AGENTS_KEYS.advisor.quota])
    ? rawAdvisor[AGENTS_KEYS.advisor.quota]
    : [])
    .map((item) => asObject(item))
    .filter(Boolean)
    .map((q) => ({
      pool: asText(q[AGENTS_KEYS.advisorQuota.pool]),
      percentLeft: finiteNumber(q[AGENTS_KEYS.advisorQuota.percentLeft]),
      resetsAt: q[AGENTS_KEYS.advisorQuota.resetsAt] || null,
      source: asText(q[AGENTS_KEYS.advisorQuota.source]),
    }));

  const advisor = {
    backend: asText(rawAdvisor[AGENTS_KEYS.advisor.backend]) || null,
    model: asText(rawAdvisor[AGENTS_KEYS.advisor.model]) || null,
    candidate: Boolean(rawAdvisor[AGENTS_KEYS.advisor.candidate]),
    reason: asText(rawAdvisor[AGENTS_KEYS.advisor.reason]),
    quota: advisorQuota,
    snapshotTakenAt: rawAdvisor[AGENTS_KEYS.advisor.snapshotTakenAt] || null,
  };

  const rawSnap = asObject(root[AGENTS_KEYS.root.snapshot]);
  let snapshot = null;
  if (rawSnap) {
    const rawHost = asObject(rawSnap[AGENTS_KEYS.snapshot.host]) || {};
    const backends = (Array.isArray(rawSnap[AGENTS_KEYS.snapshot.backends])
      ? rawSnap[AGENTS_KEYS.snapshot.backends]
      : [])
      .map((item) => asObject(item))
      .filter(Boolean)
      .map((b) => ({
        backend: asText(b[AGENTS_KEYS.backend.backend]),
        installed: Boolean(b[AGENTS_KEYS.backend.installed]),
        executable: asText(b[AGENTS_KEYS.backend.executable]),
        version: asText(b[AGENTS_KEYS.backend.version]),
        loggedIn: b[AGENTS_KEYS.backend.loggedIn],
        plan: asText(b[AGENTS_KEYS.backend.plan]),
        features: Array.isArray(b[AGENTS_KEYS.backend.features])
          ? b[AGENTS_KEYS.backend.features].map((v) => String(v))
          : [],
        notes: Array.isArray(b[AGENTS_KEYS.backend.notes])
          ? b[AGENTS_KEYS.backend.notes].map((v) => String(v))
          : [],
        lastCheckedAt: b[AGENTS_KEYS.backend.lastCheckedAt] || null,
        updatedFrom: asText(b[AGENTS_KEYS.backend.updatedFrom]) || null,
      }));

    const eligibilityByRef = new Map();
    const rawElig = Array.isArray(rawSnap[AGENTS_KEYS.snapshot.eligibility])
      ? rawSnap[AGENTS_KEYS.snapshot.eligibility]
      : [];
    for (const item of rawElig) {
      const row = asObject(item);
      if (!row) {
        continue;
      }
      const ref = asText(row[AGENTS_KEYS.eligibility.ref]);
      if (ref) {
        eligibilityByRef.set(ref, {
          state: asText(row[AGENTS_KEYS.eligibility.state]),
          reason: asText(row[AGENTS_KEYS.eligibility.reason]),
          detail: asText(row[AGENTS_KEYS.eligibility.detail]),
        });
      }
    }

    const models = (Array.isArray(rawSnap[AGENTS_KEYS.snapshot.models])
      ? rawSnap[AGENTS_KEYS.snapshot.models]
      : [])
      .map((item) => asObject(item))
      .filter(Boolean)
      .map((m) => {
        const ref = asText(m[AGENTS_KEYS.model.ref]);
        return {
          ref,
          backend: asText(m[AGENTS_KEYS.model.backend]),
          providerModelId: asText(m[AGENTS_KEYS.model.providerModelId]),
          family: asText(m[AGENTS_KEYS.model.family]),
          line: asText(m[AGENTS_KEYS.model.line]),
          effort: asText(m[AGENTS_KEYS.model.effort]),
          contextTokens: finiteNumber(m[AGENTS_KEYS.model.contextTokens]),
          priceIn: finiteNumber(m[AGENTS_KEYS.model.priceIn]),
          priceOut: finiteNumber(m[AGENTS_KEYS.model.priceOut]),
          quotaPool: asText(m[AGENTS_KEYS.model.quotaPool]),
          eligibility: eligibilityByRef.get(ref) || null,
        };
      });

    const quota = (Array.isArray(rawSnap[AGENTS_KEYS.snapshot.quota])
      ? rawSnap[AGENTS_KEYS.snapshot.quota]
      : [])
      .map((item) => asObject(item))
      .filter(Boolean)
      .map((q) => ({
        backend: asText(q[AGENTS_KEYS.quota.backend]),
        pool: asText(q[AGENTS_KEYS.quota.pool]),
        window: asText(q[AGENTS_KEYS.quota.window]),
        percentLeft: finiteNumber(q[AGENTS_KEYS.quota.percentLeft]),
        resetsAt: q[AGENTS_KEYS.quota.resetsAt] || null,
        source: asText(q[AGENTS_KEYS.quota.source]),
      }));

    snapshot = {
      takenAt: rawSnap[AGENTS_KEYS.snapshot.takenAt] || null,
      host: {
        os: asText(rawHost[AGENTS_KEYS.host.os]),
        cpuCount: finiteNumber(rawHost[AGENTS_KEYS.host.cpuCount]),
        memoryBytes: finiteNumber(rawHost[AGENTS_KEYS.host.memoryBytes]),
        dataDir: asText(rawHost[AGENTS_KEYS.host.dataDir]),
      },
      backends,
      models,
      quota,
    };
  }

  return {
    snapshot,
    advisor,
    hint: asText(root[AGENTS_KEYS.root.hint]),
  };
}

/**
 * Collect selectable model entries from the synced catalogue and latest
 * discovery snapshot for `models.measure` and `models.probe` multi-selects.
 *
 * Each entry carries `{ref, label, family, pool, measured, probed, policyAllowed}`.
 * Default selection for measurement is unmeasured policy-allowed models.
 */
export function collectSelectableCatalogueModels(modelsModel, agentsModel = null) {
  const catalog = modelsModel && modelsModel.catalog ? modelsModel.catalog : null;
  const catalogBackend = catalog && catalog.backend ? catalog.backend : "agy";
  const measurements =
    modelsModel && modelsModel.measurements instanceof Map ? modelsModel.measurements : new Map();

  const discoveredByKey = new Map();
  const discoveredList =
    agentsModel && agentsModel.snapshot && Array.isArray(agentsModel.snapshot.models)
      ? agentsModel.snapshot.models
      : [];
  for (const item of discoveredList) {
    if (!item || !item.ref) {
      continue;
    }
    discoveredByKey.set(item.ref.toLowerCase(), item);
    if (item.backend === "agy" && item.providerModelId) {
      discoveredByKey.set(item.providerModelId.toLowerCase(), item);
    }
  }

  const out = [];
  const seen = new Set();

  function addEntry(entry) {
    const key = entry.ref.toLowerCase();
    if (!key || seen.has(key)) {
      return;
    }
    seen.add(key);
    out.push(entry);
  }

  if (catalog && Array.isArray(catalog.models)) {
    for (const entry of catalog.models) {
      if (!entry || !entry.slug) {
        continue;
      }
      const ref = entry.slug.includes(":")
        ? entry.slug
        : catalogBackend && catalogBackend !== "agy"
          ? `${catalogBackend}:${entry.slug}`
          : entry.slug;
      const discovered =
        discoveredByKey.get(ref.toLowerCase()) ||
        discoveredByKey.get(entry.slug.toLowerCase()) ||
        null;
      const measurement =
        entry.measurement || measurements.get(entry.slug) || measurements.get(ref) || null;
      const measured = Boolean(measurement && measurement.complete);
      const probed = Boolean(entry.probe && entry.probe.status);
      addEntry({
        ref,
        slug: entry.slug,
        label: entry.displayModelName || entry.slug,
        family: entry.family || (discovered ? discovered.family : ""),
        pool: discovered ? discovered.quotaPool : "",
        measured,
        probed,
        policyAllowed: entry.dispatchAllowedByPolicy !== false,
      });
    }
  }

  for (const item of discoveredList) {
    if (!item || !item.ref) {
      continue;
    }
    const bareKey =
      item.backend === "agy" && item.providerModelId
        ? item.providerModelId.toLowerCase()
        : item.ref.toLowerCase();
    if (seen.has(item.ref.toLowerCase()) || seen.has(bareKey)) {
      continue;
    }
    const measurement =
      measurements.get(item.ref) ||
      (item.backend === "agy" && item.providerModelId
        ? measurements.get(item.providerModelId)
        : null) ||
      null;
    const eligState =
      item.eligibility && item.eligibility.state
        ? String(item.eligibility.state).toUpperCase()
        : "";
    const measured = Boolean(measurement && measurement.complete);
    // A model the policy excludes is not a candidate for anything: no measurement could make it routable.
    const policyAllowed = eligState !== "BLOCKED" && eligState !== "EXCLUDED";
    addEntry({
      ref: item.ref,
      slug: item.providerModelId || item.ref,
      label: item.ref,
      family: item.family || "",
      pool: item.quotaPool || "",
      measured,
      probed: false,
      policyAllowed,
    });
  }

  return out;
}

/**
 * Default selected model refs for `models.measure`: unmeasured policy-allowed
 * models from the catalogue/discovery list.
 */
export function selectDefaultUnmeasuredModels(entries) {
  return (entries || [])
    .filter((entry) => entry && !entry.measured && entry.policyAllowed !== false)
    .map((entry) => entry.ref);
}

/**
 * Collect distinct model lines from the latest discovery snapshot (falling back
 * to catalogue families/slugs when no discovery snapshot is present) for
 * `models.research`.
 */
export function collectResearchModelLines(modelsModel, agentsModel = null) {
  const lines = [];
  const seen = new Set();
  const discoveredList =
    agentsModel && agentsModel.snapshot && Array.isArray(agentsModel.snapshot.models)
      ? agentsModel.snapshot.models
      : [];
  for (const item of discoveredList) {
    const line = asText(item && item.line);
    if (line && !seen.has(line.toLowerCase())) {
      seen.add(line.toLowerCase());
      lines.push(line);
    }
  }
  if (lines.length === 0 && modelsModel && modelsModel.catalog && Array.isArray(modelsModel.catalog.models)) {
    for (const item of modelsModel.catalog.models) {
      const candidate = asText(item && item.slug);
      if (candidate && !seen.has(candidate.toLowerCase())) {
        seen.add(candidate.toLowerCase());
        lines.push(candidate);
      }
    }
  }
  return lines;
}
