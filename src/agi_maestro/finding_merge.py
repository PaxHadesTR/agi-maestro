"""Cross-source dedup, drifted fingerprints and unmerge (ADR 0016 §4).

The phase 5 gate left one follow-up: an agent finding and a tool hit on the same defect stayed two findings, so a
report listed a Semgrep hit as "not fixed" although the fix removed it. This module folds them into one finding that
keeps every source, and it matches a finding across runs when its fingerprint drifted.

**When two findings merge.** At finalization, after the tool findings were upserted, two findings of the run's
current set merge when:

- they are in the same file;
- their line ranges overlap or are at most :data:`MERGE_MAX_LINE_GAP` lines apart;
- and either their check families match (:func:`check_family`) or their similarity is at or above
  :data:`MERGE_THRESHOLD`.

A cross-source pair (this run's tool hit and this run's agent finding) matches on the family alone. A drifted
fingerprint is two agent findings of different runs, and there the family is not enough: two different defects of one
check in one file are not the same defect, so the similarity has to reach the threshold too.

**Which pairs are eligible.** Exactly one side is a tool finding (its own origin is the tool runner's hit) and the
other is an agent finding of the same run, or both are agent findings of different runs (a drifted fingerprint). The
origin is the finding's own ``origin`` column, never ``tool_evidence_json``: a merged agent finding holds a tool's
evidence and is still an agent finding, so two of them drift instead of matching on the family. Two tool hits are
never merged: the same tool's two hits are two places, and two tools' hits are two checks. An advisory (E4) is never
merged: it is an opinion with a direction, not a defect. A finding the user decided on, or one that is resolved, is
never merged with another source, because the merge would hide that source behind the decision; a drifted
fingerprint is the same finding, so its decision carries, and a drift onto a ``RESOLVED`` finding reopens it the way an
exact-fingerprint regression does (``REGRESSION_REOPENED``), keeping its id and its decisions.

**What the merged finding keeps.** The tool's ``tool_evidence_json`` (so the tool recheck still runs), the agent's
E2 source (so E3 repro-first stays possible), and the stronger evidence class for display. The survivor is the
finding with the stronger class, and on a tie the older one, which is what keeps a drifted fingerprint's id and
decisions. Two agent findings that each already hold a tool source keep both in ``merged_sources_json``; the row's
own ``tool_evidence_json`` stays the survivor's, and when both hold the same tool's evidence the newer one wins, so
the recheck reads the current version and rule. The other row is archived, marked with ``merged_into_finding_id``,
and both fingerprints become aliases of the survivor, so a later run that produces either one matches the survivor
instead of creating a new finding.

**Undo.** ``agimaestro findings unmerge <finding_id>`` (human-only) splits every source the survivor's flattened
``merged_sources_json`` lists — including the ones that came through a nested merge — back to its own pre-merge
snapshot, and records every pair in ``finding_merge_splits``, so the next finalization never merges them again.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from agi_maestro import similarity
from agi_maestro.db import connect, normalize_rel_path, record_event

# The similarity at or above which two findings of one file merge (ADR 0016 §4); calibrated in `similarity`.
MERGE_THRESHOLD = similarity.MERGE_THRESHOLD

# How far apart two findings' line ranges may be and still be one defect (ADR 0016 §4).
MERGE_MAX_LINE_GAP = 5

MERGE_METHOD_FAMILY = "family"
MERGE_METHOD_SIMILARITY = "similarity"
MERGE_METHOD_DRIFT = "fingerprint_drift"
MERGE_METHODS: tuple[str, ...] = (MERGE_METHOD_FAMILY, MERGE_METHOD_SIMILARITY, MERGE_METHOD_DRIFT)

# The display strength of an evidence class (ADR 0016 §4): E3 is a test that proves the defect, E2 is code evidence
# a second model verified, E1 is a tool's raw hit, E4 is an opinion. The merged finding shows the stronger one.
EVIDENCE_STRENGTH: dict[str, int] = {"E4": 1, "E1": 2, "E2": 3, "E3": 4}
DEFAULT_EVIDENCE_CLASS = "E2"

# An advisory is never merged: it is an opinion with a direction, not a defect (ADR 0014 §3).
NEVER_MERGED_CLASSES: frozenset[str] = frozenset({"E4"})

# Who created a finding's own source (ADR 0016 §4): the tool runner's hit, or the audit's agent. A merge joins
# sources but never changes the survivor's origin, so this is what tells a cross-source pair from a drift.
ORIGIN_TOOL = "tool"
ORIGIN_AGENT = "agent"

# The lifecycles a merge never touches: an archived row is already merged away, and a rejected one was falsified.
UNMERGEABLE_LIFECYCLES: frozenset[str] = frozenset({"ARCHIVED", "REJECTED"})

# The lifecycles a cross-source merge refuses: the user decided on the finding, a learning rule suppressed it, or it
# is resolved, so joining another source into it would hide that source behind the decision (ADR 0016 §4, §5).
CROSS_SOURCE_BLOCKED_LIFECYCLES: frozenset[str] = frozenset(
    {"DISMISSED", "SKIPPED", "RESOLVED", "SUPPRESSED"}
)

# The lineage and location a drifted finding takes over from this run's row: the survivor keeps its id and its
# decisions, but it is verified, located and authorized by the run that saw it again (``authorize_execution`` reads
# ``verification_run_id`` against the run's own verification runs).
DRIFT_LINEAGE_COLUMNS: tuple[str, ...] = (
    "run_id", "verification_run_id", "verified_by_run_id", "verifier_conversation_id", "verified_at",
    "snapshot_id", "base_commit_sha", "line_start", "line_end", "evidence", "evidence_hash", "file_blob_hash",
    "verification_status", "evidence_validation_status", "remediation_safe", "remediation_review",
    "acceptance_criteria", "technical_rationale",
)

MERGED_EVENT = "FINDINGS_MERGED"
UNMERGED_EVENT = "FINDINGS_UNMERGED"


# --- reading a finding ------------------------------------------------------------------------------------------


def _row_value(row: Any, key: str) -> Any:
    """One column of a row, or ``None`` when the row does not have it (a row read before a migration)."""
    try:
        return row[key]
    except (KeyError, IndexError):
        return None


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def evidence_class_of(finding: Mapping[str, Any]) -> str:
    """The finding's evidence class, ``E2`` for a row written before the classes existed."""
    return str(finding.get("evidence_class") or DEFAULT_EVIDENCE_CLASS).strip().upper()


def evidence_strength(evidence_class: Any) -> int:
    """How strong an evidence class is for display; an unknown class is the weakest."""
    return EVIDENCE_STRENGTH.get(str(evidence_class or "").strip().upper(), 0)


def tool_evidence_of(finding: Mapping[str, Any]) -> dict[str, Any]:
    """The finding's tool evidence, or an empty mapping when it has none or it cannot be read."""
    raw = _row_value(finding, "tool_evidence_json")
    if not raw:
        return {}
    try:
        data = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def is_tool_finding(finding: Mapping[str, Any]) -> bool:
    """Whether the finding carries a tool's own evidence (ADR 0016 §4).

    The class is not read: a merged finding shows the stronger class (E2, or E3 after a repro) and still carries the
    tool's evidence, so the tool recheck must run for it. The CI finding is E1 too, but no tool found it
    (``tool_evidence_json`` is NULL), so it keeps its own path.

    This is not the merge's origin test: a merged agent finding carries a tool's evidence too, so the merge pass asks
    :func:`origin_of` instead.
    """
    return bool(str(tool_evidence_of(finding).get("tool") or "").strip())


def origin_of(finding: Mapping[str, Any]) -> str:
    """Who created the finding's own source: :data:`ORIGIN_TOOL` or :data:`ORIGIN_AGENT` (ADR 0016 §4).

    The ``origin`` column is the record, and a merge never changes the survivor's: a merged agent finding that holds
    a tool source is still an agent finding, so two of them are a drifted fingerprint, not a cross-source pair. A row
    read before the column existed, or a mapping a caller built, falls back to the tool evidence, which only the tool
    runner writes.
    """
    value = str(_row_value(finding, "origin") or "").strip().lower()
    if value in (ORIGIN_TOOL, ORIGIN_AGENT):
        return value
    return ORIGIN_TOOL if is_tool_finding(finding) else ORIGIN_AGENT


def merged_sources(finding: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Every source a merge joined, in the order they were joined; empty for a finding that was never merged."""
    raw = finding.get("merged_sources_json")
    if not raw:
        return []
    try:
        data = json.loads(str(raw))
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [dict(item) for item in data if isinstance(item, Mapping)]


def merge_method_of(finding: Mapping[str, Any]) -> str:
    """How the finding's merge matched (``family``, ``similarity`` or ``fingerprint_drift``), or ``""``."""
    return str(finding.get("merge_method") or "").strip()


def has_agent_e2_source(finding: Mapping[str, Any]) -> bool:
    """Whether the finding carries an agent's E2 source, so E3 repro-first stays possible (ADR 0016 §4).

    A finding that was never merged has one source: itself, and its class is the agent's. A merged finding has its own
    record and every source it joined, so a tool hit merged into an agent's E2 finding keeps the agent source, and an
    E2 finding merged into a tool's E1 finding keeps it too.
    """
    sources = merged_sources(finding)
    if not sources:
        return evidence_class_of(finding) == "E2"
    return any(
        str(source.get("evidence_class") or "").strip().upper() == "E2"
        and not str(source.get("tool_evidence_json") or "").strip()
        for source in sources
    )


def check_family(check_id: Any) -> str:
    """The family of a check id (ADR 0016 §4).

    The family is the check id's prefix up to its second dash, so a check whose id carries a sub-family groups with
    its siblings: ``INFRA-CI-SECURITY`` and ``INFRA-CI-OTHER`` are both ``INFRA-CI``. An id with fewer than two dashes
    is its own family (``SEC-INJECTION``, ``BUG-LOGIC``), which is what keeps two different checks of one category
    apart. A one-word id is not a catalog check id, so the catalog's category is its family when the catalog knows it
    and the id itself otherwise; an empty id has no family, so two findings without a check never match on family.
    """
    text = str(check_id or "").strip().upper()
    if not text:
        return ""
    parts = [part for part in text.split("-") if part]
    if len(parts) >= 3:
        return "-".join(parts[:2])
    if len(parts) == 2:
        return text
    return _catalog_category(text) or text


def _catalog_category(check_id: str) -> str:
    """The catalog's category of a check id, or ``""`` when the catalog does not know it."""
    from agi_maestro.audit_catalog import CatalogError, check_by_id

    try:
        return str(check_by_id(check_id).get("category") or "").strip().lower()
    except CatalogError:
        return ""


def line_gap(left: Mapping[str, Any], right: Mapping[str, Any]) -> int | None:
    """The lines between two findings' ranges: 0 when they overlap, ``None`` when a range is unknown."""
    left_start = _as_int(left.get("line_start"))
    right_start = _as_int(right.get("line_start"))
    if left_start is None or right_start is None:
        return None
    left_end = _as_int(left.get("line_end")) or left_start
    right_end = _as_int(right.get("line_end")) or right_start
    if left_end < left_start:
        left_end = left_start
    if right_end < right_start:
        right_end = right_start
    if left_end < right_start:
        return right_start - left_end - 1
    if right_end < left_start:
        return left_start - right_end - 1
    return 0


# --- the aliases ------------------------------------------------------------------------------------------------


def aliases_of(conn: Any, project_key: str, finding_id: str) -> list[str]:
    """Every fingerprint that resolves to one finding, its own included (ADR 0016 §4)."""
    rows = conn.execute(
        """SELECT alias_fingerprint FROM finding_aliases
           WHERE project_key=? AND finding_id=? ORDER BY alias_fingerprint""",
        (project_key, str(finding_id)),
    ).fetchall()
    return [str(row["alias_fingerprint"]) for row in rows]


def find_finding_by_alias(conn: Any, project_key: str, fingerprint: str) -> Any | None:
    """The live finding an alias fingerprint belongs to, or ``None`` when no alias names it.

    The alias is followed through ``merged_into_finding_id`` to the row that is not archived, so a chain a merge left
    behind still resolves to the survivor (ADR 0016 §4). ``db.find_finding_by_fingerprint`` is the lookup every
    caller that resolves a run's fingerprint uses; this one is the alias half of it, exposed for a caller that has
    only a fingerprint.
    """
    from agi_maestro.db import find_finding_by_alias as _find_by_alias

    return _find_by_alias(conn, project_key, fingerprint)


def _record_alias(conn: Any, project_key: str, fingerprint: Any, finding_id: str) -> None:
    """Point one fingerprint at one finding; a fingerprint that already pointed elsewhere follows the merge."""
    value = str(fingerprint or "").strip()
    if not value:
        return
    conn.execute(
        """INSERT INTO finding_aliases(project_key, alias_fingerprint, finding_id)
           VALUES(?, ?, ?)
           ON CONFLICT(project_key, alias_fingerprint) DO UPDATE SET finding_id=excluded.finding_id""",
        (project_key, value, finding_id),
    )


def _record_split(conn: Any, project_key: str, first: str, second: str) -> None:
    """Remember a pair a human split, so the next finalization never merges it again (ADR 0016 §4)."""
    left, right = sorted((str(first), str(second)))
    conn.execute(
        """INSERT INTO finding_merge_splits(project_key, finding_id_a, finding_id_b)
           VALUES(?, ?, ?) ON CONFLICT(project_key, finding_id_a, finding_id_b) DO NOTHING""",
        (project_key, left, right),
    )


def _split_pairs(conn: Any, project_key: str) -> set[frozenset[str]]:
    """The pairs a human split, as unordered pairs of finding ids."""
    rows = conn.execute(
        "SELECT finding_id_a, finding_id_b FROM finding_merge_splits WHERE project_key=?",
        (project_key,),
    ).fetchall()
    return {frozenset((str(row["finding_id_a"]), str(row["finding_id_b"]))) for row in rows}


def _history(conn: Any, finding_id: str, project_key: str, run_id: str | None, previous: str | None,
             new: str, reason: str) -> None:
    conn.execute(
        """INSERT INTO finding_history(finding_id, project_key, run_id, from_lifecycle, to_lifecycle, actor, reason)
           VALUES(?, ?, ?, ?, ?, 'control-plane', ?)""",
        (finding_id, project_key, run_id, previous, new, reason),
    )


# --- the merge --------------------------------------------------------------------------------------------------


def _current_findings(conn: Any, project_key: str, audit_run_id: str) -> list[dict[str, Any]]:
    """The run's current set: the findings it created and the ones it last saw, minus the merged-away rows."""
    placeholders = ", ".join("?" for _ in sorted(UNMERGEABLE_LIFECYCLES))
    rows = conn.execute(
        f"""SELECT * FROM findings
            WHERE project_key=? AND (run_id=? OR last_seen_run_id=?)
              AND merged_into_finding_id IS NULL
              AND lifecycle NOT IN ({placeholders})
            ORDER BY finding_id""",
        (project_key, audit_run_id, audit_run_id, *sorted(UNMERGEABLE_LIFECYCLES)),
    ).fetchall()
    return [dict(row) for row in rows]


def _other_findings(conn: Any, project_key: str, audit_run_id: str,
                    *, files: Sequence[str]) -> list[dict[str, Any]]:
    """The project's findings of earlier runs in the files this run touched: the drift partners (ADR 0016 §4).

    Only the files the run's current set cites are read, so a project with a long history costs one query and a
    comparison per file, not a comparison per finding.
    """
    if not files:
        return []
    wanted = set(files)
    rows = conn.execute(
        """SELECT * FROM findings
           WHERE project_key=? AND merged_into_finding_id IS NULL
             AND lifecycle NOT IN ('ARCHIVED', 'REJECTED')
             AND COALESCE(run_id, '') != ?
             AND COALESCE(last_seen_run_id, '') != ?
           ORDER BY finding_id""",
        (project_key, audit_run_id, audit_run_id),
    ).fetchall()
    return [
        dict(row)
        for row in rows
        if normalize_rel_path(str(row["file_path"] or "")) in wanted
    ]


def _text_of(
    finding: Mapping[str, Any],
    cache: dict[str, str],
    repo_path: Path | None,
    provider: similarity.SimilarityProvider | None = None,
    digests: dict[str, str] | None = None,
) -> str:
    """The finding's embedding text, built once per pass: reading a snippet is a file read.

    The text is the one the provider's space names (``similarity.space_text``): a provider that sends its text off the
    machine (ADR 0021 §3) is given ``remote_embeddings.outbound_text``, and every other provider is given the local
    text, which is what the deterministic method's threshold was calibrated on. ``digests`` receives the cache key's
    third part — the hash of the finding's canonical text — so the vectors the re-embed wrote are read back whatever
    the provider embedded (ADR 0021 §4).
    """
    finding_id = str(finding.get("finding_id") or "")
    if finding_id not in cache:
        local = similarity.finding_text(finding, repo_path)
        if digests is not None:
            digests[finding_id] = similarity.text_hash(local)
        cache[finding_id] = similarity.space_text(local, provider, repo_path=repo_path)
    return cache[finding_id]


def _threshold_of(provider: similarity.SimilarityProvider) -> float:
    """The similarity at or above which two findings merge: the provider's own, or the deterministic one.

    A provider whose scores live on another scale carries its own threshold (the local model provider's cosine is
    not a Jaccard index), so the merge asks the provider instead of reading one global constant. A provider that fell
    back mid-run answers the threshold of the one that serves now (ADR 0021 §5).
    """
    try:
        return float(getattr(provider, "threshold", MERGE_THRESHOLD))
    except (TypeError, ValueError):
        return MERGE_THRESHOLD


def _serving_name(provider: similarity.SimilarityProvider) -> str:
    """The name of the provider that matched: the one that serves now, which a fallback changes (ADR 0021 §5)."""
    return str(getattr(provider, "serving", "") or getattr(provider, "name", ""))


def _serving_model(provider: similarity.SimilarityProvider) -> str:
    """The model of the provider that matched, next to :func:`_serving_name`."""
    return str(getattr(provider, "serving_model", "") or getattr(provider, "model", ""))


def _fallback_reason(provider: similarity.SimilarityProvider) -> str:
    """Why the provider that matched is not the one the choice named, or ``""`` when it is."""
    return str(getattr(provider, "fallback_reason", "") or "")


def _match_method(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    provider: similarity.SimilarityProvider,
    texts: dict[str, str],
    repo_path: Path | None,
    conn: Any | None = None,
    audit_run_id: str | None = None,
    digests: dict[str, str] | None = None,
) -> str | None:
    """How two findings match, or ``None`` when they do not (ADR 0016 §4).

    A cross-source pair (this run's tool hit and this run's agent finding) matches on the check family alone, as the
    ADR says, unless the agent side already holds a tool source: a second tool hit is a second check, never the same
    defect. A drifted fingerprint is two agent findings of different runs: the family is not enough there, because
    two different defects of one check in one file are not the same defect, so the similarity has to reach
    the provider's threshold too. ``conn`` is the database the vectors are cached in; without it the provider is asked
    directly. A cross-source pair is two sources of one run, so both sides must carry the same non-empty ``run_id``
    whether or not ``audit_run_id`` is given; when it is, that run must be the one being finalized.
    """
    left_class = evidence_class_of(left)
    right_class = evidence_class_of(right)
    if left_class in NEVER_MERGED_CLASSES or right_class in NEVER_MERGED_CLASSES:
        return None
    left_origin = origin_of(left)
    right_origin = origin_of(right)
    if left_origin == ORIGIN_TOOL and right_origin == ORIGIN_TOOL:
        # Never two tool hits: the same tool's two hits are two places, and two tools' hits are two checks.
        return None
    cross_source = left_origin != right_origin
    if cross_source and is_tool_finding(left) and is_tool_finding(right):
        # The agent side already holds a tool source, so this hit is a second tool's: a second check, never the same
        # defect. Two agent findings that each hold one are a drift, and that is the branch below.
        return None
    if cross_source:
        left_run = str(left.get("run_id") or "").strip()
        right_run = str(right.get("run_id") or "").strip()
        if not left_run or left_run != right_run:
            # The two sources of one defect are one run's: a tool hit of an earlier run is not this run's hit, and a
            # pair that names no run cannot be shown to be one run's either.
            return None
        if audit_run_id is not None and left_run != str(audit_run_id).strip():
            return None
        if str(left.get("lifecycle") or "").upper() in CROSS_SOURCE_BLOCKED_LIFECYCLES:
            return None
        if str(right.get("lifecycle") or "").upper() in CROSS_SOURCE_BLOCKED_LIFECYCLES:
            return None
    elif str(left.get("run_id") or "") == str(right.get("run_id") or ""):
        # Two agent findings of one run are two defects: only a later run's drifted fingerprint is the same finding.
        return None
    left_file = normalize_rel_path(str(left.get("file_path") or ""))
    right_file = normalize_rel_path(str(right.get("file_path") or ""))
    if not left_file or left_file != right_file:
        return None
    gap = line_gap(left, right)
    if gap is None or gap > MERGE_MAX_LINE_GAP:
        return None
    left_family = check_family(left.get("check_id"))
    if cross_source and left_family and left_family == check_family(right.get("check_id")):
        return MERGE_METHOD_FAMILY
    left_text = _text_of(left, texts, repo_path, provider, digests)
    right_text = _text_of(right, texts, repo_path, provider, digests)
    keys = None
    if digests is not None:
        # The cache key is each finding's canonical text, so an interchangeable pair reads the same vectors in both
        # spaces (ADR 0021 §4).
        keys = (
            digests[str(left.get("finding_id") or "")],
            digests[str(right.get("finding_id") or "")],
        )
    score = similarity.similarity_with_cache(conn, provider, left_text, right_text, digests=keys)
    if score < _threshold_of(provider):
        return None
    return MERGE_METHOD_SIMILARITY if cross_source else MERGE_METHOD_DRIFT


def _age_key(finding: Mapping[str, Any]) -> tuple[str, str]:
    """The order two findings were first seen in: the older one keeps the id and the decisions."""
    return (str(finding.get("created_at") or ""), str(finding.get("finding_id") or ""))


def _survivor_and_loser(left: Mapping[str, Any], right: Mapping[str, Any]) -> tuple[Any, Any]:
    """The finding that keeps the id and the decisions, and the one merged into it (ADR 0016 §4).

    The stronger evidence class wins, so a merged E1 hit and E2 finding shows E2. On a tie the older finding wins,
    which is what keeps a drifted fingerprint's id and decisions: the new run's row is the one merged away.
    """
    left_strength = evidence_strength(evidence_class_of(left))
    right_strength = evidence_strength(evidence_class_of(right))
    if left_strength != right_strength:
        return (left, right) if left_strength > right_strength else (right, left)
    left_key, right_key = _age_key(left), _age_key(right)
    if left_key != right_key:
        return (left, right) if left_key < right_key else (right, left)
    return (left, right) if str(left.get("finding_id")) <= str(right.get("finding_id")) else (right, left)


def _drift_survivor(left: Mapping[str, Any], right: Mapping[str, Any], audit_run_id: str) -> tuple[Any, Any]:
    """The existing finding keeps its id and decisions; the new run's row is the one merged away (ADR 0016 §4)."""
    left_existing = str(left.get("run_id") or "") != audit_run_id
    right_existing = str(right.get("run_id") or "") != audit_run_id
    if left_existing != right_existing:
        return (left, right) if left_existing else (right, left)
    return _survivor_and_loser(left, right)


def match_method(
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    *,
    provider: similarity.SimilarityProvider | None = None,
    repo_path: Path | None = None,
    audit_run_id: str | None = None,
) -> str | None:
    """How two findings match, or ``None`` when they do not (ADR 0016 §4).

    The one decision the merge pass makes, exposed so a caller (and a test) can label a pair without a database: the
    same file, the line ranges, each side's origin, the check family and the similarity. ``audit_run_id`` is the run
    being finalized, which a cross-source pair must belong to; without it the pair's two sides must still name one
    run, because a cross-source pair is one run's tool hit and agent finding.
    """
    active = provider or similarity.DeterministicShingleProvider()
    return _match_method(left, right, active, {}, repo_path, audit_run_id=audit_run_id)


def _source_record(row: Any, *, role: str) -> dict[str, Any]:
    """One source of a merge, with the fields an unmerge restores (ADR 0016 §4).

    The record is the source's own pre-merge snapshot: its evidence class, tool evidence, repro, origin, fingerprint,
    lifecycle and eligibility. It is taken before the merge writes the row, and a later merge never overwrites it, so
    an unmerge always restores the state the finding had before it was first merged into anything.
    """
    return {
        "finding_id": str(_row_value(row, "finding_id") or ""),
        "role": role,
        "origin": origin_of(row),
        "evidence_class": evidence_class_of({"evidence_class": _row_value(row, "evidence_class")}),
        "check_id": str(_row_value(row, "check_id") or ""),
        "fingerprint": str(_row_value(row, "fingerprint") or ""),
        "lifecycle": str(_row_value(row, "lifecycle") or "OPEN"),
        "execution_eligible": int(_row_value(row, "execution_eligible") or 0),
        "tool_evidence_json": _row_value(row, "tool_evidence_json"),
        "repro_json": _row_value(row, "repro_json"),
    }


def _merge_sources(survivor_row: Any, loser_row: Any) -> list[dict[str, Any]]:
    """Every source the merge joins: the survivor's own record first, then the one merged into it.

    A loser that was itself a survivor brings its own record and every source it joined, so a second merge never
    drops a source the first one kept (ADR 0016 §4). Its own record is the snapshot its first merge took — its own
    evidence class, tool evidence and repro — and this merge only marks it as a merged source of the outer one: a
    later merge never overwrites a source's original snapshot, which is what an unmerge restores.
    """
    sources = [dict(source) for source in merged_sources(dict(survivor_row))]
    if not sources:
        sources = [_source_record(survivor_row, role="survivor")]
    loser_id = str(_row_value(loser_row, "finding_id") or "")
    loser_sources = [dict(source) for source in merged_sources(dict(loser_row))]
    if not loser_sources:
        sources.append(_source_record(loser_row, role="merged"))
        return sources
    own = next(
        (source for source in loser_sources if str(source.get("finding_id") or "") == loser_id),
        None,
    )
    if own is None:
        own = _source_record(loser_row, role="merged")
        loser_sources.append(own)
    else:
        # The loser's own record was its merge's survivor: it is a merged source of this one now.
        own["role"] = "merged"
    sources.extend(loser_sources)
    return sources


def _merged_tool_evidence(survivor_row: Any, loser_row: Any, *, method: str, audit_run_id: str) -> Any:
    """The tool evidence the merged finding keeps (ADR 0016 §4).

    A cross-source merge keeps the tool hit's evidence, so the recheck still runs. Two agent findings that each hold
    a tool source keep both in ``merged_sources_json``; the row's own ``tool_evidence_json`` is the survivor's, and
    when both hold the same tool's evidence the newer one wins, so the recheck reads the current version and rule.
    """
    survivor_evidence = _row_value(survivor_row, "tool_evidence_json")
    loser_evidence = _row_value(loser_row, "tool_evidence_json")
    if not survivor_evidence:
        return loser_evidence
    if not loser_evidence or method != MERGE_METHOD_DRIFT:
        return survivor_evidence
    survivor_tool = str(tool_evidence_of(survivor_row).get("tool") or "").strip()
    loser_tool = str(tool_evidence_of(loser_row).get("tool") or "").strip()
    if survivor_tool and survivor_tool == loser_tool and str(_row_value(loser_row, "run_id") or "") == audit_run_id:
        return loser_evidence
    return survivor_evidence


def _merge_pair(conn: Any, *, project_key: str, audit_run_id: str, survivor_id: str, loser_id: str,
                method: str, reopened_material_change: set[str] | None = None) -> bool:
    """Fold one finding into another, keeping every source (ADR 0016 §4). Returns whether it merged.

    The loser's aliases and the rows that were merged into it are repointed to the survivor, so no chain is left
    behind: a later run that produces any of those fingerprints, and the tool runner's refresh, land on the live
    survivor. A drift match onto a ``RESOLVED`` finding reopens it, the way an exact-fingerprint regression does,
    keeping its id and its decisions. A drift match onto a ``DISMISSED`` or ``SUPPRESSED`` finding reopens it when
    the file blob or the evidence changed, and names it in ``reopened_material_change`` so the learning rules do not
    suppress it again on the evidence it just lost. A drift match also moves this run's verification lineage and
    location onto the survivor, so the survivor can be authorized for execution by the run that saw it again.
    """
    survivor_row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (survivor_id,)).fetchone()
    loser_row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (loser_id,)).fetchone()
    if survivor_row is None or loser_row is None:
        return False
    if str(_row_value(survivor_row, "merged_into_finding_id") or "").strip():
        return False
    if str(_row_value(loser_row, "merged_into_finding_id") or "").strip():
        return False
    sources = _merge_sources(survivor_row, loser_row)
    display_class = evidence_class_of(
        {"evidence_class": _row_value(survivor_row, "evidence_class")}
    )
    loser_class = evidence_class_of({"evidence_class": _row_value(loser_row, "evidence_class")})
    if evidence_strength(loser_class) > evidence_strength(display_class):
        display_class = loser_class
    tool_evidence = _merged_tool_evidence(survivor_row, loser_row, method=method, audit_run_id=audit_run_id)
    repro = _row_value(survivor_row, "repro_json") or _row_value(loser_row, "repro_json")
    survivor_lifecycle = str(_row_value(survivor_row, "lifecycle") or "OPEN")
    loser_lifecycle = str(_row_value(loser_row, "lifecycle") or "OPEN")
    # A regression whose fingerprint drifted is the same finding coming back: it reopens the resolved one, as the
    # exact-fingerprint promotion does, and takes the new run's execution eligibility.
    reopened = method == MERGE_METHOD_DRIFT and survivor_lifecycle == "RESOLVED"
    # A drifted match onto a dismissed or suppressed finding reopens it on the same rule as the exact-fingerprint
    # promotion (ADR 0016 §5): the code at the location, or the evidence, changed materially, so it is a new
    # finding and no decision or rule of the old one hides it.
    reopened_material = False
    if method == MERGE_METHOD_DRIFT and survivor_lifecycle in ("DISMISSED", "SUPPRESSED"):
        prev_blob, new_blob = _row_value(survivor_row, "file_blob_hash"), _row_value(loser_row, "file_blob_hash")
        prev_evidence, new_evidence = _row_value(survivor_row, "evidence_hash"), _row_value(loser_row, "evidence_hash")
        blob_changed = prev_blob is not None and new_blob is not None and prev_blob != new_blob
        evidence_changed = prev_evidence is not None and prev_evidence != new_evidence
        reopened_material = blob_changed or evidence_changed
    assignments = [
        "evidence_class=?", "tool_evidence_json=?", "repro_json=?", "merge_method=?",
        "merged_sources_json=?", "last_seen_run_id=?",
    ]
    values: list[Any] = [
        display_class,
        tool_evidence,
        repro,
        method,
        json.dumps(sources, ensure_ascii=False, sort_keys=True),
        audit_run_id,
    ]
    if reopened or reopened_material:
        assignments.extend(("lifecycle='OPEN'", "execution_eligible=?"))
        values.append(1 if _as_int(_row_value(loser_row, "execution_eligible")) else 0)
    if reopened_material:
        assignments.append("suppression_rule_id=NULL")
    lineage_moves = (
        method == MERGE_METHOD_DRIFT
        and str(_row_value(loser_row, "run_id") or "") == audit_run_id
        and bool(str(_row_value(loser_row, "verification_run_id") or "").strip())
    )
    if lineage_moves:
        for column in DRIFT_LINEAGE_COLUMNS:
            try:
                loser_row[column]
                survivor_row[column]
            except (KeyError, IndexError):
                continue  # a row read before the column existed
            assignments.append(f"{column}=?")
            values.append(loser_row[column])
        if survivor_lifecycle == "OPEN":
            # The lineage moved onto a finding nobody has decided on, so the new run's verdict is what authorizes the
            # fix: eligibility moves with the rest of the lineage. A row a decision keeps closed is never reached here,
            # and one that is reopened above took its eligibility from the same row already.
            assignments.append("execution_eligible=?")
            values.append(1 if _as_int(_row_value(loser_row, "execution_eligible")) else 0)
    values.append(survivor_id)
    conn.execute(
        f"""UPDATE findings SET {', '.join(assignments)}, updated_at=CURRENT_TIMESTAMP
            WHERE finding_id=?""",
        values,
    )
    conn.execute(
        """UPDATE findings SET lifecycle='ARCHIVED', execution_eligible=0, merged_into_finding_id=?,
               updated_at=CURRENT_TIMESTAMP
           WHERE finding_id=?""",
        (survivor_id, loser_id),
    )
    # No chain: every alias and every row that pointed at the loser points at the survivor now.
    conn.execute(
        "UPDATE finding_aliases SET finding_id=? WHERE project_key=? AND finding_id=?",
        (survivor_id, project_key, loser_id),
    )
    conn.execute(
        "UPDATE findings SET merged_into_finding_id=? WHERE project_key=? AND merged_into_finding_id=?",
        (survivor_id, project_key, loser_id),
    )
    if lineage_moves:
        # The loser's candidate rows are the survivor's now: the verification result is found by the survivor's id.
        conn.execute(
            "UPDATE candidate_findings SET canonical_finding_id=? WHERE run_id=? AND canonical_finding_id=?",
            (survivor_id, audit_run_id, loser_id),
        )
    _record_alias(conn, project_key, _row_value(survivor_row, "fingerprint"), survivor_id)
    _record_alias(conn, project_key, _row_value(loser_row, "fingerprint"), survivor_id)
    if reopened_material:
        if reopened_material_change is not None:
            reopened_material_change.add(survivor_id)
        reopen_reason = f"{survivor_lifecycle}_REOPENED_MATERIAL_CHANGE"
    else:
        reopen_reason = "REGRESSION_REOPENED"
    _history(conn, survivor_id, project_key, audit_run_id, survivor_lifecycle,
             "OPEN" if (reopened or reopened_material) else survivor_lifecycle,
             reopen_reason if (reopened or reopened_material) else f"MERGED_{method.upper()}:{loser_id}")
    _history(conn, loser_id, project_key, audit_run_id, loser_lifecycle, "ARCHIVED",
             f"MERGED_INTO:{survivor_id}")
    return True


def merge_run_findings(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    repo_path: Path | None = None,
    provider: similarity.SimilarityProvider | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Merge the run's current findings that are one defect (ADR 0016 §4).

    Runs at finalization, after the tool findings were upserted, inside the caller's transaction. Two kinds of pair
    are considered:

    - two findings of the run's current set, one this run's tool hit and the other this run's agent finding
      (cross-source dedup);
    - a finding of the run's current set and the project's finding in the same file from an earlier run, when the
      fingerprint drifted (the existing finding keeps its id and decisions).

    The origin decides which kind a pair is, never ``tool_evidence_json``: a merged agent finding holds a tool source
    and is still an agent finding, so two of them are a drifted fingerprint and need the similarity, not the family.

    ``repo_path`` is the project's repository, read for the snippets the similarity needs; without it the similarity
    compares the titles, the checks and the files only. A pair a human split is never merged again.
    """
    active = provider or similarity.DeterministicShingleProvider()
    current = _current_findings(conn, project_key, audit_run_id)
    files = sorted({
        normalize_rel_path(str(row.get("file_path") or "")) for row in current
    } - {""})
    others = _other_findings(conn, project_key, audit_run_id, files=files)

    def _new(row: Mapping[str, Any]) -> bool:
        """Whether this run created the finding: a drift pair needs this run's finding on one side.

        ``first_seen_run_id`` decides, not ``run_id``: an exact fingerprint match rewrites ``run_id`` to the run that
        saw the finding again, and such a finding is not new. A row written before the column existed falls back to
        ``run_id``.
        """
        first = str(row.get("first_seen_run_id") or "").strip()
        return (first or str(row.get("run_id") or "")) == audit_run_id

    current_ids = {str(row.get("finding_id") or "") for row in current}

    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = [
        (left, right)
        for index, left in enumerate(current)
        for right in current[index + 1:]
        # Two findings of earlier runs are not this run's drift: a pair needs this run's finding on one side.
        if _new(left) or _new(right)
    ]
    pairs.extend((left, right) for left in current if _new(left) for right in others)
    splits = _split_pairs(conn, project_key)
    texts: dict[str, str] = {}
    digests: dict[str, str] = {}
    merged: list[dict[str, str]] = []
    reopened_material_change: set[str] = set()
    gone: set[str] = set()
    # The pairs were built from snapshots taken before the loop; a merge changes the rows it joins, so each side is
    # re-read from the database before it is compared. A survivor that already holds a tool source therefore never
    # takes a second tool hit, and a row that was merged away is never merged again (ADR 0016 §4).
    state: dict[str, dict[str, Any]] = {
        str(row.get("finding_id") or ""): row for row in (*current, *others)
    }

    def _fresh(finding_id: str) -> dict[str, Any] | None:
        """The finding as the database holds it now, or ``None`` when it is gone or already merged away."""
        row = state.get(finding_id)
        if row is None:
            return None
        if str(row.get("merged_into_finding_id") or "").strip():
            return None
        return row

    for left, right in pairs:
        left_id = str(left.get("finding_id") or "")
        right_id = str(right.get("finding_id") or "")
        if not left_id or not right_id or left_id == right_id:
            continue
        if left_id in gone or right_id in gone:
            continue
        if frozenset((left_id, right_id)) in splits:
            continue
        left = _fresh(left_id)
        right = _fresh(right_id)
        if left is None or right is None:
            continue
        method = _match_method(
            left, right, active, texts, repo_path, conn, audit_run_id=audit_run_id, digests=digests
        )
        if method is None:
            continue
        if method == MERGE_METHOD_DRIFT and left_id in current_ids and right_id in current_ids:
            # Both findings are present in this run under their own fingerprints: neither drifted into the other.
            continue
        if method == MERGE_METHOD_DRIFT:
            survivor, loser = _drift_survivor(left, right, audit_run_id)
        else:
            survivor, loser = _survivor_and_loser(left, right)
        survivor_id = str(survivor.get("finding_id") or "")
        loser_id = str(loser.get("finding_id") or "")
        if not _merge_pair(
            conn,
            project_key=project_key,
            audit_run_id=audit_run_id,
            survivor_id=survivor_id,
            loser_id=loser_id,
            method=method,
            reopened_material_change=reopened_material_change,
        ):
            continue
        gone.add(loser_id)
        state.pop(loser_id, None)
        refreshed = conn.execute("SELECT * FROM findings WHERE finding_id=?", (survivor_id,)).fetchone()
        if refreshed is not None:
            state[survivor_id] = dict(refreshed)
        merged.append({"survivor": survivor_id, "merged": loser_id, "method": method})
    if merged:
        record_event(
            conn,
            MERGED_EVENT,
            project_key=project_key,
            run_id=audit_run_id,
            details={
                "provider": _serving_name(active),
                "model": _serving_model(active),
                "threshold": _threshold_of(active),
                "fallback_reason": _fallback_reason(active),
                "merged": merged,
            },
            jsonl_path=jsonl_path,
        )
    return {
        "provider": _serving_name(active),
        "model": _serving_model(active),
        "threshold": _threshold_of(active),
        "fallback_reason": _fallback_reason(active),
        "merged": merged,
        "count": len(merged),
        "reopened_material_change": sorted(reopened_material_change),
    }


# --- the undo ---------------------------------------------------------------------------------------------------


def unmerge_finding(db_path: Path, finding_id: str, *, jsonl_path: Path | None = None) -> dict[str, Any]:
    """Split a merge back into its sources, and never merge that pair again (ADR 0016 §4).

    The survivor's ``merged_sources_json`` is flattened, so it lists every source the merge joined, including the
    ones that came through a nested merge. Each of them goes back to its own pre-merge snapshot — the state it had
    before it was first merged into anything: its own evidence class, tool evidence, repro and origin, its lifecycle
    and execution eligibility, its ``merge_method`` and ``merged_sources_json`` cleared, and
    ``merged_into_finding_id`` NULL. Its own fingerprint stops being an alias of the survivor, and every pair among
    the split's findings is recorded in ``finding_merge_splits``, so the next finalization never joins them again.

    The survivor gets its own snapshot back the same way. Its lifecycle and execution eligibility are left alone:
    they are the live state a human may have decided on since the merge, not part of the snapshot. A finding that is
    not a merge is a ``ValueError``.
    """
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (str(finding_id),)).fetchone()
        if row is None:
            raise ValueError(f"Unknown finding '{finding_id}'.")
        method = merge_method_of(dict(row))
        if not method:
            raise ValueError(f"Finding '{finding_id}' is not a merge; there is nothing to split.")
        project_key = str(row["project_key"])
        sources = merged_sources(dict(row))
        own = next(
            (source for source in sources if str(source.get("finding_id") or "") == str(finding_id)),
            None,
        )
        restored: list[str] = []
        for source in sources:
            source_id = str(source.get("finding_id") or "")
            if not source_id or source_id == str(finding_id):
                continue
            loser = conn.execute("SELECT * FROM findings WHERE finding_id=?", (source_id,)).fetchone()
            if loser is None:
                continue
            lifecycle = str(source.get("lifecycle") or "OPEN")
            conn.execute(
                """UPDATE findings SET lifecycle=?, execution_eligible=?, merged_into_finding_id=NULL,
                       origin=?, evidence_class=?, tool_evidence_json=?, repro_json=?,
                       merge_method=NULL, merged_sources_json=NULL, updated_at=CURRENT_TIMESTAMP
                   WHERE finding_id=?""",
                (
                    lifecycle,
                    int(source.get("execution_eligible") or 0),
                    str(source.get("origin") or "").strip().lower() or origin_of(loser),
                    str(source.get("evidence_class") or "") or evidence_class_of(dict(loser)),
                    source.get("tool_evidence_json"),
                    source.get("repro_json"),
                    source_id,
                ),
            )
            conn.execute(
                "DELETE FROM finding_aliases WHERE project_key=? AND finding_id=?", (project_key, source_id)
            )
            # The merged-away fingerprint pointed at the survivor: left in place, a later run producing it would
            # match the survivor again, and the split would not hold.
            loser_fingerprint = str(loser["fingerprint"] or "")
            if loser_fingerprint:
                conn.execute(
                    """DELETE FROM finding_aliases
                       WHERE project_key=? AND alias_fingerprint=? AND finding_id=?""",
                    (project_key, loser_fingerprint, str(finding_id)),
                )
            _history(conn, source_id, project_key, None, "ARCHIVED", lifecycle, f"UNMERGED_FROM:{finding_id}")
            restored.append(source_id)
        conn.execute(
            """UPDATE findings SET merge_method=NULL, merged_sources_json=NULL, evidence_class=?, origin=?,
                   tool_evidence_json=?, repro_json=?, updated_at=CURRENT_TIMESTAMP WHERE finding_id=?""",
            (
                str((own or {}).get("evidence_class") or evidence_class_of(dict(row))),
                str((own or {}).get("origin") or "").strip().lower() or origin_of(row),
                (own or {}).get("tool_evidence_json"),
                (own or {}).get("repro_json"),
                str(finding_id),
            ),
        )
        # Every pair among the split's findings is recorded, so the next finalization keeps them apart instead of
        # joining them again.
        for index, first in enumerate(restored):
            _record_split(conn, project_key, str(finding_id), first)
            for second in restored[index + 1:]:
                _record_split(conn, project_key, first, second)
        record_event(
            conn,
            UNMERGED_EVENT,
            project_key=project_key,
            details={"finding_id": str(finding_id), "method": method, "restored": restored},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return {
        "finding_id": str(finding_id),
        "project_key": project_key,
        "method": method,
        "restored": restored,
        "count": len(restored),
    }


def merge_summary(finding: Mapping[str, Any]) -> str:
    """One line for a report: how the finding was merged and how many sources it keeps."""
    method = merge_method_of(finding)
    if not method:
        return ""
    sources = merged_sources(finding)
    count = len(sources) or 1
    return f"{method} ({count} sources)"


def merge_sources_text(finding: Mapping[str, Any]) -> str:
    """The sources of a merge as one line: each source's check, class and id, in the order they were joined."""
    parts: list[str] = []
    for source in merged_sources(finding):
        check_id = str(source.get("check_id") or "LEGACY")
        evidence_class = str(source.get("evidence_class") or DEFAULT_EVIDENCE_CLASS)
        finding_id = str(source.get("finding_id") or "")
        parts.append(f"`{check_id}` {evidence_class} `{finding_id}`")
    return ", ".join(parts)
