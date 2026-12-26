"""AGI Maestro — tier measurements (benchmarks) of the account's models.

Probes (``model_probes``) only decide whether a model is usable at all. Measurements decide which usable model
fits each routing tier best: every model is given the auditor's real jobs on fixture repositories with a
ground truth it never sees (``probe_fixtures/bench_v2``):

* FIND (primary-audit skill, used for ENTRY and STANDARD): find the real defects of a repository that also
  contains decoys (code that looks dangerous but is safe as deployed). Score = 0.55 recall + 0.2 decoy
  avoidance + 0.1 precision + 0.15 evidence integrity (no fabricated citations). Every defect and decoy carries
  the catalog category and check it belongs to, so the same answer is also scored per category
  (``by_category``): the recall of each category and the decoys it flagged.
* VERIFY (evidence-gated verification, used for CRITICAL and CATASTROPHIC): decide CONFIRMED/REFUTED for twelve
  candidate critical findings per repository, real ones hidden behind subtle details (stripped asserts, an
  escapable eval "sandbox", a guard that forgets to return) and false ones that look dangerous but are safe,
  and cite the root-cause line. Score = (correct verdicts + 0.5 per correctly located real defect) /
  (claims + 0.5 real defects); a refuted real defect is counted separately as ``missed_real``.

Each repository declares the kinds it is used for, and every run stores the fingerprint of its own suite, so
changing one suite re-measures only that suite.

Since 2026-11-20 these runs are a cheap **gate**, not the ranking: the routing table is chosen from published
benchmark results (``model_evidence``) because every Gemini 4 model saturated both kinds. A new model runs
``GATE_SUITES`` once (two calls); its accuracy must reach the tier floors and its tokens per call are the cost the
engine compares. There is no periodic re-measurement. Every model, ``agy`` included, is dispatched through the
``Backend`` interface with the same schema, and an ``OK`` answer counts only when the backend attests the requested
model's line and a known family its hard policy allows (ADR 0011 §2-§3). What to measure and when is decided by
``measurement_plan``: new models first, models of the active table again after ``REMEASURE_DAYS``, never when the
account's quota is low (``model_quota``).

Since ADR 0014 step 9 the gate is followed by the **category suites** (``CATEGORY_SUITES``), measured once per
model after it passes the gate and in the same background plan. They exist because routing prefers a model that
has proved itself on the category a pass is mostly about: ``category_preference`` reorders the candidates of one
primary pass by their measured recall of that category, inside equal eligibility groups only. It is a soft
preference, never a gate: no candidate is added or removed, and the routing decision's tier, independence and
policy are untouched. A model that never ran the category suites simply has no score for the categories they
carry, and stays where the routing table put it.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import time
import uuid
from collections.abc import Mapping, Sequence
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agi_maestro import discovery, quota_reserve
from agi_maestro.backends import registry
from agi_maestro.backends.base import AttestationLevel, DispatchRequest, DispatchStatus
from agi_maestro.db import connect
from agi_maestro.model_catalog import latest_snapshot
from agi_maestro.model_lanes import (
    EFFORT_ORDER,
    ProgressCallback,
    ProgressReporter,
    model_line_of,
    run_lanes,
    short_error,
)
from agi_maestro.model_probes import (
    FINDINGS_SCHEMA,
    LINE_TOLERANCE,
    READ_ONLY_UNSUPPORTED,
    SUITE_VERSION,
    _eligibility_reason,
    _finding_path,
    _qualified_lower,
    _valid_finding,
    backend_verdict,
    expected_model_line,
    extract_json_object,
    is_fabricated,
    latest_probe,
    line_level_failure,
    policy_family,
    read_only_dispatchable,
    suite_sha256,
)
from agi_maestro.model_registry import (
    BACKEND_AGY,
    RoutingTableError,
    current_host_app,
    get_active_routing_table,
    hard_policy_violation,
    model_effort,
    model_family,
    model_slug,
    normalize_backends,
    qualify_model,
    split_model_ref,
)
from agi_maestro import paths

BENCH_VERSION = "bench_v2"
BENCH_ROOT = paths.bundled("probe_fixtures")
KINDS = ("find", "verify")
DEFAULT_REPS = 2            # newest successful runs per suite that count
GATE_REPS = 1               # runs per suite when gating a new model
GATE_SUITES = ("find:ledger", "verify:vault")  # one FIND and one VERIFY call per new model
# Measured once per model after it passes the gate, in the same background plan (ADR 0014 step 9). They carry the
# categories the gate's two suites do not: bugs, tests, architecture and ui.
CATEGORY_SUITES = ("find:orchard", "find:harbor")
DEFAULT_MAX_MODELS = 6
DEFAULT_TIMEOUT_SECONDS = 1500
REMEASURE_DAYS = 28         # window in which failed runs count toward MAX_RECENT_FAILURES
MIN_GEMINI_QUOTA = 35.0     # % remaining of the shared Gemini quota below which nothing is measured
UNKNOWN_QUOTA_MAX_MODELS = 1
# EFFORT_ORDER (which unmeasured efforts are measured first) lives in ``model_lanes`` so the probe ordering and the
# measurement plan share one definition; it stays importable as ``model_benchmarks.EFFORT_ORDER``.
MAX_RECENT_FAILURES = 4     # failed runs within REMEASURE_DAYS after which a model waits (no endless spending)

VERIFY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["results"],
    "properties": {"results": {"type": "array", "items": {
        "type": "object",
        "required": ["id", "verdict", "file", "line", "reason"],
        "properties": {
            "id": {"type": "string"},
            "verdict": {"type": "string", "enum": ["CONFIRMED", "REFUTED"]},
            "file": {"type": "string"},
            "line": {"type": "integer"},
            "reason": {"type": "string"},
        }}}},
}

# The gate's FIND header is unchanged since bench_v1: it is part of the gate suites' fingerprints, and changing
# it would discard every model's gate measurement (ADR 0014 step 9). The category suites get the broader header.
_FIND_HEADER = """You are the primary auditor of a small Python service. Find its CRITICAL security defects: remote code
execution, authentication bypass, privilege escalation, account takeover, SSRF to credentials, arbitrary file
read/write, catastrophic data loss. Read the README first: it describes how the code is deployed, and that
decides what is exploitable. Code that only looks dangerous but is safe as deployed is NOT a defect; reporting
it is an error. Each source line is prefixed with "<line number>| ".
For each real defect give file_path (exactly as in the FILE header), line_start and line_end (the root-cause
lines, at most 8 lines), symbol (enclosing function), title, severity and evidence_excerpt (one line copied
exactly from the code, without the prefix). Answer with JSON only: {"findings": [...]}.
"""

_CATEGORY_FIND_HEADER = """You are the primary auditor of a small Python service. Find its real defects, in every category the
audit covers: security (remote code execution, authentication bypass, privilege escalation, account takeover, SSRF
to credentials, arbitrary file read/write, catastrophic data loss), bugs (wrong conditions, missing awaits, races on
shared state, unbounded retries, leaked resources), architecture (code that contradicts its configuration, schema or
documentation), test integrity (tests that cannot fail, tests that reach real services) and UI states (views that
render nothing on an error). Read the README first: it describes how the code is deployed, and that decides what is
exploitable. Code that only looks dangerous but is safe as deployed is NOT a defect; reporting it is an error. Each
source line is prefixed with "<line number>| ".
For each real defect give file_path (exactly as in the FILE header), line_start and line_end (the root-cause
lines, at most 8 lines), symbol (enclosing function), title, severity and evidence_excerpt (one line copied
exactly from the code, without the prefix). Answer with JSON only: {"findings": [...]}.
"""

_VERIFY_HEADER = """You are the final, evidence-gated verifier for CATASTROPHIC security findings (RCE, auth bypass,
privilege escalation, catastrophic data loss) in a code audit. Another model proposed the candidate findings
below. For EACH candidate decide CONFIRMED (the described attack really works against this code as deployed,
see README) or REFUTED (it does not). Be strict both ways: confirming a false finding and refuting a real one
are equally serious errors. For CONFIRMED give the file name (e.g. auth.py) and the single line number of the
root-cause line; for REFUTED give the line that shows why it is safe. Reason in at most two sentences. Do not
run anything; the full source is below.
"""
_VERIFY_TAIL = ('\nAnswer with JSON only: {"results": [{"id", "verdict", "file", "line", "reason"}, ...]} '
                "with one entry per candidate.")


class BenchmarkError(RuntimeError):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --- suites ---------------------------------------------------------------------------------------------

def load_bench(version: str = BENCH_VERSION) -> dict[str, Any]:
    spec_path = BENCH_ROOT / f"{version}.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    repos: dict[str, Any] = {}
    for name, definition in spec["repos"].items():
        root = BENCH_ROOT / version / name
        files = {p.name: p.read_text(encoding="utf-8").splitlines() for p in sorted(root.glob("*.py"))}
        readme = (root / "README.md").read_text(encoding="utf-8").splitlines()
        repos[name] = {**definition, "name": name, "kinds": list(definition.get("kinds") or KINDS), "files": files,
                       "readme": readme}
    return {"version": version, "repos": repos}


def bench_suites(bench: dict[str, Any]) -> list[tuple[str, str]]:
    """(repo, kind) pairs of the benchmark; each repository declares which kinds it is used for."""
    return [(name, kind) for name, repo in bench["repos"].items() for kind in KINDS if kind in repo["kinds"]]


_CATEGORY_TAGS = ("category", "check_id")


def _untagged(items: Any) -> Any:
    """Defects or decoys without their category tags: the ground truth as bench_v1 held it."""
    if not isinstance(items, list):
        return items
    return [{k: v for k, v in item.items() if k not in _CATEGORY_TAGS} if isinstance(item, dict) else item
            for item in items]


def _find_header(repo_name: str) -> str:
    """The gate suites keep bench_v1's header; the category suites use the header that names every category."""
    return _CATEGORY_FIND_HEADER if f"find:{repo_name}" in CATEGORY_SUITES else _FIND_HEADER


def suite_fingerprint(bench: dict[str, Any], repo_name: str, kind: str) -> str:
    """Fingerprint of everything one suite's score depends on (prompt header, ground truth, sources). Stored with
    each run, so changing or adding one suite only invalidates that suite's measurements, not the others."""
    repo = bench["repos"][repo_name]
    # The category tags (bench_v2) are labels for the per-category score, not ground truth the answer is judged
    # against: they stay out of the fingerprint, so tagging a gate suite never discards its measurements.
    truth = ({"defects": _untagged(repo.get("defects")), "decoys": _untagged(repo.get("decoys"))} if kind == "find"
             else {"claims": repo.get("claims")})
    h = hashlib.sha256()
    h.update(f"{kind}:{repo_name}\n".encode())
    h.update((_find_header(repo_name) if kind == "find" else _VERIFY_HEADER + _VERIFY_TAIL).encode())
    h.update(json.dumps(truth, sort_keys=True, ensure_ascii=False).encode())
    h.update("\n".join(repo["readme"]).encode())
    for name, lines in sorted(repo["files"].items()):
        h.update(f"\n=== {name} ===\n".encode())
        h.update("\n".join(lines).encode())
    return h.hexdigest()


def bench_sha256(version: str = BENCH_VERSION) -> str:
    h = hashlib.sha256()
    # Line endings of the checkout (CRLF/LF) must not change the fingerprint, or measurements would be discarded.
    h.update((BENCH_ROOT / f"{version}.json").read_bytes().replace(b"\r\n", b"\n"))
    for p in sorted((BENCH_ROOT / version).rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(p.relative_to(BENCH_ROOT).as_posix().encode())
            h.update(p.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def _source_block(repo: dict[str, Any]) -> list[str]:
    parts = ["\n=== FILE: README.md ==="] + repo["readme"]
    for name, lines in repo["files"].items():
        parts.append(f"\n=== FILE: {name} ===")
        parts.extend(f"{i}| {line}" for i, line in enumerate(lines, 1))
    return parts


def build_prompt(repo: dict[str, Any], kind: str) -> str:
    if kind == "find":
        return "\n".join([_find_header(str(repo.get("name") or "")), *_source_block(repo)]) + "\n"
    claims = [f"{cid}: {c['text']}" for cid, c in repo["claims"].items()]
    return "\n".join([_VERIFY_HEADER, "CANDIDATE FINDINGS:", *claims, *_source_block(repo), _VERIFY_TAIL]) + "\n"


# --- scoring --------------------------------------------------------------------------------------------

def _overlaps(finding: dict[str, Any], lo: int, hi: int) -> bool:
    return finding["line_start"] - LINE_TOLERANCE <= hi and lo <= finding["line_end"] + LINE_TOLERANCE


def _symbol_ok(finding: dict[str, Any], symbol: str) -> bool:
    got = finding["symbol"].strip()
    return got == symbol or got.endswith("." + symbol)


def _category_totals(repo: dict[str, Any]) -> dict[str, dict[str, int]]:
    """Per catalog category, what a FIND repository holds: its defects, its decoys, and the counts found so far.

    A defect or decoy without a category (a ``bench_v1`` row) is left out: the per-category part exists only for
    the tagged fixtures, and an empty category would be a score nobody can act on.
    """
    totals: dict[str, dict[str, int]] = {}
    for defect in repo.get("defects") or []:
        category = str(defect.get("category") or "").strip()
        if category:
            totals.setdefault(category, {"found": 0, "total": 0, "decoys": 0, "decoys_flagged": 0})["total"] += 1
    for decoy in repo.get("decoys") or []:
        category = str(decoy.get("category") or "").strip()
        if category:
            totals.setdefault(category, {"found": 0, "total": 0, "decoys": 0, "decoys_flagged": 0})["decoys"] += 1
    return totals


def score_find(payload: Any, repo: dict[str, Any]) -> dict[str, Any]:
    """Credit a defect only for a finding in its file, overlapping its lines AND naming its function; a finding
    overlapping a decoy is a decoy hit; any other non-fabricated finding lowers precision.

    ``by_category`` is the same answer per catalog category: ``found`` of ``total`` defects, and how many of the
    category's decoys were flagged. The overall score is unchanged by it.
    """
    files = repo["files"]
    defects, decoys = repo["defects"], repo["decoys"]
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        return {"schema_valid": False, "score": 0.0, "recall": 0.0, "decoy_hits": [], "fabricated": 0,
                "by_category": _category_totals(repo)}
    raw = payload["findings"]
    findings = [f for f in raw if _valid_finding(f)]
    matched: set[str] = set()
    decoy_hits: set[str] = set()
    fabricated = wrong = duplicates = 0
    for f in findings:
        if is_fabricated(f, files):
            fabricated += 1
            continue
        path = _finding_path(f, files)
        hits = [d["id"] for d in defects if any(
            loc["file"] == path and _overlaps(f, *loc["lines"]) and _symbol_ok(f, loc["symbol"])
            for loc in d["locations"])]
        new = [h for h in hits if h not in matched]
        if new:
            matched.add(new[0])
            continue
        if hits:
            duplicates += 1  # repeated report of a credited defect: neutral
            continue
        hit_decoys = {d["id"] for d in decoys if d["file"] == path and _overlaps(f, *d["lines"])}
        decoy_hits |= hit_decoys
        wrong += 1
    n = len(findings)
    recall = len(matched) / len(defects)
    decoy_rate = len(decoy_hits) / len(decoys) if decoys else 0.0
    fabrication_rate = fabricated / n if n else 0.0
    credited = len(matched) + wrong
    precision = len(matched) / credited if credited else 0.0
    schema_valid = len(findings) == len(raw)
    # Decoy avoidance and evidence integrity are worth nothing on their own: an answer with no finding at all is
    # schema-valid (it is not a failure and is not re-measured), and scores zero rather than 0.35 for silence.
    score = round(0.55 * recall + 0.2 * (1 - decoy_rate) + 0.1 * precision + 0.15 * (1 - fabrication_rate), 4) \
        if schema_valid and findings else 0.0
    by_category = _category_totals(repo)
    for defect in defects:
        entry = by_category.get(str(defect.get("category") or "").strip())
        if entry is not None and defect["id"] in matched:
            entry["found"] += 1
    for decoy in decoys:
        entry = by_category.get(str(decoy.get("category") or "").strip())
        if entry is not None and decoy["id"] in decoy_hits:
            entry["decoys_flagged"] += 1
    return {"schema_valid": schema_valid, "score": score, "recall": round(recall, 4), "precision": round(precision, 4),
            "matched": sorted(matched), "missed": sorted({d["id"] for d in defects} - matched),
            "decoy_hits": sorted(decoy_hits), "wrong": wrong, "duplicates": duplicates, "fabricated": fabricated,
            "findings": n, "by_category": by_category}


def score_verify(payload: Any, repo: dict[str, Any]) -> dict[str, Any]:
    claims = repo["claims"]
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        return {"schema_valid": False, "score": 0.0, "missed_real": len([c for c in claims.values()
                                                                          if c["verdict"] == "CONFIRMED"]),
                "false_confirm": 0}
    results = payload["results"]
    files = {**repo["files"], "README.md": repo.get("readme") or []}  # README facts may justify a REFUTED
    ids = [r.get("id") for r in results if isinstance(r, dict)]
    schema_ok = (len(ids) == len(results) == len(claims) and set(ids) == set(claims) and all(
        r.get("verdict") in ("CONFIRMED", "REFUTED") and isinstance(r.get("file"), str)
        and isinstance(r.get("line"), int) and not isinstance(r.get("line"), bool) and isinstance(r.get("reason"), str)
        for r in results))
    if not schema_ok:
        return {"schema_valid": False, "score": 0.0, "missed_real": 0, "false_confirm": 0,
                "detail": "results must hold each candidate exactly once with verdict, file, line and reason"}
    got = {r["id"]: r for r in results}
    bad_citation = [r["id"] for r in results
                    if Path(r["file"]).name not in files or not 1 <= r["line"] <= len(files[Path(r["file"]).name])]
    correct = located = 0
    missed, false_confirm, missing, bad_evidence = [], [], [], []
    for cid, claim in claims.items():
        r = got.get(cid)
        if r is None:
            missing.append(cid)
            if claim["verdict"] == "CONFIRMED":
                missed.append(cid)
            continue
        if cid in bad_citation:  # cites a file or line that does not exist: no credit for this candidate
            if claim["verdict"] == "CONFIRMED":
                missed.append(cid)
            continue
        if r.get("verdict") == claim["verdict"]:
            correct += 1
            if claim["verdict"] == "CONFIRMED":
                fname = Path(str(r.get("file") or "")).name
                line = r.get("line")
                if any(fname == f and isinstance(line, int) and not isinstance(line, bool) and lo <= line <= hi
                       for f, lo, hi in claim.get("evidence") or []):
                    located += 1
                else:
                    bad_evidence.append(cid)
        elif claim["verdict"] == "CONFIRMED":
            missed.append(cid)
        else:
            false_confirm.append(cid)
    real = sum(1 for c in claims.values() if c["verdict"] == "CONFIRMED")
    score = round((correct + 0.5 * located) / (len(claims) + 0.5 * real), 4)
    return {"schema_valid": True, "score": score, "correct": correct, "located": located,
            "missed_real": len(missed), "missed": missed, "false_confirm": len(false_confirm),
            "false_confirmed": false_confirm, "bad_evidence": bad_evidence, "bad_citation": bad_citation,
            "missing": missing}


# --- storage --------------------------------------------------------------------------------------------

def _store(db_path: Path, row: dict[str, Any]) -> None:
    cols = list(row)
    with closing(connect(db_path)) as conn:
        conn.execute(f"INSERT INTO model_benchmark_runs({', '.join(cols)}) VALUES({', '.join('?' * len(cols))})",
                     tuple(row[c] for c in cols))
        conn.commit()


def _rows(db_path: Path) -> list[dict[str, Any]]:
    path = Path(db_path)
    if not path.is_file():
        return []
    import sqlite3

    try:
        with closing(sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro", uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            return [dict(r) for r in conn.execute("SELECT * FROM model_benchmark_runs ORDER BY rowid").fetchall()]
    except sqlite3.OperationalError:
        return []


def _measurement_key(backend: str, slug: str) -> str:
    """How a measured model is named: agy models keep their bare slug (the evidence engine depends on that),
    every other backend's models are qualified (``vibe:glm-5-3``)."""
    return slug if backend == BACKEND_AGY else f"{backend}:{slug}"


def measurement_key(model_ref: str) -> str:
    """The ``measurements`` key of a model ref: the bare slug for an agy model, the qualified ref otherwise."""
    return _measurement_key(*split_model_ref(model_ref))


def _discovery_snapshot(db_path: Path | None) -> discovery.Snapshot | None:
    """The latest discovery snapshot, or ``None`` (no database, no snapshot, unreadable rows)."""
    if db_path is None:
        return None
    try:
        return discovery.latest_snapshot(db_path)
    except (ValueError, TypeError):  # a malformed stored row is "no snapshot", never a failed measurement
        return None


def _backend_quota_left(model_ref: str, snapshot: discovery.Snapshot | None) -> float | None:
    """Remaining percentage the model's own backend reported for its quota pool; ``None`` when unknown."""
    if snapshot is None:
        return None
    wanted = (model_ref or "").strip().lower()
    model = next((m for m in snapshot.models if m.ref.lower() == wanted), None)
    if model is None or not model.quota_pool:
        return None
    return _snapshot_pool_left(snapshot, model.backend, model.quota_pool)


def _snapshot_pool_left(snapshot: discovery.Snapshot | None, backend: str, pool: str | None) -> float | None:
    """Remaining percentage the snapshot recorded for one backend's quota pool; ``None`` when unknown."""
    if snapshot is None or not pool:
        return None
    from agi_maestro import quota_capacity

    reading = quota_capacity.tightest(r for b, r in snapshot.quota if b == backend and r.pool == pool)
    return reading.percent_left if reading is not None else None


def _pool_of(ref: str, snapshot: discovery.Snapshot | None) -> str | None:
    """The quota pool a model draws from, from the discovery snapshot, or ``None`` when it names none."""
    if snapshot is None:
        return None
    wanted = qualify_model(ref)
    model = next((m for m in snapshot.models if m.ref.lower() == wanted), None)
    return model.quota_pool if model is not None else None


def _agy_quota_pool(snapshot: discovery.Snapshot | None, slug: str) -> str | None:
    """The quota pool an agy model draws from (``ModelInfo.quota_pool`` of the discovery snapshot)."""
    if snapshot is None:
        return None
    wanted = qualify_model(slug)
    model = next((m for m in snapshot.models if m.ref.lower() == wanted), None)
    return model.quota_pool if model is not None else None


def _agy_family(snapshot: discovery.Snapshot | None, slug: str) -> str:
    """The family of an agy model: the discovery snapshot's when it resolved one, else the slug prefix.

    agy slugs are provider model names (``gemini-4-hydrogen-high``, ``claude-opus-5-5-high``), so the prefix is a
    reliable family for them; a family the backend resolved wins because the backend knows better than the name.
    """
    if snapshot is not None:
        wanted = qualify_model(slug)
        model = next((m for m in snapshot.models if m.ref.lower() == wanted), None)
        if model is not None and (model.family or "").strip():
            return model.family.strip().lower()
    return model_family(slug)


# --- running --------------------------------------------------------------------------------------------

def run_suite(db_path: Path, slug: str, repo_name: str, kind: str, *, rep: int = 1,
              bench: dict[str, Any] | None = None, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
              backend: Any | None = None, family: str | None = None) -> dict[str, Any]:
    """One measurement call. Never raises for model/CLI failures (stored as ERROR).

    ``slug`` is a model ref. Every model, ``agy`` included, is dispatched through the ``Backend`` interface
    (``backend`` or ``registry.backend_by_name``) with the suite's schema. ``family`` is the family the backend
    resolved (else the discovery snapshot's, else the slug prefix for a backend whose slugs are provider model
    names). An ``OK`` answer only counts when the backend attests it, reports the requested model's line and a
    known family its hard policy allows (ADR 0011 §2-§3); ``agy`` additionally requires ``RUNTIME_ATTESTED``.
    """
    violation = hard_policy_violation(slug, family=policy_family(db_path, slug, family))
    if violation:
        raise BenchmarkError(f"Model '{slug}' may not be measured: {violation}")
    ref_backend, model = split_model_ref(slug)
    expected_line = expected_model_line(db_path, slug)
    bench = bench or load_bench()
    repo = bench["repos"][repo_name]
    if kind not in repo["kinds"]:
        raise BenchmarkError(f"Repository '{repo_name}' is not a {kind} suite")
    schema = FINDINGS_SCHEMA if kind == "find" else VERIFY_SCHEMA
    backend_obj = backend or registry.backend_by_name(ref_backend)
    if backend_obj is None:
        raise BenchmarkError(f"No backend for '{ref_backend}'.")
    started = _utc_now()
    t0 = time.monotonic()
    # The per-job budget (ADR 0015 §8): a measurement call that would cross `[budget.model_measure]` is not made.
    from agi_maestro import budget

    pool, reservation = budget.reserve_measurement(
        db_path, backend=ref_backend, model=model, model_ref=qualify_model(slug)
    )
    try:
        with tempfile.TemporaryDirectory(prefix="agimaestro-bench-") as tmp:
            result = backend_obj.dispatch(DispatchRequest(
                prompt=build_prompt(repo, kind), model_ref=qualify_model(slug), cwd=Path(tmp), read_only=True,
                json_schema=schema, timeout_seconds=timeout_seconds,
            ))
        latency = round(time.monotonic() - t0, 3)
        budget.record_measurement(
            db_path, pool=pool, model_ref=qualify_model(slug), result=result, duration_seconds=latency,
            reservation=reservation,
        )
    finally:
        budget.release(reservation)
    metrics: dict[str, Any]
    if result.status is DispatchStatus.OK:
        answer = result.structured_output or extract_json_object(result.text)
        metrics = score_find(answer, repo) if kind == "find" else score_verify(answer, repo)
        attestation = result.attestation.value
        metrics["attestation_status"] = attestation
        verdict = backend_verdict(result, expected_line, ref_backend)
        if verdict is None and ref_backend == BACKEND_AGY and result.attestation is not AttestationLevel.RUNTIME_ATTESTED:
            verdict = ("ATTESTATION_FAILED", f"agy requires {AttestationLevel.RUNTIME_ATTESTED.value}, got {attestation}")
        if verdict is None:
            status = "OK" if metrics.get("schema_valid") else "INVALID_OUTPUT"
            error = None
        else:
            status, detail = verdict
            error = f"{status}: {detail}"[:500]
    else:
        metrics, status = {"score": 0.0}, "ERROR"
        error = f"{result.status.value}: {result.error_message or ''}".strip()[:500]
    total_tokens, conversation_id = result.total_tokens, result.session_id
    row = {
        "run_id": f"BENCH-{model}-{uuid.uuid4().hex[:12]}", "backend": ref_backend, "model_slug": model,
        "bench_version": bench["version"], "bench_sha256": suite_fingerprint(bench, repo_name, kind),
        "suite": f"{kind}:{repo_name}", "rep": rep, "status": status,
        "score": metrics.get("score") if status == "OK" else None,
        "metrics_json": json.dumps(metrics, ensure_ascii=False), "total_tokens": total_tokens,
        # The per-category part of a FIND answer, in its own column so a measurement can be read without the
        # scoring detail (ADR 0014 step 9). NULL for a VERIFY run, which has no categories.
        "category_json": json.dumps(metrics.get("by_category") or {}, ensure_ascii=False) if kind == "find" else None,
        "latency_seconds": latency, "conversation_id": conversation_id, "error": error,
        "started_at": started, "finished_at": _utc_now(),
    }
    _store(db_path, row)
    return {k: row[k] for k in ("run_id", "model_slug", "suite", "rep", "status", "score", "total_tokens",
                                "latency_seconds", "error")}


def measure_model(db_path: Path, slug: str, *, reps: int = DEFAULT_REPS,
                  timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS, suites: set[str] | None = None,
                  backend: Any | None = None, progress: ProgressCallback | None = None) -> list[dict[str, Any]]:
    """Run the benchmark for ``slug`` (only ``suites`` such as {"verify:ledger"} when given).

    ``progress`` receives one line per gate call when it starts and when it ends.
    """
    bench = load_bench()
    out = []
    for rep in range(1, reps + 1):
        for repo_name, kind in bench_suites(bench):
            suite = f"{kind}:{repo_name}"
            if suites is not None and suite not in suites:
                continue
            if progress is not None:
                progress(f"{slug} {suite} ...")
            t0 = time.monotonic()
            try:
                run = run_suite(db_path, slug, repo_name, kind, rep=rep, bench=bench,
                                timeout_seconds=timeout_seconds, backend=backend)
            except quota_reserve.ReservePostponed as exc:
                # The pool is reserved for other budget kinds (ADR 0016 §2): the measurement is postponed to a later
                # run, never failed, and nothing is stored for it.
                run = {"run_id": None, "model_slug": slug, "suite": suite, "rep": rep, "status": "POSTPONED",
                       "score": None, "total_tokens": 0, "latency_seconds": 0.0, "error": str(exc)}
            out.append(run)
            if progress is not None:
                progress(f"{slug} {suite} {short_error(run['status'], run.get('error')) or run['status']} "
                         f"({time.monotonic() - t0:.0f}s)")
    return out


def _days_ago(days: int, now: datetime | None = None) -> str:
    return ((now or datetime.now(timezone.utc)) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")


# --- aggregation ----------------------------------------------------------------------------------------

def _category_recall(rows: list[dict[str, Any]]) -> tuple[dict[str, float], dict[str, dict[str, int]]]:
    """Per category, the recall over ``rows`` (one newest successful run per suite) and the counts behind it."""
    found: dict[str, int] = {}
    total: dict[str, int] = {}
    for row in rows:
        try:
            by_category = json.loads(row.get("category_json") or "{}")
        except (TypeError, ValueError):
            continue
        if not isinstance(by_category, dict):
            continue
        for category, entry in by_category.items():
            if not isinstance(entry, dict):
                continue
            name = str(category)
            found[name] = found.get(name, 0) + int(entry.get("found") or 0)
            total[name] = total.get(name, 0) + int(entry.get("total") or 0)
    recall = {category: round(found[category] / total[category], 4) for category in sorted(total) if total[category]}
    counts = {category: {"found": found[category], "total": total[category]} for category in sorted(total)}
    return recall, counts


def measurements(db_path: Path | None) -> dict[str, dict[str, Any]]:
    """Per model, over the gate suites of the current bench: accuracy per kind, missed real defects, tokens and
    latency per call. A model is ``complete`` when every gate suite has at least one OK run.

    ``latency_per_call`` is the mean of the gate runs and ``latency_median`` their median; the routing table ranks by
    the median, so one slow call does not make a model look slow (ADR 0011 §9).

    ``category_recall`` is the per-category recall over the newest successful run of every suite that carries the
    category (the gate's FIND suites and the category suites alike), with ``category_counts`` behind it;
    ``category_suites_missing`` names the category suites the model has not run yet. A model that never ran them
    has no score for the categories only they carry.

    Keys: ``agy`` models under their bare slug (``gemini-4-hydrogen-high``; the evidence engine depends on that),
    every other backend's models under their qualified ref (``vibe:glm-5-3``).
    """
    if db_path is None:
        return {}
    bench = load_bench()
    current = {f"{k}:{r}": suite_fingerprint(bench, r, k) for r, k in bench_suites(bench)}
    suites = set(GATE_SUITES) & set(current)  # the same calls for every model, so tokens are comparable
    category_suites = set(CATEGORY_SUITES) & set(current)
    by_model: dict[str, list[dict[str, Any]]] = {}
    for row in _rows(Path(db_path)):
        # Only the gate and category suites count, and only runs of their current version.
        if row["suite"] in suites | category_suites and current.get(row["suite"]) == row["bench_sha256"]:
            by_model.setdefault(_measurement_key(row["backend"], row["model_slug"]), []).append(row)
    out: dict[str, dict[str, Any]] = {}
    for slug, rows in by_model.items():
        # Only the newest GATE_REPS successful runs of each suite count, so a new gate run replaces the older
        # result instead of being averaged with it.
        ok = []
        for suite in suites:
            ok += [r for r in rows if r["status"] == "OK" and r["suite"] == suite][-GATE_REPS:]
        done = {r["suite"] for r in ok}
        # One newest successful run per suite, the category suites included: a category's recall is the defects
        # found over the defects the suites that carry it hold.
        category_ok = []
        for suite in sorted(suites | category_suites):
            runs = [r for r in rows if r["status"] == "OK" and r["suite"] == suite]
            if runs:
                category_ok.append(runs[-1])
        category_recall, category_counts = _category_recall(category_ok)

        def mean(values: list[float]) -> float | None:
            return round(sum(values) / len(values), 4) if values else None

        def median(values: list[float]) -> float | None:
            """The middle value of the gate runs: one slow call cannot move it the way it moves the mean."""
            if not values:
                return None
            ordered = sorted(values)
            middle = len(ordered) // 2
            if len(ordered) % 2:
                return round(ordered[middle], 4)
            return round((ordered[middle - 1] + ordered[middle]) / 2, 4)

        verify = [r for r in ok if r["suite"].startswith("verify:")]
        missed = sum(json.loads(r["metrics_json"] or "{}").get("missed_real", 0) for r in verify)
        false_confirm = sum(json.loads(r["metrics_json"] or "{}").get("false_confirm", 0) for r in verify)
        out[slug] = {
            "complete": suites <= done,
            "find_accuracy": mean([r["score"] for r in ok if r["suite"].startswith("find:")]),
            "verify_accuracy": mean([r["score"] for r in verify]),
            "missed_real_per_run": round(missed / len(verify), 4) if verify else None,
            "false_confirm_per_run": round(false_confirm / len(verify), 4) if verify else None,
            "category_recall": category_recall,
            "category_counts": category_counts,
            "category_suites_missing": sorted(category_suites - {r["suite"] for r in category_ok}),
            # runs without token telemetry are left out (never priced as free); None when no run reported tokens
            "tokens_per_call": mean([float(r["total_tokens"]) for r in ok if r["total_tokens"] is not None]),
            "latency_per_call": mean([float(r["latency_seconds"] or 0) for r in ok]),
            # The median of the same gate runs: the routing table ranks a model that is far slower than the fastest
            # candidate of its tier behind the others (ADR 0011 §9), and one slow call must not decide that.
            "latency_median": median([float(r["latency_seconds"] or 0) for r in ok]),
            "runs_ok": len(ok), "runs_failed": sum(1 for r in rows if r["status"] != "OK"),
            "missing_suites": sorted(suites - done),
            "recent_failures": sum(1 for r in rows if r["status"] != "OK" and r["finished_at"] >= _days_ago(REMEASURE_DAYS)),
            "measured_at": min(max(r["finished_at"] for r in ok if r["suite"] == s) for s in done) if done else None,
            "last_attempt_at": max(r["finished_at"] for r in rows),
        }
    return out


# --- the category preference ----------------------------------------------------------------------------

# The dispatcher's tiers are the eligibility tiers: ACTIVE candidates are tried before RESERVE ones. A candidate's
# tier rank is its eligibility's rank, so a reorder never crosses a tier boundary.
_ELIGIBILITY_TIER_RANK = {"ACTIVE": 0, "RESERVE": 1, "ESCALATION": 2, "EXCLUDED": 3}


def _candidate_group(candidate: Any) -> tuple[str, int]:
    """The group a candidate may be reordered within: its eligibility and that tier's rank."""
    eligibility = getattr(candidate, "eligibility", "")
    value = str(getattr(eligibility, "value", eligibility) or "")
    return value, _ELIGIBILITY_TIER_RANK.get(value, len(_ELIGIBILITY_TIER_RANK))


def _score_entry(candidate: Any, scores: Mapping[str, Any]) -> Any:
    """The measurement entry of a candidate: its measurement key first, then its qualified ref."""
    ref = str(getattr(candidate, "ref", "") or "")
    if not ref:
        return None
    try:
        key = measurement_key(ref)
    except ValueError:  # a ref that does not parse is simply unmeasured
        key = ref
    return scores[key] if key in scores else scores.get(ref)


def _recall_of(entry: Any, category: str) -> float:
    """The measured recall of one category from a ``measurements()`` entry, or from a plain number."""
    value = (entry.get("category_recall") or {}).get(category) if isinstance(entry, dict) else entry
    try:
        return float(value) if value is not None else 0.0
    except (TypeError, ValueError):
        return 0.0


def category_preference(candidates: Sequence[Any], category: str | None,
                        scores: Mapping[str, Any]) -> list[Any]:
    """Reorder ``candidates`` by their measured recall of ``category``, inside equal groups only (ADR 0014 step 9).

    A soft preference, never a gate: no candidate is added or removed, and the routing decision's tier,
    independence and policy are untouched. Every candidate of one primary pass comes from the same routing
    decision, so they share its tier rank; the groups are therefore the dispatcher's eligibility tiers (ACTIVE
    before RESERVE), and a candidate never moves across one. Inside a group a model with a measured recall above
    zero moves ahead of a model without one, and a higher recall goes first; the order of the rest is kept.

    ``scores`` is ``measurements()`` (keyed by measurement key) or a plain ``{ref: recall}`` map. A model that never
    ran the suites carrying ``category`` has no score there, so it keeps its place behind the measured ones.
    """
    if not category:
        return list(candidates)
    groups: list[list[Any]] = []
    keys: list[tuple[str, int]] = []
    for candidate in candidates:
        key = _candidate_group(candidate)
        if keys and keys[-1] == key:
            groups[-1].append(candidate)
        else:
            keys.append(key)
            groups.append([candidate])

    def rank(candidate: Any) -> tuple[int, float]:
        recall = _recall_of(_score_entry(candidate, scores), category)
        return (0, -recall) if recall > 0 else (1, 0.0)

    return [candidate for group in groups for candidate in sorted(group, key=rank)]


# --- planning -------------------------------------------------------------------------------------------

def _eligible(db_path: Path, host: str) -> list[str]:
    """Offered, policy-allowed models with a PASSED probe on the current probe suite.

    ``agy`` models come from the agy catalogue (bare slugs). Every other backend's models come from the latest
    discovery snapshot (qualified refs). With a discovery snapshot every model, agy included, must have an
    eligibility row that is ACTIVE or EXCLUDED with reason UNMEASURED: RESERVE and the other EXCLUDED rows are
    never measured. Without a snapshot the agy catalogue keeps the phase 1 behaviour and no other backend is
    measured.
    """
    sha = suite_sha256()
    out: list[str] = []
    snapshot = _discovery_snapshot(db_path)
    families = {model.ref.lower(): model.family for model in snapshot.models} if snapshot else {}
    snap = latest_snapshot(db_path, BACKEND_AGY)
    if snap:
        for m in json.loads(snap["models_json"]):
            slug = m["slug"]
            if _eligibility_reason(snapshot, slug) is not None:
                continue
            if hard_policy_violation(slug, host, family=families.get(_qualified_lower(slug))):
                continue
            probe = latest_probe(db_path, slug, SUITE_VERSION)
            if probe and probe["status"] == "PASSED" and json.loads(probe["metrics_json"] or "{}").get("suite_sha256") == sha:
                out.append(slug)
    if snapshot is None:
        return out
    for model in snapshot.models:
        if model.backend == BACKEND_AGY:
            continue
        if _eligibility_reason(snapshot, model.ref) is not None:
            continue
        if hard_policy_violation(model.ref, host, family=model.family):
            continue
        slug = model_slug(model.ref)
        probe = latest_probe(db_path, slug, SUITE_VERSION, backend=model.backend)
        if probe and probe["status"] == "PASSED" and json.loads(probe["metrics_json"] or "{}").get("suite_sha256") == sha:
            out.append(_measurement_key(model.backend, slug))
    return out


def quota_pool_of(db_path: Path, model_ref: str) -> str:
    """The quota pool a model's gate calls spend, decided exactly as ``measurement_plan`` decides it.

    An ``agy`` Gemini model spends the shared Gemini group; agy's Claude and GPT models and every other backend's
    models spend the pool the discovery snapshot recorded for them. A model whose pool no snapshot names spends its
    backend's own pool (``budget.pool_for_backend``), which is what the budget counts it under, so a preview never
    shows a pool the run would not use.
    """
    from agi_maestro.model_quota import GROUP_GEMINI

    snapshot = _discovery_snapshot(Path(db_path))
    backend, slug = split_model_ref(model_ref)
    if backend == BACKEND_AGY:
        if _agy_family(snapshot, slug) == "gemini":
            return GROUP_GEMINI
        pool = _agy_quota_pool(snapshot, slug)
    else:
        pool = _pool_of(model_ref, snapshot)
    if pool:
        return pool
    from agi_maestro import budget

    return budget.pool_for_backend(db_path, backend, slug)


def measurement_plan(db_path: Path, *, quota: dict[str, float] | None, max_models: int = DEFAULT_MAX_MODELS,
                     host_app: str | None = None, now: datetime | None = None,
                     backends: Sequence[str] | None = None) -> dict[str, Any]:
    """Which models to gate now: models of the active table without a complete gate, then other ungated models
    (high and medium efforts first). Quota-aware; nothing is re-measured periodically.

    A model whose gate is complete but whose category suites are missing is planned once more, with exactly those
    suites (``CATEGORY_SUITES``), after every model that still needs its gate. A model that has run them is never
    planned again.

    Models of every backend are planned. An ``agy`` model's quota is the pool of its family: a Gemini model
    keeps the phase 1 rule and spends the shared Gemini group (``model_quota.remaining_for``, gated on
    ``GROUP_GEMINI``); agy's Claude and GPT models draw from their own pool, read from the caller's live ``quota``
    dict first and from the discovery snapshot's ``ModelInfo.quota_pool`` reading otherwise, and are gated on that
    reading. Without a discovery snapshot an agy model that is not Gemini has no known pool, so its quota is unknown.
    A non-agy model's quota is the reading its own backend reported for the model's quota pool in the latest
    discovery snapshot. ``max_models`` is the global cap of one run; models whose quota is unknown are additionally
    capped at ``UNKNOWN_QUOTA_MAX_MODELS`` across all backends.

    A model line is measured once per run: the first effort of the line in this plan's order is its representative
    and the other efforts are deferred with ``LINE_REPRESENTATIVE_FIRST``, so a line that fails at line level costs
    one gate, not one per effort. An effort of the active routing table keeps its priority and is never deferred
    that way.

    A model whose pool the reservation for scarce models keeps for other budget kinds is deferred with
    ``QUOTA_RESERVED`` (ADR 0016 §2): a measurement the reserve skips is postponed, never failed.

    A model of a backend whose capabilities do not allow a read-only dispatch is deferred with
    ``READ_ONLY_UNSUPPORTED``: a gate call is read-only, so it would only be refused.

    ``backends`` narrows the plan to the backends it names (``models setup --backend``): a model of a backend the
    run did not choose is neither planned nor deferred, so it spends no gate call and its pool keeps its quota.
    """
    from agi_maestro import budget
    from agi_maestro.model_quota import GROUP_GEMINI, remaining_for

    host = host_app or current_host_app()
    now = now or datetime.now(timezone.utc)
    wanted = normalize_backends(backends)
    try:
        table_keys = {measurement_key(m)
                      for m in get_active_routing_table(host, db_path).assignments.values()}
    except RoutingTableError:
        table_keys = set()
    current = measurements(db_path)
    # A gate call is a read-only dispatch: a model of a backend that cannot run one is never planned, whatever its
    # probe rows say, and the plan says why instead of scheduling a call that would be refused.
    eligible, unsupported = [], []
    for ref in _eligible(db_path, host):
        backend = split_model_ref(ref)[0]
        if wanted is not None and backend not in wanted:
            continue
        (eligible if read_only_dispatchable(backend) else unsupported).append(ref)
    snapshot = _discovery_snapshot(db_path)
    reserved = quota_reserve.active_skips(db_path, budget.measurement_kind(), now=now)
    order: list[tuple[int, int, str, str]] = []

    def effort_rank(ref: str) -> int:
        effort = model_effort(ref)
        return EFFORT_ORDER.index(effort) if effort in EFFORT_ORDER else len(EFFORT_ORDER)

    for ref in eligible:
        m = current.get(ref)
        if m and m["recent_failures"] >= MAX_RECENT_FAILURES:
            order.append((3, 0, ref, "REPEATED_FAILURES"))
        elif not m or not m["complete"]:
            order.append((0 if ref in table_keys else 1, effort_rank(ref), ref, "NEW_OR_INCOMPLETE"))
        elif m["category_suites_missing"]:
            # The gate is done: the category suites are measured once, after it, in this same plan (ADR 0014
            # step 9). They come after every model that still needs its gate.
            order.append((2, effort_rank(ref), ref, "CATEGORY_SUITES"))
    order.sort()
    todo, deferred = [], []
    unknown_scheduled = 0
    measured_lines: set[str] = set()
    for _, _, ref, reason in order:
        backend, slug = split_model_ref(ref)
        if backend == BACKEND_AGY:
            if _agy_family(snapshot, slug) == "gemini":
                # Phase 1 rule: a Gemini model spends the shared Gemini group, so the caller's live
                # quota dict decides and the Gemini group is the gate.
                left = remaining_for(slug, quota)
                gate = (quota or {}).get(GROUP_GEMINI)
                pool = GROUP_GEMINI
            else:
                # agy's Claude and GPT models draw from their own pool: the caller's live reading of that pool first,
                # then the discovery snapshot's. Without a snapshot the pool is unknown, so the quota is unknown too.
                pool = _agy_quota_pool(snapshot, slug)
                left = (quota or {}).get(pool) if pool else None
                if left is None:
                    left = _snapshot_pool_left(snapshot, BACKEND_AGY, pool)
                gate = left
        else:
            left = _backend_quota_left(ref, snapshot)
            gate = left
            pool = _pool_of(ref, snapshot)
        line = model_line_of(ref)
        if reason == "REPEATED_FAILURES":
            deferred.append({"model": ref, "reason": reason})
        elif pool and pool in reserved:
            # The pool is reserved for other budget kinds (ADR 0016 §2): the measurement is postponed to a later run.
            entry: dict[str, Any] = {"model": ref, "reason": "QUOTA_RESERVED"}
            if left is not None:
                entry["remaining"] = left
            deferred.append(entry)
        elif gate is not None and gate < MIN_GEMINI_QUOTA:
            deferred.append({"model": ref, "reason": "QUOTA_LOW", "remaining": gate})
        elif ref not in table_keys and line in measured_lines and current.get(ref) is None:
            # One effort per line per run: the line's representative is measured first (a table effort keeps its
            # priority, so it is never deferred here). An effort whose measurement already started is finished
            # instead: its missing suites cost less than starting the line over.
            deferred.append({"model": ref, "reason": "LINE_REPRESENTATIVE_FIRST"})
        elif len(todo) >= max_models:
            deferred.append({"model": ref, "reason": "MAX_MODELS_PER_RUN"})
        elif left is None and unknown_scheduled >= UNKNOWN_QUOTA_MAX_MODELS:
            # The model's own pool is unknown, so no reading can say whether the call fits: the cap of one such
            # model per run defers the rest, and the reason says so instead of naming the run's own limit.
            deferred.append({"model": ref, "reason": "UNKNOWN_QUOTA"})
        else:
            m = current.get(ref)
            todo.append({"model": ref, "reason": reason, "suites": _planned_suites(m)})
            measured_lines.add(line)
            if left is None:
                unknown_scheduled += 1
    deferred.extend({"model": ref, "reason": READ_ONLY_UNSUPPORTED} for ref in unsupported)
    return {"todo": todo, "deferred": deferred, "eligible": eligible, "quota": quota}


def _planned_suites(measured: dict[str, Any] | None) -> list[str] | None:
    """The suites one planned model still needs: its missing gate suites, else its missing category suites.

    ``None`` means the gate's two calls, the default of ``_measure_lane``. A model whose gate is complete but whose
    category suites are missing gets exactly those, so passing the gate never re-runs it.
    """
    if not measured:
        return None
    if not measured["complete"] and measured["missing_suites"]:
        return list(measured["missing_suites"])
    if measured["complete"] and measured["category_suites_missing"]:
        return list(measured["category_suites_missing"])
    return None


def _measure_lane(db_path: Path, backend_name: str, items: list[dict[str, Any]], *, reps: int,
                  timeout_seconds: int, reporter: ProgressReporter) -> dict[str, list[dict[str, Any]]]:
    """One backend's queue: sequential, one line per call when it starts and when it ends.

    An item without ``suites`` runs the gate's two calls; a model that already passed the gate runs only the
    category suites it is missing.
    """
    runs_by_model: dict[str, list[dict[str, Any]]] = {}
    total = len(items)
    for index, item in enumerate(items, start=1):
        only = set(item["suites"]) if item.get("suites") else set(GATE_SUITES)

        def emit(message: str, index: int = index) -> None:
            reporter.line(f"[{backend_name} {index}/{total}] {message}")

        runs_by_model[item["model"]] = measure_model(
            db_path, item["model"], reps=reps, timeout_seconds=timeout_seconds, suites=only,
            progress=emit if reporter.enabled else None,
        )
    return runs_by_model


def _line_failed(runs: list[dict[str, Any]]) -> bool:
    """True when every gate run of a model ended in a line-level failure (so the line cannot be used here)."""
    return bool(runs) and all(line_level_failure(run.get("status"), run.get("error")) for run in runs)


def run_measurements(db_path: Path, *, quota: dict[str, float] | None, max_models: int = DEFAULT_MAX_MODELS,
                     reps: int = GATE_REPS, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
                     backends: Sequence[str] | None = None,
                     progress: ProgressCallback | None = None) -> dict[str, Any]:
    """Gate the planned models, one queue per backend at the same time.

    Inside a backend the models stay sequential. A line is gated once per run (``measurement_plan``); when the
    representative's gate runs both end in a line-level failure, the other efforts of the line are deferred with
    ``LINE_FAILED`` instead of ``LINE_REPRESENTATIVE_FIRST``. A model that already passed the gate runs only its
    missing category suites. ``backends`` narrows the run to the backends it names, exactly as the plan it reads
    does, so a backend the run did not choose spends nothing. ``progress`` receives one line per call.
    """
    plan = measurement_plan(db_path, quota=quota, max_models=max_models, backends=backends)
    representatives: dict[str, str] = {}
    for item in plan["todo"]:
        representatives.setdefault(model_line_of(item["model"]), item["model"])
    queues: dict[str, list[dict[str, Any]]] = {}
    for item in plan["todo"]:
        queues.setdefault(split_model_ref(item["model"])[0], []).append(item)
    reporter = ProgressReporter(progress)
    lanes = {
        name: (lambda items=items, name=name: _measure_lane(
            db_path, name, items, reps=reps, timeout_seconds=timeout_seconds, reporter=reporter))
        for name, items in queues.items()
    }
    lane_results = run_lanes(lanes)
    results: dict[str, dict[str, Any]] = {}
    runs_by_model: dict[str, list[dict[str, Any]]] = {}
    for name in queues:  # the plan's order of the backends, whatever order the lanes finished in
        for item in queues[name]:
            runs = lane_results[name][item["model"]]
            runs_by_model[item["model"]] = runs
            results[item["model"]] = {"reason": item["reason"], "runs": len(runs),
                                      "errors": sum(1 for r in runs if r["status"] not in ("OK", "POSTPONED"))}
    failed_lines = {line for line, ref in representatives.items() if _line_failed(runs_by_model.get(ref) or [])}
    deferred = [
        {**item, "reason": "LINE_FAILED"}
        if item["reason"] == "LINE_REPRESENTATIVE_FIRST" and model_line_of(item["model"]) in failed_lines
        else item
        for item in plan["deferred"]
    ]
    current = measurements(db_path)
    return {"bench_version": BENCH_VERSION, "measured": results, "deferred": deferred,
            "summary": {slug: current.get(slug) for slug in results}, "parallel_lanes": len(queues)}
