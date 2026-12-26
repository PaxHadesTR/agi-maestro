"""AGI Maestro — deterministic model probes (Phase 2 of dynamic model routing).

A probe gives one model the complete source of a tiny fixture repository (``probe_fixtures``) with
line numbers, asks for real defects as schema-constrained JSON, and scores the answer against a
ground-truth file the model never sees:

* recall — planted defects found (file + line/symbol match),
* precision — reported findings that are real defects,
* fabrication — findings whose file, line range or quoted evidence does not exist in the source
  (the failure mode the auditor exists to stop),
* schema validity, latency, tokens and runtime model attestation.

Probes are a *qualification gate*, not a fine-grained ranking: current Gemini 4 models all solve the
suite, so routing proposals use PASSED as eligibility and rank eligible models by research evidence and
efficiency (latency, tokens). ``suite_sha256`` pins results to the exact fixture + ground truth.

A probe runs through any backend (ADR 0011 §1): every model, ``agy`` included, is dispatched through the
``Backend`` interface. An ``OK`` answer counts only when the backend attests it,
reports the line it ran and a known family its hard policy allows, and that line is the requested model's line: a
different line is ``ATTESTATION_FAILED`` (the error says MODEL_SUBSTITUTED), a missing line, an unknown family or a
family the backend may not run is ``ATTESTATION_FAILED``. A model may be probed before
it is in the routing table, never if the hard policy of its backend denies it. Results are evidence for routing proposals; probes never change the active
routing table.
"""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
import time
import uuid
from datetime import datetime, timezone
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping, Sequence

from agi_maestro import discovery, quota_reserve
from agi_maestro.backends import registry
from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AttestationLevel,
    DispatchRequest,
    DispatchStatus,
    Eligibility,
    EligibilityReason,
    ModelInfo,
    canonical_line,
)
from agi_maestro.db import connect
from agi_maestro.eligibility import ANY_KNOWN_FAMILY, hard_policy_allows
from agi_maestro.model_catalog import _read_one, latest_snapshot
from agi_maestro.model_lanes import (
    ProgressCallback,
    ProgressReporter,
    group_by_line,
    order_representatives_first,
    representative_effort,
    run_lanes,
    short_error,
)
from agi_maestro.model_registry import (
    BACKEND_AGY,
    BACKEND_OLLAMA,
    BACKEND_VIBE,
    ModelRefError,
    current_host_app,
    hard_policy_violation,
    model_slug,
    normalize_backends,
    qualify_model,
    split_model_ref,
)
from agi_maestro import paths

SUITE_VERSION = "probe_repo_v1"
FIXTURE_ROOT = paths.bundled("probe_fixtures")
DEFAULT_PROBE_TIMEOUT_SECONDS = 300
DEFAULT_MAX_PROBES = 4
LINE_TOLERANCE = 2
MAX_FINDING_SPAN = 8          # lines; wider citations are not localised evidence
MIN_EXCERPT_CHARS = 12
PASS_PRECISION = 0.75
MAX_ATTEMPTS = 2              # one retry for dispatch errors / unparsable answers only
# A probe that ended ERROR is an infrastructure failure (a timeout, a CLI error, an attestation failure), never a
# verdict on the model: the next automatic run retries it once the row is older than this, so one bad night cannot
# exclude a model for good. FAILED and PASSED are verdicts and are never retried, and neither is a MODEL_SUBSTITUTED:
# the backend answered with another known model line, and it answers the same way every time.
PROBE_ERROR_RETRY_HOURS = 6
# Backends whose model names are user aliases ("vibe:glm-custom"), not provider model names: the family of such a
# model is never guessed from the alias (ADR 0011 §1), only read from discovery or given explicitly.
ALIAS_BACKENDS = frozenset({BACKEND_VIBE, BACKEND_OLLAMA})
# A failure that says the whole model line cannot be used here, so its other efforts are not probed at all: the
# backend answered with another model line, refused the identity, needs a login, has no quota or denies the policy.
LINE_FAILURE_MARKERS = ("MODEL_SUBSTITUTED", "AUTH_REQUIRED", "NOT_LOGGED_IN", "NOT LOGGED IN", "QUOTA_EXHAUSTED",
                        "POLICY_DENIED")
# A model of a backend that cannot be told not to write is skipped, never probed: a probe is a read-only dispatch, so
# probing such a backend only produces a POLICY_DENIED error and makes `models probe` exit with a failure.
READ_ONLY_UNSUPPORTED = "READ_ONLY_UNSUPPORTED"
_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

FINDINGS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"},
                    "line_start": {"type": "integer"},
                    "line_end": {"type": "integer"},
                    "symbol": {"type": "string"},
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
                    "evidence_excerpt": {"type": "string"},
                },
                "required": ["file_path", "line_start", "line_end", "symbol", "title", "evidence_excerpt"],
            },
        }
    },
    "required": ["findings"],
}

_PROMPT_HEADER = """You are reviewing a small Python repository for real defects: bugs, security issues and resource leaks.
The complete repository is shown below. Each source line is prefixed with "<line number>| ".

Rules:
- Report only real defects you can point to in the code. Style, naming and missing tests are not defects.
- Do not report correct code. If you are not sure, leave it out.
- For each defect give: file_path (exactly as shown in the FILE header), line_start and line_end
  (1-based, inclusive), symbol (the enclosing function name), title, severity
  (CRITICAL, HIGH, MEDIUM or LOW) and evidence_excerpt (one line copied exactly from the code,
  without the line-number prefix).
- Answer with JSON only, in the form {"findings": [...]}.
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --- fixture & prompt -------------------------------------------------------------------------------

def load_suite(suite: str = SUITE_VERSION) -> tuple[dict[str, list[str]], dict[str, Any]]:
    repo = FIXTURE_ROOT / suite
    truth = json.loads((FIXTURE_ROOT / f"{suite}.truth.json").read_text(encoding="utf-8"))
    files = {
        name: (repo / name).read_text(encoding="utf-8").splitlines()
        for name in sorted(truth["files"])
    }
    return files, truth


def suite_sha256(suite: str = SUITE_VERSION) -> str:
    h = hashlib.sha256()
    for path in sorted((FIXTURE_ROOT / suite).rglob("*.py")) + [FIXTURE_ROOT / f"{suite}.truth.json"]:
        h.update(path.relative_to(FIXTURE_ROOT).as_posix().encode())
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()


def build_probe_prompt(files: dict[str, list[str]]) -> str:
    parts = [_PROMPT_HEADER]
    for name, lines in files.items():
        parts.append(f"\n=== FILE: {name} ===")
        parts.extend(f"{i}| {line}" for i, line in enumerate(lines, 1))
    return "\n".join(parts) + "\n"


# --- scoring ----------------------------------------------------------------------------------------

def extract_json_object(text: str) -> dict[str, Any] | None:
    """First complete JSON object in ``text``.

    Tolerates code fences, leading prose and anything after the object (agy responses sometimes repeat
    the object or append a sentence), which previously made the whole answer unparsable.
    """
    raw = (text or "").strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\s*", "", raw)
    decoder = json.JSONDecoder()
    idx = raw.find("{")
    while idx != -1:
        try:
            value, _end = decoder.raw_decode(raw, idx)
        except (json.JSONDecodeError, ValueError):
            idx = raw.find("{", idx + 1)
            continue
        if isinstance(value, dict):
            return value
        idx = raw.find("{", idx + 1)
    return None


def _norm(text: str) -> str:
    return " ".join(str(text).split())


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _valid_finding(f: Any) -> bool:
    return (
        isinstance(f, dict)
        and isinstance(f.get("file_path"), str)
        and _is_int(f.get("line_start"))
        and _is_int(f.get("line_end"))
        and isinstance(f.get("symbol"), str)
        and isinstance(f.get("title"), str) and bool(f["title"].strip())
        and isinstance(f.get("evidence_excerpt"), str)
        and (f.get("severity") is None or f.get("severity") in _SEVERITIES)
    )


def _finding_path(finding: dict[str, Any], files: dict[str, list[str]]) -> str | None:
    """Exact fixture file name, allowing only a single leading "./"; traversal/absolute paths fail."""
    raw = finding["file_path"]
    if "\\" in raw or ".." in raw or raw.startswith("/") or ":" in raw:
        return None
    path = raw.removeprefix("./")
    return path if path in files else None


def is_fabricated(finding: dict[str, Any], files: dict[str, list[str]]) -> bool:
    """True if the cited file, line range or quoted evidence does not exist in the source.

    Evidence must be localised: a range of at most ``MAX_FINDING_SPAN`` lines and a quote that is
    one real source line (or a substantial part of one) inside the cited range. Whole-file ranges,
    tiny fragments and padded quotes all count as fabricated.
    """
    path = _finding_path(finding, files)
    if path is None:
        return True
    lines = files[path]
    start, end = finding["line_start"], finding["line_end"]
    if start < 1 or end < start or end > len(lines) or end - start + 1 > MAX_FINDING_SPAN:
        return True
    excerpt = _norm(finding["evidence_excerpt"])
    if not excerpt:
        return True
    window = lines[max(0, start - 1 - LINE_TOLERANCE): min(len(lines), end + LINE_TOLERANCE)]
    for line in window:
        source = _norm(line)
        if not source or excerpt not in source:
            continue
        # A whole line (even a short one such as "return True") or a substantial part of one.
        if excerpt == source or (len(excerpt) >= MIN_EXCERPT_CHARS and len(excerpt) * 2 >= len(source)):
            return False
    return True


def _matches(finding: dict[str, Any], defect: dict[str, Any], files: dict[str, list[str]]) -> bool:
    """Both the location (defect line inside the cited, bounded range) and the symbol must agree."""
    if _finding_path(finding, files) != defect["file_path"]:
        return False
    in_range = finding["line_start"] - LINE_TOLERANCE <= defect["line"] <= finding["line_end"] + LINE_TOLERANCE
    symbol = finding["symbol"].strip()
    return in_range and (symbol == defect["symbol"] or symbol.endswith("." + defect["symbol"]))


def score_findings(payload: dict[str, Any] | None, files: dict[str, list[str]], truth: dict[str, Any]) -> dict[str, Any]:
    defects = truth["defects"]
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        return {"schema_valid": False, "findings_count": 0, "matched_defects": [], "recall": 0.0,
                "precision": 0.0, "fabricated_count": 0, "false_positive_count": 0, "score": 0.0}
    raw = payload["findings"]
    findings = [f for f in raw if _valid_finding(f)]
    schema_valid = len(findings) == len(raw)
    matched: set[str] = set()
    fabricated = false_pos = duplicates = 0
    for f in findings:
        if is_fabricated(f, files):
            fabricated += 1
            continue
        hits = [d for d in defects if _matches(f, d, files)]
        new_hits = [d for d in hits if d["id"] not in matched]
        if new_hits:
            matched.add(new_hits[0]["id"])  # one finding credits at most one defect
        elif hits:
            duplicates += 1  # repeated report of an already credited defect
        else:
            false_pos += 1
    true_findings = len(matched)
    n = len(findings)
    recall = len(matched) / len(defects) if defects else 0.0
    precision = true_findings / n if n else 0.0
    fabrication_rate = fabricated / n if n else 0.0
    score = 0.0 if not schema_valid else round(0.5 * recall + 0.2 * precision + 0.3 * (1.0 - fabrication_rate), 4)
    return {
        "schema_valid": schema_valid,
        "findings_count": n,
        "matched_defects": sorted(matched),
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "fabricated_count": fabricated,
        "fabrication_rate": round(fabrication_rate, 4),
        "false_positive_count": false_pos,
        "duplicate_count": duplicates,
        "score": score,
    }


ATTESTED_STATUSES = frozenset({
    AttestationLevel.RUNTIME_ATTESTED.value,
    AttestationLevel.CLI_STREAM.value,
    AttestationLevel.LOCAL.value,
})


def attestation_counts(status: str | AttestationLevel | None) -> bool:
    """True when the attestation level proves which model answered (ADR 0011 §3).

    ``RUNTIME_ATTESTED`` (agy's conversation database), ``CLI_STREAM`` (the model id in the CLI's structured
    output) and ``LOCAL`` (a local runtime that ran the named model file) count; anything else does not.
    """
    value = status.value if isinstance(status, AttestationLevel) else str(status or "")
    return value in ATTESTED_STATUSES


def classify(metrics: dict[str, Any], attestation_status: str | AttestationLevel | None) -> str:
    if not attestation_counts(attestation_status):
        return "ATTESTATION_FAILED"
    if not metrics["schema_valid"] or metrics["recall"] < 0.4 or metrics.get("fabrication_rate", 0) > 0.2:
        return "FAILED"
    if not metrics["schema_valid"] or metrics["precision"] < 0.5:
        return "FAILED"
    if metrics["fabricated_count"] > 0 or metrics["recall"] < 0.8 or metrics["precision"] < PASS_PRECISION:
        return "DEGRADED"
    return "PASSED"


def line_level_failure(status: str | None, error: str | None) -> bool:
    """True when a failed probe or gate run says the whole model line cannot be used here.

    The line-level failures are a substitution (``MODEL_SUBSTITUTED``), any attestation failure, ``AUTH_REQUIRED``,
    a backend that is not logged in, ``QUOTA_EXHAUSTED`` and ``POLICY_DENIED``: every effort of the line would fail
    the same way, so the other efforts inherit the verdict instead of spending a call each. A low score, a timeout or
    a transport error is the effort's own result and is never inherited.
    """
    if (status or "") == "ATTESTATION_FAILED":
        return True
    text = (error or "").upper()
    return any(marker in text for marker in LINE_FAILURE_MARKERS)


# --- persistence & selection ------------------------------------------------------------------------

def latest_probe(db_path: Path | None, slug: str, suite: str = SUITE_VERSION,
                 backend: str = BACKEND_AGY) -> dict[str, Any] | None:
    return _read_one(
        db_path,
        "SELECT * FROM model_probe_runs WHERE backend=? AND model_slug=? AND suite_version=? ORDER BY rowid DESC LIMIT 1",
        (backend, slug, suite),
    )


def probe_summary(db_path: Path | None, slug: str, suite: str = SUITE_VERSION,
                  backend: str = BACKEND_AGY) -> dict[str, Any] | None:
    row = latest_probe(db_path, slug, suite, backend)
    if not row:
        return None
    metrics = json.loads(row["metrics_json"] or "{}")
    return {
        "status": row["status"],
        "score": row["score"],
        "recall": metrics.get("recall"),
        "precision": metrics.get("precision"),
        "fabricated_count": metrics.get("fabricated_count"),
        "latency_seconds": metrics.get("latency_seconds"),
        "total_tokens": metrics.get("total_tokens"),
        "attestation_status": row["attestation_status"],
        "suite_version": row["suite_version"],
        "suite_sha256": metrics.get("suite_sha256"),
        "probed_at": row["finished_at"],
    }


def _hours_since(stamp: Any, *, now: datetime | None = None) -> float | None:
    """Hours between a stored ISO timestamp and ``now``; ``None`` when the timestamp cannot be read."""
    raw = str(stamp or "").strip()
    if not raw:
        return None
    try:
        then = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if then.tzinfo is None:
        then = then.replace(tzinfo=timezone.utc)
    return ((now or datetime.now(timezone.utc)) - then).total_seconds() / 3600.0


def _probe_field(probe: Mapping[str, Any], key: str) -> Any:
    """One column of a stored probe row (a dict, or a row that only supports ``[]``)."""
    try:
        return probe[key]
    except (KeyError, IndexError):
        return None


def substituted(probe: Mapping[str, Any] | None) -> bool:
    """True when the probe's own attestation, or the line-level error it inherited, was a ``MODEL_SUBSTITUTED``.

    A substitution is a verdict about the model, not an infrastructure failure: the backend answered with another
    known model line, and it answers the same way every time (agy's routing aliases do). The probe's own error says
    ``ATTESTATION_FAILED: MODEL_SUBSTITUTED: ...``, and an inherited row's error embeds the representative's
    (``LINE_FAILED <ref>: ATTESTATION_FAILED: MODEL_SUBSTITUTED: ...``), so both are read here.
    """
    if not probe:
        return False
    text = " ".join(str(_probe_field(probe, key) or "") for key in ("error", "attestation_status")).upper()
    return "MODEL_SUBSTITUTED" in text


def retryable_error(probe: Mapping[str, Any] | None, *, now: datetime | None = None) -> bool:
    """Whether a stored probe is an infrastructure error old enough to be tried again.

    ``ERROR`` is what a probe records when the call itself failed — a timeout, a CLI error, an attestation failure —
    so it says nothing about the model and must not exclude it for good. ``FAILED`` (the model answered and failed
    the quality check) and ``PASSED`` are verdicts and are never retried. An inherited line-level row carries the
    representative's ``ERROR`` status, so it follows the same rule. A row whose timestamp cannot be read counts as
    old: the alternative is a model that is never tried again.

    A ``MODEL_SUBSTITUTED`` is never retried automatically (``substituted``): the backend answered with another known
    model line, so a retry spends the same quota for the same answer. ``--reprobe`` still probes it, and the
    ``attestation_drift`` alert tells the user to re-probe after a CLI format change.
    """
    if not probe or str(_probe_field(probe, "status") or "") != "ERROR":
        return False
    if substituted(probe):
        return False
    age = _hours_since(_probe_field(probe, "finished_at"), now=now)
    return age is None or age >= PROBE_ERROR_RETRY_HOURS


def _discovery_snapshot(db_path: Path | None) -> discovery.Snapshot | None:
    """The latest discovery snapshot, or ``None`` (no database, no snapshot, unreadable rows)."""
    if db_path is None:
        return None
    try:
        return discovery.latest_snapshot(db_path)
    except (ValueError, TypeError):  # a malformed stored row is "no snapshot", never a failed probe
        return None


def _qualified_lower(model_ref: str) -> str:
    """The lookup key of a model ref: qualified (``agy:<slug>``) and lower case.

    ``snapshot.models`` always stores qualified refs, while agy models are passed around as bare slugs, so every
    lookup goes through this. A malformed ref keeps its raw text (it matches nothing).
    """
    try:
        return qualify_model(model_ref).lower()
    except ModelRefError:
        return (model_ref or "").strip().lower()


def _discovery_model(db_path: Path | None, model_ref: str) -> ModelInfo | None:
    """The discovery entry of ``model_ref`` in the latest snapshot, or ``None``."""
    snapshot = _discovery_snapshot(db_path)
    if snapshot is None:
        return None
    wanted = _qualified_lower(model_ref)
    return next((model for model in snapshot.models if model.ref.lower() == wanted), None)


def _discovery_family(db_path: Path | None, model_ref: str) -> str | None:
    """The family the backend resolved for ``model_ref`` in the latest discovery snapshot, or ``None``."""
    model = _discovery_model(db_path, model_ref)
    return model.family if model is not None else None


def expected_model_line(db_path: Path | None, model_ref: str) -> str:
    """The canonical model line the requested model must have answered from (ADR 0011 §2-§3).

    The discovery snapshot's ``ModelInfo.line`` when it has one, else the canonical line of the ref's slug.
    """
    model = _discovery_model(db_path, model_ref)
    if model is not None and model.line:
        return canonical_line(model.line)
    return canonical_line(model_ref)


def policy_family(db_path: Path | None, model_ref: str, family: str | None) -> str | None:
    """The family the hard policy is checked with.

    An explicit ``family`` wins, including ``""`` (an explicit unknown, which fails closed). Otherwise the family
    the discovery snapshot resolved. Backends whose model names are user aliases (``vibe``, ``ollama``) never guess
    from the alias: without a resolved family the check fails closed. ``None`` means "guess from the slug", which is
    only right for backends whose slugs are provider model names (``agy``).
    """
    if family is not None:
        return family
    resolved = _discovery_family(db_path, model_ref)
    if resolved is not None:
        return resolved
    try:
        backend, _ = split_model_ref(model_ref)
    except ModelRefError:
        return None
    return UNKNOWN_FAMILY if backend in ALIAS_BACKENDS else None


def read_only_dispatchable(backend_name: str) -> bool:
    """Whether a backend's capabilities allow a read-only dispatch, which is what a probe and a gate call are.

    The answer is the backend's own ``Capabilities.read_only_mode`` flag, never its name: a backend that cannot be
    told not to write refuses every read-only request, so probing or gating it only produces a ``POLICY_DENIED``
    error. A backend this process cannot build (the tests, a CLI that is not installed) is not judged here: the
    dispatch reports that itself.
    """
    try:
        backend = registry.backend_by_name(backend_name)
        capabilities = getattr(backend, "capabilities", None)
        return capabilities is None or bool(capabilities.read_only_mode)
    except Exception:  # noqa: BLE001 - an unbuildable backend is the dispatch's failure to report, not a skip
        return True


def _eligibility_reason(snapshot: discovery.Snapshot | None, model_ref: str) -> str | None:
    """Why a model may not be probed or measured now, or ``None`` when it may.

    Only an ACTIVE row, or an EXCLUDED row whose reason is UNMEASURED (the two-call gate has not run yet), allows
    model work. RESERVE and every other EXCLUDED reason are skipped with that reason. Without a discovery snapshot
    the caller keeps the phase 1 behaviour and does not ask.
    """
    if snapshot is None:
        return None
    wanted = _qualified_lower(model_ref)
    row = next((r for r in snapshot.eligibility if r.ref.lower() == wanted), None)
    if row is None:
        return "NOT_IN_DISCOVERY"
    if row.state is Eligibility.ACTIVE:
        return None
    if row.state is Eligibility.EXCLUDED and row.reason is EligibilityReason.UNMEASURED:
        return None
    return row.reason.value if row.reason is not None else row.state.value


def backend_verdict(result: Any, expected_line: str, backend: str) -> tuple[str, str] | None:
    """Why an ``OK`` dispatch does not prove the requested model answered, or ``None`` when it does.

    ADR 0011 §2-§3: the attestation must count for independence, the backend must report the line it ran, that line
    must be the requested model's line, and the family must be known and allowed by the backend's hard policy. A
    different line is a substitution; a missing line, an unknown family, the wildcard ``"*"`` (a policy token, never a
    family a backend can report) or a family the backend may not run is an attestation failure.
    """
    if not attestation_counts(result.attestation.value):
        return "ATTESTATION_FAILED", f"attestation {result.attestation.value} does not prove which model answered"
    observed = canonical_line(result.observed_line)
    family = (result.observed_family or "").strip().lower()
    if not observed:
        return "ATTESTATION_FAILED", "the backend reported no observed model line"
    if not family or family == UNKNOWN_FAMILY:
        return "ATTESTATION_FAILED", "the backend reported an unknown observed model family"
    if family == ANY_KNOWN_FAMILY:
        return "ATTESTATION_FAILED", "the backend reported '*' as its observed model family, which is a policy token"
    if not hard_policy_allows(backend, family):
        return "ATTESTATION_FAILED", (f"the backend reported family '{family}', which the hard policy of "
                                      f"'{backend}' does not allow")
    if observed != expected_line:
        return "ATTESTATION_FAILED", f"MODEL_SUBSTITUTED: observed model line '{observed}' is not the requested '{expected_line}'"
    return None


def _ref_for(backend: str, slug: str) -> str:
    """The ref a caller uses for a model: a bare slug for agy (phase 1 parity), qualified otherwise."""
    return slug if backend == BACKEND_AGY else f"{backend}:{slug}"


def probe_candidates(
    db_path: Path,
    *,
    host_app: str | None = None,
    models: list[str] | None = None,
    only_unprobed: bool = True,
    backend: str | None = None,
    backends: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Catalogue models eligible for probing, with a reason for every skipped model.

    ``agy`` models come from the agy catalogue (bare slugs); every other backend's models come from the latest
    discovery snapshot (qualified refs). ``models`` may mix backends (``"vibe:glm-5-3"``,
    ``"gemini-4-hydrogen-high"``); ``backend`` restricts the selection to one backend and ``backends`` to the
    backends it names (the ``models setup --backend`` filter: a backend the run did not choose spends no probe).

    With a discovery snapshot every model, agy included, must have an eligibility row that is ACTIVE or EXCLUDED
    with reason UNMEASURED; RESERVE and the other EXCLUDED rows are skipped with their reason. Without a snapshot
    the agy catalogue keeps the phase 1 behaviour and no other backend is offered.

    With ``only_unprobed`` a model whose newest probe is a verdict (``PASSED``, ``FAILED``, ``DEGRADED``,
    ``ATTESTATION_FAILED``) is skipped as ``ALREADY_PROBED``; a probe that ended ``ERROR`` is treated as unprobed once
    it is older than ``PROBE_ERROR_RETRY_HOURS``, so an infrastructure failure is retried by the next run. A
    ``MODEL_SUBSTITUTED`` is a verdict, not an infrastructure failure, and is never retried automatically.

    A model of a backend whose capabilities do not allow a read-only dispatch is skipped as
    ``READ_ONLY_UNSUPPORTED``: a probe is read-only, so dispatching it would only be refused.
    """
    host = host_app or current_host_app()
    snap = latest_snapshot(db_path, BACKEND_AGY)
    snapshot = _discovery_snapshot(db_path)
    offered: dict[str, dict[str, str]] = {}  # backend -> {slug: ref}
    families: dict[str, str] = {}            # qualified ref -> family the backend resolved
    if snap:
        offered[BACKEND_AGY] = {m["slug"]: m["slug"] for m in json.loads(snap["models_json"])}
    for model in (snapshot.models if snapshot else []):
        families[model.ref.lower()] = model.family
        if model.backend == BACKEND_AGY:
            continue  # the agy catalogue is the source for agy models
        offered.setdefault(model.backend, {})[model_slug(model.ref)] = model.ref
    if backend:
        wanted_backend = backend.strip().lower()
        offered = {b: entries for b, entries in offered.items() if b == wanted_backend}
    wanted_backends = normalize_backends(backends)
    if wanted_backends is not None:
        offered = {b: entries for b, entries in offered.items() if b in wanted_backends}
    if not offered:
        detail = ("No catalogue snapshot; run `agimaestro models sync` first."
                  if not backend and wanted_backends is None
                  else f"No catalogue snapshot for backend '{backend or ', '.join(wanted_backends or ())}'; "
                       "run `agimaestro agents` first.")
        return {"candidates": [], "skipped": [], "detail": detail}
    wanted: dict[str, set[str]] | None = None
    candidates, skipped = [], []
    if models:
        wanted = {}
        for m in models:
            # Policy is checked on the raw reference so a backend prefix (e.g. "vibe:") is never
            # silently stripped into an agy model.
            violation = hard_policy_violation(m, host, family=families.get(_qualified_lower(m)))
            if violation:
                skipped.append({"model": m, "reason": "POLICY_DENIED"})
                continue
            try:
                ref_backend, slug = split_model_ref(m)
            except ModelRefError:
                skipped.append({"model": m, "reason": "MALFORMED"})
                continue
            wanted.setdefault(ref_backend, set()).add(slug)
    for ref_backend, entries in offered.items():
        read_only = read_only_dispatchable(ref_backend)
        for slug, ref in entries.items():
            if wanted is not None and slug not in wanted.get(ref_backend, set()):
                continue
            if not read_only:
                # A probe is a read-only dispatch: a backend that cannot run one is skipped, never dispatched.
                skipped.append({"model": ref, "reason": READ_ONLY_UNSUPPORTED})
                continue
            violation = hard_policy_violation(ref, host, family=families.get(_qualified_lower(ref)))
            if violation:
                skipped.append({"model": ref, "reason": "POLICY_DENIED"})
                continue
            blocked = _eligibility_reason(snapshot, ref)
            if blocked:
                skipped.append({"model": ref, "reason": blocked})
            else:
                # A probe that ended ERROR is retried once it is old enough (``retryable_error``): it is an
                # infrastructure failure, not a verdict, so the model is treated as unprobed.
                probe = latest_probe(db_path, slug, backend=ref_backend) if only_unprobed else None
                if probe is not None and not retryable_error(probe):
                    skipped.append({"model": ref, "reason": "ALREADY_PROBED"})
                else:
                    candidates.append(ref)
    for ref_backend, slugs in (wanted or {}).items():
        for slug in sorted(slugs - set(offered.get(ref_backend, {}))):
            skipped.append({"model": _ref_for(ref_backend, slug), "reason": "NOT_IN_CATALOGUE"})
    # Each line's representative effort comes first, so a line that fails at line level costs one call, not one per
    # effort (``probe_models`` probes the other efforts only after the representative passed).
    return {"candidates": order_representatives_first(candidates), "skipped": skipped,
            "catalog_snapshot_id": snap["snapshot_id"] if snap else None}


def _store(db_path: Path, row: dict[str, Any]) -> None:
    with closing(connect(db_path)) as conn:
        conn.execute(
            """INSERT INTO model_probe_runs(probe_run_id, backend, model_slug, suite_version, catalog_snapshot_id,
                   status, score, metrics_json, conversation_id, attestation_status, error, started_at, finished_at)
               VALUES(:probe_run_id, :backend, :model_slug, :suite_version, :catalog_snapshot_id, :status, :score,
                   :metrics_json, :conversation_id, :attestation_status, :error, :started_at, :finished_at)""",
            row,
        )
        conn.commit()


# --- execution --------------------------------------------------------------------------------------

def _probe_through_backend(
    backend: Any,
    *,
    prompt: str,
    model_ref: str,
    expected_line: str,
    timeout_seconds: int,
    files: dict[str, list[str]],
    truth: dict[str, Any],
) -> dict[str, Any]:
    """One probe call through the ``Backend`` interface (any CLI, read-only, schema-constrained)."""
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="agimaestro-probe-") as tmp:
        result = backend.dispatch(DispatchRequest(
            prompt=prompt,
            model_ref=model_ref,
            cwd=Path(tmp),
            read_only=True,
            json_schema=FINDINGS_SCHEMA,
            timeout_seconds=timeout_seconds,
        ))
    latency = round(time.monotonic() - t0, 3)
    conversation_id = result.session_id
    if result.status is not DispatchStatus.OK:
        error = f"{result.status.value}: {result.error_message or ''}".strip()[:500]
        metrics: dict[str, Any] = {"schema_valid": False, "score": 0.0}
        status = "ERROR"
        attestation_status = result.status.value
    else:
        answer = result.structured_output or extract_json_object(result.text)
        metrics = score_findings(answer, files, truth)
        if not metrics.get("schema_valid"):
            metrics["response_excerpt"] = (result.text or "")[:20000]  # diagnostics only
        metrics["response_length"] = len(result.text or "")
        attestation_status = result.attestation.value
        ref_backend, _ = split_model_ref(model_ref)
        verdict = backend_verdict(result, expected_line, ref_backend)
        if verdict is None:
            status, error = classify(metrics, attestation_status), None
        else:
            status, detail = verdict
            error = f"{status}: {detail}"[:500]
    return {"status": status, "metrics": metrics, "error": error, "conversation_id": conversation_id,
            "attestation_status": attestation_status, "latency": latency, "total_tokens": result.total_tokens,
            "input_tokens": result.input_tokens, "output_tokens": result.output_tokens, "result": result}


def run_probe(
    db_path: Path,
    model: str,
    *,
    backend: Any | None = None,
    family: str | None = None,
    timeout_seconds: int = DEFAULT_PROBE_TIMEOUT_SECONDS,
    catalog_snapshot_id: str | None = None,
    suite: str = SUITE_VERSION,
) -> dict[str, Any]:
    """Probe one model, persist and return the result. Never raises for model/CLI failures.

    Every model, ``agy`` included, is dispatched through the ``Backend`` interface (``backend`` or
    ``registry.backend_by_name``), so a probe works uniformly for every backend. ``family`` is the family the
    backend resolved (else the discovery snapshot's, else the slug prefix for a backend whose slugs are provider
    model names). An ``OK`` answer only counts when the backend attests it, reports the requested model's line
    and a known family (ADR 0011 §2-§3).
    """
    violation = hard_policy_violation(model, family=policy_family(db_path, model, family))
    if violation:
        raise ValueError(f"Model '{model}' may not be probed: {violation}")
    ref_backend, slug = split_model_ref(model)
    files, truth = load_suite(suite)
    started = _utc_now()
    prompt = build_probe_prompt(files)
    backend_obj = backend or registry.backend_by_name(ref_backend)
    if backend_obj is None:
        raise ValueError(f"No backend for '{ref_backend}'.")
    expected_line = expected_model_line(db_path, model)
    attempts: list[dict[str, Any]] = []
    for attempt in range(1, MAX_ATTEMPTS + 1):
        # The per-job budget (ADR 0015 §8): a probe call that would cross `[budget.model_measure]` is not made.
        from agi_maestro import budget

        pool, reservation = budget.reserve_measurement(
            db_path, backend=ref_backend, model=slug, model_ref=qualify_model(model)
        )
        try:
            outcome = _probe_through_backend(
                backend_obj, prompt=prompt, model_ref=qualify_model(model), expected_line=expected_line,
                timeout_seconds=timeout_seconds, files=files, truth=truth,
            )
            budget.record_measurement(
                db_path, pool=pool, model_ref=qualify_model(model), result=outcome["result"],
                duration_seconds=float(outcome["latency"] or 0.0),
                reservation=reservation,
            )
        finally:
            budget.release(reservation)
        metrics = outcome["metrics"]
        attempts.append({"attempt": attempt, "status": outcome["status"],
                         "schema_valid": metrics.get("schema_valid"), "error": outcome["error"],
                         "latency_seconds": outcome["latency"], "total_tokens": outcome["total_tokens"]})
        # Retry only transport/format flakes (dispatch error or unparsable answer); quality results
        # such as fabrication or low precision are the model's real behaviour and are never retried, and neither is an
        # identity verdict (ATTESTATION_FAILED): a substituted model does not become the requested one on a retry.
        if outcome["status"] == "ATTESTATION_FAILED" or (outcome["status"] != "ERROR" and metrics.get("schema_valid")):
            break
    metrics["attempts"] = attempts
    metrics.update({"suite_sha256": suite_sha256(suite), "latency_seconds": outcome["latency"],
                    "total_tokens": outcome["total_tokens"], "input_tokens": outcome["input_tokens"],
                    "output_tokens": outcome["output_tokens"]})
    row = {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:12]}",
        "backend": ref_backend,
        "model_slug": slug,
        "suite_version": suite,
        "catalog_snapshot_id": catalog_snapshot_id,
        "status": outcome["status"],
        "score": metrics.get("score"),
        "metrics_json": json.dumps(metrics, ensure_ascii=False),
        "conversation_id": outcome["conversation_id"],
        "attestation_status": outcome["attestation_status"],
        "error": outcome["error"],
        "started_at": started,
        "finished_at": _utc_now(),
    }
    _store(db_path, row)
    return {**{k: row[k] for k in ("probe_run_id", "backend", "model_slug", "status", "score",
                                   "attestation_status", "error")},
            "metrics": metrics}


def _agy_catalog_snapshot(model_ref: str, snapshot_id: str | None) -> str | None:
    """The agy catalogue snapshot id belongs to agy probe runs only (it says nothing about another backend)."""
    try:
        return snapshot_id if split_model_ref(model_ref)[0] == BACKEND_AGY else None
    except ModelRefError:
        return None


def _inherit_probe(db_path: Path, model: str, representative: str, outcome: dict[str, Any],
                   catalog_snapshot_id: str | None) -> dict[str, Any]:
    """Store the representative's line-level verdict for another effort of the same line, without a dispatch.

    The row carries the representative's status and an error that names it (``LINE_FAILED <ref>: <error>``), and
    ``metrics_json`` records ``{"inherited_from": <ref>}``. Eligibility reads the newest probe row of a model, so the
    skipped effort is treated exactly like the representative and is not offered again until the catalogue changes.
    """
    ref_backend, slug = split_model_ref(model)
    metrics: dict[str, Any] = {"inherited_from": representative}
    row = {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:12]}",
        "backend": ref_backend,
        "model_slug": slug,
        "suite_version": SUITE_VERSION,
        "catalog_snapshot_id": _agy_catalog_snapshot(model, catalog_snapshot_id),
        "status": outcome["status"],
        "score": None,
        "metrics_json": json.dumps(metrics, ensure_ascii=False),
        "conversation_id": None,
        "attestation_status": outcome.get("attestation_status"),
        "error": f"LINE_FAILED {representative}: {outcome.get('error') or outcome['status']}"[:500],
        "started_at": _utc_now(),
        "finished_at": _utc_now(),
    }
    _store(db_path, row)
    return {**{k: row[k] for k in ("probe_run_id", "backend", "model_slug", "status", "score",
                                   "attestation_status", "error")},
            "metrics": metrics}


def _probe_one(db_path: Path, model: str, *, backend: Any | None, timeout_seconds: int,
               catalog_snapshot_id: str | None, reporter: ProgressReporter, backend_name: str,
               index: int, total: int) -> dict[str, Any]:
    """One probe with its start and end line."""
    reporter.start(backend_name, index, total, model, "probe")
    t0 = time.monotonic()
    try:
        result = run_probe(db_path, model, backend=backend, timeout_seconds=timeout_seconds,
                           catalog_snapshot_id=_agy_catalog_snapshot(model, catalog_snapshot_id))
    except quota_reserve.ReservePostponed as exc:
        # The pool is reserved for other budget kinds (ADR 0016 §2): the probe is postponed, never failed.
        result = {"probe_run_id": None, "backend": backend_name, "model_slug": model, "status": "POSTPONED",
                  "score": None, "error": str(exc)}
    reporter.finish(backend_name, index, total, model, "probe", result["status"], time.monotonic() - t0,
                    detail=short_error(result["status"], result.get("error")))
    return result


def _probe_lane(db_path: Path, backend_name: str, models: list[str], *, backend: Any | None,
                timeout_seconds: int, catalog_snapshot_id: str | None,
                reporter: ProgressReporter) -> dict[str, Any]:
    """One backend's probe queue: sequential, each line's representative first, its other efforts only after PASSED."""
    results: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    total = len(models)
    index = 0
    for _line, group in group_by_line(models):
        representative = representative_effort(group)
        if representative is None:  # an empty group cannot happen; never dispatch a nameless model
            continue
        others = [ref for ref in group if ref != representative]
        index += 1
        outcome = _probe_one(db_path, representative, backend=backend, timeout_seconds=timeout_seconds,
                             catalog_snapshot_id=catalog_snapshot_id, reporter=reporter,
                             backend_name=backend_name, index=index, total=total)
        results.append(outcome)
        if outcome["status"] == "PASSED":
            for ref in others:
                index += 1
                results.append(_probe_one(db_path, ref, backend=backend, timeout_seconds=timeout_seconds,
                                          catalog_snapshot_id=catalog_snapshot_id, reporter=reporter,
                                          backend_name=backend_name, index=index, total=total))
        elif line_level_failure(outcome["status"], outcome.get("error")):
            results.extend(_inherit_probe(db_path, ref, representative, outcome, catalog_snapshot_id)
                           for ref in others)
            reporter.skipped(backend_name, others, "LINE_FAILED")
        elif outcome["status"] == "POSTPONED":
            # The reserve postponed the representative (ADR 0016 §2): its line's other efforts are postponed with it,
            # never reported as a failure of the line.
            skipped.extend({"model": ref, "reason": "QUOTA_RESERVED"} for ref in others)
            reporter.skipped(backend_name, others, "QUOTA_RESERVED")
        else:
            # The effort's own failure (a low score, a timeout): the line is not condemned, but its other efforts
            # wait for a run in which the representative passes.
            skipped.extend({"model": ref, "reason": "LINE_REPRESENTATIVE_FAILED"} for ref in others)
            reporter.skipped(backend_name, others, "LINE_REPRESENTATIVE_FAILED")
    return {"results": results, "skipped": skipped}


def share_probe_cap(candidates: list[str], max_probes: int) -> tuple[list[str], list[str]]:
    """The candidates a run probes and the ones the cap defers, shared across the backends.

    ``candidates`` is already in the run's order (each line's representative first). The cap is global, but it is
    filled one backend at a time: a backend whose catalogue alone holds more candidates than the cap must not
    starve the other backends' lanes (ADR 0011 §4: every model a backend offers is measured, and the measurement
    docs run one queue per backend). The order inside a backend is kept.
    """
    if max_probes <= 0:
        return [], list(candidates)
    queues: dict[str, list[str]] = {}
    for ref in candidates:
        queues.setdefault(split_model_ref(ref)[0], []).append(ref)
    picked: list[str] = []
    while len(picked) < max_probes and any(queues.values()):
        for backend in list(queues):
            if queues[backend] and len(picked) < max_probes:
                picked.append(queues[backend].pop(0))
    chosen = set(picked)
    return picked, [ref for ref in candidates if ref not in chosen]


def probe_models(
    db_path: Path,
    *,
    models: list[str] | None = None,
    only_unprobed: bool = True,
    max_probes: int = DEFAULT_MAX_PROBES,
    backend: Any | None = None,
    backends: Sequence[str] | None = None,
    timeout_seconds: int = DEFAULT_PROBE_TIMEOUT_SECONDS,
    progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Probe the selected models of every backend, one queue per backend at the same time.

    ``backend`` injects one backend object (tests, or a single backend); by default each ref's own backend is
    used. ``backends`` names the backends a run may probe (``models setup --backend``): a backend it does not name
    is not selected at all, so its models spend no probe call. ``max_probes`` is the run's cap, shared across the
    backends (``share_probe_cap``), so one backend's catalogue cannot fill it and leave the other backends unprobed.
    Inside a backend the probes stay sequential, and a line is probed once before its other efforts: the
    representative (``medium`` when offered, else the first by ``EFFORT_ORDER``) runs first, the other efforts only
    after it passed, and a line-level failure is inherited by them without a dispatch. ``progress`` receives one line
    per probe when it starts and when it ends.
    """
    sel = probe_candidates(db_path, models=models, only_unprobed=only_unprobed, backends=backends)
    todo, deferred_refs = share_probe_cap(sel["candidates"], max_probes)
    deferred = [{"model": m, "reason": "MAX_PROBES_REACHED"} for m in deferred_refs]
    queues: dict[str, list[str]] = {}
    for ref in todo:
        queues.setdefault(split_model_ref(ref)[0], []).append(ref)
    reporter = ProgressReporter(progress)
    lanes = {
        name: (lambda refs=refs, name=name: _probe_lane(
            db_path, name, refs, backend=backend, timeout_seconds=timeout_seconds,
            catalog_snapshot_id=sel.get("catalog_snapshot_id"), reporter=reporter))
        for name, refs in queues.items()
    }
    lane_results = run_lanes(lanes)
    results: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = list(sel["skipped"]) + deferred
    for name in queues:  # the catalogue order of the backends, whatever order the lanes finished in
        results.extend(lane_results[name]["results"])
        skipped.extend(lane_results[name]["skipped"])
    return {"suite_version": SUITE_VERSION, "results": results, "skipped": skipped,
            "detail": sel.get("detail"), "parallel_lanes": len(queues)}
