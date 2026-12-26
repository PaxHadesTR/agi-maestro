"""The first install, end to end: discovery, the measurement job, the published results and the table.

The owner's fresh install of 2026-12-20 measured nothing usable: research and evidence ran beside the probes, when no
model was ACTIVE yet, so both answered ``NO_WEB_BACKEND`` and stored nothing; every proposal candidate had no published
index and the ranking could not use the published results. These tests start from an empty database and data directory
and run the real chain with no step faked in between:

    discovery (the `agimaestro agents` path) -> the `model_measure` Engine job -> the routing table

Only the two CLIs are fakes (an agy-like web-capable backend and a vibe-like one), plus the three seams that would
otherwise reach the machine: the `agy models` listing, the `agy -p /usage` quota reader and the page fetcher of the
evidence verifier. Every other step is the program's own code: the catalogue parser, the probe suite, the gate
suites, the research and evidence sessions, the eligibility recompute, the v2 proposal and its automatic approval.

The fakes answer the way the real CLIs answer today. The agy-like one writes a real conversation record and attests
through it: the internal id has no effort (``gemini-4-hydrogen``) and the display name has no ``4`` (``Gemini Hydrogen
(Medium)``), which is agy's output format since 2026-12-20, so the requested slug is resolved from the internal id's
catalogue line exactly as the real attestation resolves it. The vibe-like one reports ``CLI_STREAM``, which is what
its structured output proves. No test starts a real Engine, a real agent CLI, Docker or the network.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_model_registry import _blob  # noqa: E402  (the gen_metadata encoder of the attestation tests)

from agi_maestro import cli, discovery, embedding_settings, model_catalog, model_quota  # noqa: E402
from agi_maestro import model_benchmarks as mb  # noqa: E402
from agi_maestro import model_evidence as me  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro import model_registry as reg  # noqa: E402
from agi_maestro import model_research  # noqa: E402
from agi_maestro.backends import registry  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    ModelInfo,
    QuotaReading,
    canonical_line,
)
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.engine import child, jobs  # noqa: E402
from agi_maestro.engine.models import MODEL_MEASURE_KIND  # noqa: E402
from agi_maestro.model_attestation import (  # noqa: E402
    AttestationStatus,
    attest_conversation_model,
    parse_gen_metadata_blob,
)
from agi_maestro.model_registry import get_active_routing_table  # noqa: E402

OWNER = "owner-1"

# The `agy models` listing the fake CLI prints: the two Hydrogen efforts the owner's install offered, plus the Neon
# line the gate needs for the critical tiers.
LISTING = "\n".join([
    "gemini-4-hydrogen-medium\tGemini Hydrogen (Medium)",
    "gemini-4-hydrogen-high\tGemini Hydrogen (High)",
    "gemini-4-neon-medium\tGemini Neon (Medium)",
    "gemini-4-neon-high\tGemini Neon (High)",
]) + "\n"

# The catalogue's model lines, which is what the attestation disambiguates a drifted display name against.
KNOWN_LINES = frozenset(reg.model_line(entry.slug) for entry in model_catalog.parse_agy_models_listing(LISTING))

# A leaderboard page in the layout the program's own fetcher reads: one Intelligence Index per model line, at the
# line's top effort. The program reads it itself, so the first table's ranking uses the published results even when
# the researcher (which has web search only) answers with no scores at all.
EVIDENCE_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "evidence"
LEADERBOARD = (EVIDENCE_FIXTURES / "aa-leaderboard.txt").read_text(encoding="utf-8")

# What that page publishes for the catalogue's two lines: Neon is the strongest line, Hydrogen the workhorse.
PUBLISHED = {"gemini-4-neon-xhigh": 59.0, "gemini-4-hydrogen-xhigh": 50.0}

# The page the evidence verifier fetches for a cited model page: the numbers the fake researcher reports, each next
# to its model line and reasoning effort, on the benchmark's own site.
AA_PAGE = (
    "Artificial Analysis Intelligence Index | Gemini 4 Neon scores 60 (high), 55 (medium). "
    "Gemini 4 Hydrogen scores 51 (high), 41 (medium)."
)


# --- the two fake CLIs ------------------------------------------------------------------------------------------------

def _model(ref: str, family: str, pool: str) -> ModelInfo:
    _backend, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=canonical_line(slug),
                     effort=reg.model_effort(slug), quota_pool=pool)


class FakeCli(Backend):
    """One agent CLI, answering every prompt the way its real counterpart does today.

    The answer is chosen by the prompt's own header, so the probe, the two gate suites, the research session and the
    evidence session each get the payload their scorer expects. ``observed_line`` is the requested model's line and
    ``observed_family`` the family the CLI resolved, which is what the identity gate reads.
    """

    def __init__(self, name: str, *, family: str, models: list[ModelInfo], pool: str,
                 attestation: AttestationLevel, web_access: bool, version: str,
                 status: DispatchStatus = DispatchStatus.OK) -> None:
        self.name = name
        self.family = family
        self.models = models
        self.pool = pool
        self.attestation = attestation
        self.version = version
        self.status = status
        self._caps = Capabilities(
            read_only_mode=True, native_schema_output=True, read_only_search=True, attestation=attestation,
            web_access=web_access, reports_web_tool_calls=web_access,
        )
        self.requests: list[DispatchRequest] = []

    @property
    def capabilities(self) -> Capabilities:
        return self._caps

    def discover(self) -> Discovery:
        return Discovery(backend=self.name, installed=True, executable=Path("/usr/bin") / self.name,
                         version=self.version, logged_in=True, plan="pro")

    def list_models(self) -> list[ModelInfo]:
        return list(self.models)

    def read_quota(self) -> list[QuotaReading]:
        return [QuotaReading(pool=self.pool, percent_left=80.0, source=f"{self.name} /usage")]

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        self.requests.append(request)
        answer = self._answer(request.prompt) if self.status is DispatchStatus.OK else None
        return DispatchResult(
            status=self.status,
            requested_model=request.model_ref,
            observed_model=request.model_ref,
            observed_line=canonical_line(request.model_ref),
            observed_family=self.family,
            attestation=self.attestation,
            structured_output=answer,
            text=json.dumps(answer) if answer is not None else "",
            input_tokens=1000,
            output_tokens=234,
            session_id=f"{self.name}-session",
            error_message="" if self.status is DispatchStatus.OK else "the CLI answered with another model",
            details={"web_tool_calls": 3} if self._caps.web_access else {},
        )

    def _answer(self, prompt: str) -> dict[str, Any]:
        """The payload of the prompt's own step, built from the fixture the prompt carries."""
        if prompt.startswith("Research the following AI model lines"):
            return _research_report()
        if prompt.startswith("Find PUBLISHED benchmark results"):
            return _evidence_scores()
        if prompt.startswith("You are reviewing a small Python repository"):
            return _probe_answer()
        bench = mb.load_bench()
        for repo_name, kind in mb.bench_suites(bench):
            if mb.build_prompt(bench["repos"][repo_name], kind) == prompt:
                repo = bench["repos"][repo_name]
                return _perfect_find(repo) if kind == "find" else _perfect_verify(repo)
        raise AssertionError(f"the fake CLI got a prompt it does not know: {prompt[:80]!r}")


def _probe_answer() -> dict[str, Any]:
    """A perfect answer to the probe suite: every planted defect, cited exactly."""
    files, truth = mp.load_suite()
    return {"findings": [
        {"file_path": d["file_path"], "line_start": d["line"], "line_end": d["line"], "symbol": d["symbol"],
         "title": d["title"], "severity": "HIGH", "evidence_excerpt": files[d["file_path"]][d["line"] - 1].strip()}
        for d in truth["defects"]
    ]}


def _perfect_find(repo: dict[str, Any]) -> dict[str, Any]:
    """A perfect FIND answer for one gate repository (the pattern of ``tests/test_model_measurements.py``)."""
    out = []
    for defect in repo["defects"]:
        loc = defect["locations"][0]
        lo, hi = loc["lines"]
        lines = repo["files"][loc["file"]]
        line = next(i for i in range(lo, hi + 1) if lines[i - 1].strip())
        out.append({"file_path": loc["file"], "line_start": line, "line_end": line, "symbol": loc["symbol"],
                    "title": defect["id"], "severity": "CRITICAL", "evidence_excerpt": lines[line - 1].strip()})
    return {"findings": out}


def _perfect_verify(repo: dict[str, Any]) -> dict[str, Any]:
    """A perfect VERIFY answer for one gate repository."""
    first = next(iter(repo["files"]))
    return {"results": [
        {"id": cid, "verdict": claim["verdict"], "file": (claim.get("evidence") or [[first]])[0][0],
         "line": (claim.get("evidence") or [[None, 1]])[0][1], "reason": "r"}
        for cid, claim in repo["claims"].items()
    ]}


def _research_report() -> dict[str, Any]:
    """A research report that places every line the catalogue offers, with an official source each."""
    return {"lines": [
        {"model_line": "gemini-4-hydrogen", "capability_rank": 2, "tier_suggestion": "STANDARD",
         "confidence": "HIGH", "summary": "Fast workhorse.", "cost_class": "LOW", "latency_class": "LOW",
         "sources": [{"url": "https://blog.google/hydrogen", "title": "Hydrogen"}]},
        {"model_line": "gemini-4-neon", "capability_rank": 1, "tier_suggestion": "CRITICAL",
         "confidence": "HIGH", "summary": "Frontier reasoning.", "cost_class": "HIGH", "latency_class": "HIGH",
         "sources": [{"url": "https://ai.google.dev/gemini-api/docs/models/gemini-4-neon", "title": "Neon"}]},
    ], "notes": "ok"}


def _evidence_scores() -> dict[str, Any]:
    """The published Intelligence Index of every catalogue slug, each with the page it was read on."""
    return {"scores": [
        {"model_line": reg.model_line(slug), "effort": reg.model_effort(slug) or "unspecified",
         "benchmark": "Artificial Analysis Intelligence Index", "value": value,
         "source_url": "https://artificialanalysis.ai/models/gemini-4-neon",
         "quote": f"Gemini 4 Neon scores {value:g}"}
        for slug, value in PUBLISHED.items()
    ]}


def _agy_like(conversations_dir: Path, *, substitute: bool = False) -> "AgyLikeCli":
    """The agy-like CLI: web-capable, ``RUNTIME_ATTESTED``, the ``gemini`` family."""
    return AgyLikeCli(
        conversations_dir=conversations_dir, known_lines=KNOWN_LINES, substitute=substitute,
        name="agy", family="gemini", pool="Gemini Models", attestation=AttestationLevel.RUNTIME_ATTESTED,
        web_access=True, version="1.9.0",
        models=[_model("agy:gemini-4-hydrogen-medium", "gemini", "Gemini Models"),
                _model("agy:gemini-4-hydrogen-high", "gemini", "Gemini Models"),
                _model("agy:gemini-4-neon-medium", "gemini", "Gemini Models"),
                _model("agy:gemini-4-neon-high", "gemini", "Gemini Models")],
    )


def _vibe_like(*, status: DispatchStatus = DispatchStatus.OK) -> FakeCli:
    """The vibe-like CLI: no web access, ``CLI_STREAM``, the ``mistral`` family."""
    return FakeCli(
        "vibe", family="mistral", pool="Mistral API", attestation=AttestationLevel.CLI_STREAM,
        web_access=False, version="2.4.0", status=status,
        models=[_model("vibe:mistral-large-3", "mistral", "Mistral API")],
    )


class AgyLikeCli(FakeCli):
    """The agy-like CLI: it answers, then proves which model ran from its own conversation record.

    The record is what agy writes today (2026-12-20): the internal id without the effort (``gemini-4-hydrogen``) and
    the display name with it (``Gemini Hydrogen (High)``), the ``4`` dropped from the display name. The attestation
    resolves the requested slug from the internal id's catalogue line, exactly as the real one does, so a fake that
    simply reported the requested line would hide the drift this chain has to survive.

    ``substitute`` writes another line's record instead, which is what the real backend reports as
    ``MODEL_SUBSTITUTED``: the CLI answered, but not with the model it was asked for.
    """

    def __init__(self, *, conversations_dir: Path, known_lines: frozenset[str], substitute: bool = False,
                 **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.conversations_dir = conversations_dir
        self.known_lines = known_lines
        self.substitute = substitute

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        result = super().dispatch(request)
        conversation_id = str(uuid.uuid4())
        internal, display = _conversation_record(request.model_ref, substitute=self.substitute)
        _write_conversation(self.conversations_dir, conversation_id, internal, display)
        attestation = attest_conversation_model(
            conversation_id, reg.model_slug(request.model_ref),
            conversations_dir=self.conversations_dir, known_model_lines=self.known_lines,
        )
        status, level, observed = result.status, AttestationLevel.REQUESTED_ONLY, request.model_ref
        if attestation.status == AttestationStatus.RUNTIME_ATTESTED:
            level, observed = AttestationLevel.RUNTIME_ATTESTED, attestation.observed_model or request.model_ref
        elif attestation.status == AttestationStatus.MODEL_ATTESTATION_MISMATCH:
            status, observed = DispatchStatus.MODEL_SUBSTITUTED, attestation.observed_model or request.model_ref
        return replace(result, status=status, attestation=level, observed_model=observed,
                       observed_line=canonical_line(observed), observed_family=self.family,
                       session_id=conversation_id,
                       error_message="" if status is DispatchStatus.OK else "the CLI answered with another model")


def _conversation_record(ref: str, *, substitute: bool) -> tuple[str, str]:
    """The internal id and display name agy writes for ``ref`` today: no effort in the id, no ``4`` in the name."""
    slug = reg.model_slug(ref)
    effort = (reg.model_effort(slug) or "medium").capitalize()
    line = reg.model_line(slug)
    if substitute:
        line = "gemini-4-neon" if line != "gemini-4-neon" else "gemini-4-hydrogen"
    words = [word for word in line.split("-") if not word.isdigit()]
    return line, " ".join(word.capitalize() for word in words) + f" ({effort})"


def _write_conversation(conversations_dir: Path, conversation_id: str, internal: str, display: str) -> None:
    """One agy conversation database: a ``gen_metadata`` table with the record the attestation reads."""
    conversations_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(conversations_dir / f"{conversation_id}.db")
    try:
        conn.execute("CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB, size INTEGER)")
        blob = _blob(conversation_id, internal, display)
        conn.execute("INSERT INTO gen_metadata VALUES (0, ?, ?)", (blob, len(blob)))
        conn.commit()
    finally:
        conn.close()


def _conversation_record_of(conversations_dir: Path, conversation_id: str) -> tuple[str, str]:
    """The internal id and display name of a stored conversation record, as the attestation decodes them."""
    conn = sqlite3.connect(conversations_dir / f"{conversation_id}.db")
    try:
        blob = conn.execute("SELECT data FROM gen_metadata ORDER BY idx LIMIT 1").fetchone()[0]
    finally:
        conn.close()
    record = parse_gen_metadata_blob(blob)
    return str(record.backend_model_id), str(record.display_model_name)


# --- the chain -------------------------------------------------------------------------------------------------------

def _install(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, substitute_agy: bool = False,
             fail_vibe: bool = False) -> Path:
    """An empty data directory and database, the two fake CLIs, and the three seams that reach the machine.

    Nothing is created here but the empty Antigravity conversations directory: the database is built by the chain
    itself, exactly as on a fresh install.
    """
    home = tmp_path / "home"
    db = home / "database" / "auditor.db"
    conversations = tmp_path / "gemini" / "antigravity-cli" / "conversations"
    conversations.mkdir(parents=True, exist_ok=True)
    agy = _agy_like(conversations, substitute=substitute_agy)
    vibe = _vibe_like(status=DispatchStatus.MODEL_SUBSTITUTED if fail_vibe else DispatchStatus.OK)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(home))
    # The host probe runs `nvidia-smi`; the facts of this machine are not what the test is about.
    monkeypatch.setattr(discovery, "host_facts", lambda *args, **kwargs: discovery.HostFacts(
        os="windows", cpu_count=8, memory_bytes=16 * 1024 ** 3, gpus=[], data_dir=str(home)))
    # `agimaestro agents` asks the registry for the CLIs; the two fakes are what this machine has. `model_research`
    # binds the same list for the researcher it picks, so both names answer the fakes.
    monkeypatch.setattr(discovery, "default_backends", lambda *args, **kwargs: [agy, vibe])
    monkeypatch.setattr(model_research, "default_backends", lambda *args, **kwargs: [agy, vibe])
    # Every probe, gate, research and evidence call resolves its backend by name.
    monkeypatch.setattr(registry, "backend_by_name",
                        lambda name, config=None: {"agy": agy, "vibe": vibe}.get(str(name).strip().lower()))
    # `agy models`: the listing the real CLI prints, parsed by the real parser.
    monkeypatch.setattr(model_catalog, "run_agy_models", lambda **kwargs: LISTING)
    # `agy -p /usage`: a healthy window for each pool, so the plan is not deferred for unknown quota.
    monkeypatch.setattr(model_quota, "read_quota",
                        lambda *args, **kwargs: {"Gemini Models": 80.0, "Mistral API": 80.0})
    # The evidence step fetches the benchmark's own pages; the network is never reached. The leaderboard fixture is
    # what the program reads itself; the model page is what the fake researcher's numbers are verified on.
    monkeypatch.setattr(me, "FETCH", lambda url: LEADERBOARD if url == me.LEADERBOARD_URL else
                        (AA_PAGE if "artificialanalysis" in url else None))
    return db


def _discover(db: Path) -> discovery.Snapshot:
    """The `agimaestro agents` path: collect one snapshot and keep it."""
    snapshot = discovery.collect(db_path=db)
    discovery.save_snapshot(db, snapshot)
    return snapshot


def _run_measurement_job(db: Path) -> dict[str, Any]:
    """The `model_measure` Engine job, claimed and run in this process: the job's own outcome is what is asserted."""
    from agi_maestro import budget

    job = jobs.enqueue(db, MODEL_MEASURE_KIND, payload={"trigger": "setup"}, dedupe_key="models:measure")
    claimed = jobs.claim(db, OWNER, lease_seconds=600)
    assert claimed is not None and claimed["job_id"] == job["job_id"], claimed
    try:
        child.run_job(db, job["job_id"], owner=OWNER, attempt=claimed["attempts"], sleep=lambda seconds: None)
    finally:
        # The child scopes the budget through the environment; the next test in this worker must not inherit it.
        os.environ.pop(budget.SCOPE_ENV, None)
        os.environ.pop(budget.KIND_ENV, None)
    row = jobs.get_job(db, job["job_id"])
    assert row is not None
    return row


def _rows(db: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


# --- the first install that works ------------------------------------------------------------------------------------

def test_a_first_install_activates_a_table_without_any_exam(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty install reads the catalogue and published index and activates a table with no probes or gates."""
    db = _install(tmp_path, monkeypatch)
    assert not db.exists()  # nothing is pre-seeded: the chain builds the database itself

    snapshot = _discover(db)
    assert {model.ref for model in snapshot.models} == {
        "agy:gemini-4-hydrogen-medium", "agy:gemini-4-hydrogen-high",
        "agy:gemini-4-neon-medium", "agy:gemini-4-neon-high", "vibe:mistral-large-3",
    }
    assert {row.state.value for row in snapshot.eligibility} == {"ACTIVE"}

    job = _run_measurement_job(db)

    assert job["state"] == jobs.SUCCEEDED, (job["state"], job.get("error"))
    document = json.loads(job["result_json"] or "{}")
    assert document["status"] != "ERROR"
    assert document["proposal"] == "PROPOSAL"
    assert document["table_health"] != "INVALID"

    # ADR 0024 §2: setup runs no probes, no gate measurements, and no web research session.
    assert _rows(db, "SELECT * FROM model_probe_runs") == []
    assert mb.measurements(db) == {}
    assert _rows(db, "SELECT * FROM model_research_reports") == []

    # The program's own read of the published leaderboard still ran and contributed its numbers.
    assert document["evidence"]["program"]["accepted"] == 2, document["evidence"]
    assert document["evidence"]["program"]["lines"] == ["gemini-4-hydrogen", "gemini-4-neon"], document["evidence"]

    # The table is ACTIVE and healthy, and the ranking used the published index.
    assert model_catalog.routing_table_health(db)["status"] != "INVALID"
    table = get_active_routing_table(db_path=db)
    assert table.version.startswith("RT-")
    assert table.candidates_for(reg.RoutingTier.STANDARD)[0] == "agy:gemini-4-neon-high"
    published = me.current_evidence(db)["index"]
    assert {slug: entry["value"] for slug, entry in published.items()} == PUBLISHED, published
    assert {entry["read_by"] for entry in published.values()} == {"program"}, published
    rationale = _rows(db, "SELECT rationale_json FROM routing_table_versions WHERE status='ACTIVE'")[0]
    for entry in json.loads(rationale["rationale_json"]):
        first = entry["candidates"][0]
        assert first["index"] is not None and first["band"] == 0, entry


def test_a_first_install_with_failing_models_still_gets_a_table(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Under ADR 0024, setup runs no probes and builds a valid table from the fallback ranking without an advisor."""
    db = _install(tmp_path, monkeypatch, substitute_agy=True, fail_vibe=True)

    _discover(db)
    job = _run_measurement_job(db)

    assert job["state"] == jobs.SUCCEEDED, (job["state"], job.get("error"))
    assert _rows(db, "SELECT * FROM model_probe_runs") == []
    assert mb.measurements(db) == {}
    assert model_catalog.routing_table_health(db)["status"] != "INVALID"
    table = get_active_routing_table(db_path=db)
    assert "agy:gemini-4-hydrogen-high" in table.approved_models()


# --- the deferred sessions, on their own -------------------------------------------------------------

def test_a_session_that_already_ran_is_never_repeated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A mature install runs both sessions beside the probes: the deferred re-run does nothing and says so.

    The document is the sync's own, so the entry says which happened: a session that ran beside the probes keeps
    ``ran_after_measurement`` false, and a session the quota guards deferred (``QUOTA_LOW``, ``UP_TO_DATE``) is not
    retried either — the guards are the first run's.
    """
    db = _install(tmp_path, monkeypatch)
    _discover(db)
    result: dict[str, Any] = {
        "research": {"status": "COMPLETED", "report_id": "RESEARCH-1", "lines": ["gemini-4-hydrogen"],
                     "ran_after_measurement": False},
        "evidence": {"status": "DEFERRED", "reason": "QUOTA_LOW", "remaining": 10.0},
    }

    cli._run_deferred_web_sessions(db, result)

    assert result["research"]["report_id"] == "RESEARCH-1" and result["research"]["ran_after_measurement"] is False
    assert result["evidence"] == {"status": "DEFERRED", "reason": "QUOTA_LOW", "remaining": 10.0}
    assert _rows(db, "SELECT * FROM model_research_reports") == []
    assert _rows(db, "SELECT * FROM model_evidence_reports") == []


def test_a_deferred_session_runs_once_a_researcher_is_active(tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    """The session that answered NO_WEB_BACKEND runs again after the refresh, and the document says so."""
    db = _install(tmp_path, monkeypatch)
    _discover(db)
    # The probes of this run passed, so the refresh makes the agy-like models ACTIVE: a researcher can be picked.
    mp._store(db, {
        "probe_run_id": "PROBE-1", "backend": "agy", "model_slug": "gemini-4-hydrogen-high",
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": "PASSED", "score": 1.0,
        "metrics_json": json.dumps({"suite_sha256": mp.suite_sha256()}), "conversation_id": None,
        "attestation_status": "RUNTIME_ATTESTED", "error": None, "started_at": "t", "finished_at": "t",
    })
    assert discovery.refresh_eligibility(db) is not None
    result: dict[str, Any] = {
        "research": {"status": "NO_WEB_BACKEND", "report_id": None, "lines": ["gemini-4-hydrogen"],
                     "ran_after_measurement": False, "deferred": True},
        "evidence": {"status": "NO_WEB_BACKEND", "report_id": None, "ran_after_measurement": False,
                     "deferred": True},
    }

    cli._run_deferred_web_sessions(db, result)

    assert result["research"]["status"] == "COMPLETED" and result["research"]["deferred"] is False
    assert result["research"]["ran_after_measurement"] is True
    assert result["evidence"]["status"] == "COMPLETED" and result["evidence"]["deferred"] is False
    assert result["evidence"]["ran_after_measurement"] is True
    assert [row["status"] for row in _rows(db, "SELECT status FROM model_research_reports")] == ["COMPLETED"]
    assert [row["status"] for row in _rows(db, "SELECT status FROM model_evidence_reports")] == ["COMPLETED"]


# --- the first start in one command ---------------------------------------------------------------------------
#
# `agimaestro setup` walks the seven commands a new installation used to need as one conversation. Every step that
# reads the machine is faked here -- discovery, the advisor candidates, git and the projects, the matching probe, the
# Engine's start, the login entry and the browser -- so no test starts a process, a CLI or a browser. Each test reads
# the steps the wizard recorded, plus the calls it made through the program's own seams.

class _FirstStartCli:
    """One agent CLI as the wizard sees it: a name, and the advisor support it declares."""

    def __init__(self, name: str, *, support: Any = None) -> None:
        self.name = name
        self._support = support

    def advisor_support(self) -> Any:
        return self._support


def _first_start_support() -> Any:
    """The advisor support a fake CLI declares: enough for a candidate, never used to start anything."""
    from agi_maestro.backends.base import AdvisorSupport, InstructionsMode, McpAttach

    return AdvisorSupport(mcp_attach=McpAttach.FLAG, instructions=InstructionsMode.INITIAL_PROMPT,
                          interactive_command=lambda *a, **k: ["claude"],
                          one_shot_command=lambda *a, **k: ["claude"], parse_one_shot=lambda *a, **k: None)


def _first_start_snapshot(*, installed: tuple[str, ...] = ("claude",), logged_in: bool | None = True,
                          models: tuple[str, ...] = ("claude:opus",)) -> Any:
    """The snapshot a machine with these CLIs answers: discovery is replaced, so nothing is collected or run."""
    host = discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=16 * 1024 ** 3, gpus=[], data_dir="C:/data")
    names = ("agy", "claude", "codex", "vibe", "ollama")
    return discovery.Snapshot(
        taken_at="2026-12-21T09:00:00.000000Z",
        host=host,
        discoveries=[Discovery(backend=name, installed=name in installed,
                               executable=Path(f"/opt/bin/{name}") if name in installed else None,
                               version="1.0" if name in installed else None,
                               logged_in=logged_in if name in installed else None)
                     for name in names],
        models=[ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family="claude",
                          line=ref.partition(":")[2]) for ref in models],
        quota=[("claude", QuotaReading(pool="Claude", percent_left=70.0))],
        eligibility=[],
        capabilities={},
    )


def _first_start_candidate(backend: str = "claude", *, models: tuple[str, ...] = ("claude:opus", "claude:sonnet"),
                           left: float | None = 70.0) -> Any:
    """One advisor candidate: installed, logged in, with two models and a quota reading."""
    from agi_maestro.advisor import AdvisorCandidate
    from agi_maestro.backends.base import InstructionsMode, McpAttach

    quota = (QuotaReading(pool="Claude", percent_left=left),) if left is not None else ()
    return AdvisorCandidate(backend=backend, models=models, logged_in=True, quota=quota,
                            mcp_attach=McpAttach.FLAG, instructions=InstructionsMode.INITIAL_PROMPT)


class _LocalModel:
    """A local model provider that is ready: Ollama answers and the pinned model is pulled."""

    name = "ollama"
    model = "nomic-embed-text:v1.5@sha256:abc"


def _first_start(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, answers: tuple[str | None, ...] = (),
                 run: bool = True, snapshot: Any = None, candidates: list[Any] | None = None,
                 local: Any = None, ensure_error: Exception | None = None,
                 configured: Any = None, auto: bool = False,
                 autostart_state: tuple[bool, str | None] = (False, None)) -> dict[str, Any]:
    """A throw-away database, every seam the wizard touches, and the record of what it called.

    An answer of ``None`` interrupts that question, which is how a test presses Ctrl+C.
    """
    import builtins

    from agi_maestro import advisor, first_start, gui_auth, local_models, osplatform
    from agi_maestro.backends import registry

    home = tmp_path / "home"
    db = home / "database" / "auditor.db"
    cli.initialize(db)
    monkeypatch.setattr(cli, "APP_HOME", home)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "JSONL_PATH", home / "logs" / "audit-events.jsonl")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)

    queue = list(answers)

    def answer(prompt: str = "") -> str:
        if not queue:
            raise AssertionError(f"the wizard asked more questions than the test answered: {prompt!r}")
        value = queue.pop(0)
        if value is None:
            raise KeyboardInterrupt()
        return value

    monkeypatch.setattr(builtins, "input", answer)

    # Step 1: the CLIs and their snapshot.
    monkeypatch.setattr(registry, "default_backends",
                        lambda *args, **kwargs: [_FirstStartCli("claude", support=_first_start_support()),
                                                 _FirstStartCli("codex", support=_first_start_support())])
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: snapshot or _first_start_snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    # Step 2: the candidates, and the config write.
    monkeypatch.setattr(advisor, "advisor_candidates",
                        lambda snap, supports=None: list(candidates if candidates is not None
                                                         else [_first_start_candidate()]))
    written: list[Any] = []
    monkeypatch.setattr(cli, "write_advisor_table",
                        lambda settings: written.append(settings) or tmp_path / "config" / "config.toml")
    from agi_maestro.advisor_settings import AdvisorSettings

    monkeypatch.setattr(cli, "advisor_settings", lambda: configured or AdvisorSettings())
    monkeypatch.setattr(first_start, "_existing_mcp_home", lambda backend, home_path: None)
    # Step 3: the measurement job.
    launched: list[Any] = []

    def fake_launch(*, ensure: Any = None) -> dict[str, Any]:
        launched.append(ensure)
        return {"status": "STARTED", "job_id": f"JOB-{len(launched)}", "deduplicated": False,
                "log_path": str(home / "logs" / "engine" / f"job-JOB-{len(launched)}.log")}

    monkeypatch.setattr(cli, "_launch_models_setup", fake_launch)
    # Silent matching step.
    monkeypatch.setattr(local_models, "local_provider",
                        lambda *args, **kwargs: (local, "" if local is not None else "no local model"))
    # Step 4 & 5: the Engine and the login entry.
    ensured: list[dict[str, Any]] = []

    def fake_ensure(home_path: Any, **kwargs: Any) -> dict[str, Any]:
        if ensure_error is not None:
            raise ensure_error
        ensured.append({"home": Path(home_path), **kwargs})
        return {"pid": 4242, "started": True, "version": "0.1.0", "api_port": 8765}

    monkeypatch.setattr(cli, "_require_human_terminal", lambda verb: None)
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda home_path=None: None)
    monkeypatch.setattr(cli, "_engine_autostart_entry", lambda home_path=None: {"entry": "agi-maestro"})
    monkeypatch.setattr(osplatform, "autostart_plan",
                        lambda entry: {"platform": "windows", "entry": "agi-maestro", "command": ["agimaestro"]})
    monkeypatch.setattr(first_start, "_autostart_state", lambda home_path, entry, plan: autostart_state)
    installs: list[dict[str, Any]] = []

    def fake_install(entry: Any, plan: Any, **kwargs: Any) -> dict[str, Any]:
        installs.append({"entry": entry, **kwargs})
        return {"status": "INSTALLED", "autostart": {"entry": "agi-maestro"}, "weekly_task": None,
                "engine": {"pid": 4242}, "gui_launcher": None}

    monkeypatch.setattr(cli, "install_engine_autostart", fake_install)
    # Step 6: the GUI's token and browser.
    monkeypatch.setattr(gui_auth, "ensure_setup_token", lambda home_path: "tok")
    opened: list[str] = []
    monkeypatch.setattr(first_start, "open_browser", lambda url: opened.append(url) or True)
    result: dict[str, Any] = {"home": home, "db": db, "ensure": fake_ensure, "written": written,
                              "launched": launched, "ensured": ensured,
                              "installs": installs, "opened": opened, "document": None}
    if run:
        result["document"] = first_start.run(home=home, db_path=db, ensure=fake_ensure, auto=auto)
    return result


def _statuses(document: dict[str, Any]) -> dict[str, str]:
    return {step["name"]: step["status"] for step in document["steps"]}


def test_the_first_start_sets_a_machine_up_in_one_conversation(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Every step of the walk in one conversation: advisor, routing table, Engine, login entry, GUI."""
    # Questions: advisor CLI (Enter), model (Enter), start at login (n).
    result = _first_start(tmp_path, monkeypatch, answers=("", "", "n"))

    document = result["document"]
    assert _statuses(document) == {
        "AGENT CLIs": "DONE", "ADVISOR": "DONE", "ROUTING TABLE": "DONE",
        "MATCHING OF FINDINGS": "ALREADY", "ENGINE": "DONE", "START AT LOGIN": "SKIPPED", "GUI": "DONE",
    }
    assert [(settings.backend, settings.model) for settings in result["written"]] == [("claude", None)]
    assert document["advisor"] == {"backend": "claude"}
    assert document["projects"] == []
    assert len(result["launched"]) == 1
    assert result["ensured"] == [{"home": result["home"], "db_path": result["db"]}]
    assert document["engine"]["pid"] == 4242
    assert result["opened"] == ["http://127.0.0.1:8765/ui/#setup=tok"]
    assert result["installs"] == []
    out = capsys.readouterr().out
    assert "SETUP SUMMARY" in out and "2  ADVISOR" in out
    assert "What now:" in out
    assert "agimaestro register" in out and "agimaestro audit-now" in out


def test_an_advisor_that_is_already_set_is_kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    """A repeated first start says the advisor is already set and writes nothing when the answer is Enter."""
    from agi_maestro.advisor_settings import AdvisorSettings

    result = _first_start(tmp_path, monkeypatch, answers=("", "n"),
                          configured=AdvisorSettings(backend="claude", model="opus"))

    document = result["document"]
    assert _statuses(document)["ADVISOR"] == "ALREADY"
    assert document["advisor"] == {"backend": "claude", "model": "opus"}
    assert result["written"] == []
    out = capsys.readouterr().out
    assert "Advisor is already set to claude (opus)." in out
    assert "Settings > Advisor" in out and "agimaestro advisor set" in out


def test_no_agent_cli_names_the_clis_and_stops_with_exit_three(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """A machine with no agent CLI learns which ones exist and where they come from, then stops with exit 3."""
    from agi_maestro import first_start

    result = _first_start(tmp_path, monkeypatch, run=False,
                          snapshot=_first_start_snapshot(installed=(), models=()))

    with pytest.raises(SystemExit) as raised:
        first_start.run(home=result["home"], db_path=result["db"], ensure=result["ensure"])

    assert raised.value.code == 3
    out = capsys.readouterr().out
    assert "https://github.com/openai/codex" in out
    assert "https://antigravity.google" in out
    assert "No agent CLI was found" in str(raised.value)
    assert result["written"] == []


def test_a_failing_step_is_recorded_and_the_rest_of_the_first_start_goes_on(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An Engine that will not start is one FAILED line: advisor, routing table and matching still happened."""
    result = _first_start(tmp_path, monkeypatch, answers=("", ""),
                          ensure_error=RuntimeError("the Engine did not start"))

    document = result["document"]
    statuses = _statuses(document)
    assert statuses["ENGINE"] == "FAILED"
    assert statuses["ADVISOR"] == "DONE"
    assert statuses["ROUTING TABLE"] == "DONE"
    assert statuses["MATCHING OF FINDINGS"] == "ALREADY"
    assert statuses["START AT LOGIN"] == "SKIPPED" and statuses["GUI"] == "SKIPPED"
    failed = next(step for step in document["steps"] if step["name"] == "ENGINE")
    assert "the Engine did not start" in failed["detail"]
    assert result["installs"] == [] and result["opened"] == []


def test_ctrl_c_says_what_is_already_saved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    """The advisor is written, then the user presses Ctrl+C at login entry: exit 130, summary names what is kept."""
    from agi_maestro import first_start

    result = _first_start(tmp_path, monkeypatch, run=False, answers=("", "", None))

    with pytest.raises(SystemExit) as raised:
        first_start.run(home=result["home"], db_path=result["db"], ensure=result["ensure"])

    assert raised.value.code == 130
    out = capsys.readouterr().out
    assert "What is already saved is kept" in out
    assert "2  ADVISOR" in out and "done: claude" in out
    assert [settings.backend for settings in result["written"]] == ["claude"]
    assert "agimaestro gui" in out


def test_the_first_start_is_safe_to_repeat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                           capsys: pytest.CaptureFixture[str]) -> None:
    """A second run on a finished installation asks only 'Change it? [y/N]' for the advisor."""
    from agi_maestro.advisor_settings import AdvisorSettings

    # Advisor is already set and login entry is already set: only one question ("Change it?").
    result = _first_start(tmp_path, monkeypatch, answers=("",),
                          configured=AdvisorSettings(backend="claude", model="opus"),
                          autostart_state=(True, None))

    statuses = _statuses(result["document"])
    assert statuses["ADVISOR"] == "ALREADY"
    assert statuses["START AT LOGIN"] == "ALREADY"
    assert result["written"] == [] and result["installs"] == []
    assert "Start at login is already set" in capsys.readouterr().out


def test_yes_takes_the_recommendations_but_never_the_login_entry(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`--yes` answers the wizard's own questions; the login entry still asks, and is refused with 'n'."""
    result = _first_start(tmp_path, monkeypatch, answers=("n",), auto=True)

    statuses = _statuses(result["document"])
    assert statuses["ADVISOR"] == "DONE" and statuses["ROUTING TABLE"] == "DONE" and statuses["GUI"] == "DONE"
    assert statuses["START AT LOGIN"] == "SKIPPED"
    assert result["installs"] == []
    assert [(settings.backend, settings.model) for settings in result["written"]] == [("claude", None)]


def test_a_ready_local_model_is_used_without_a_question(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       capsys: pytest.CaptureFixture[str]) -> None:
    """Ollama answering with its model pulled records the local choice silently, and nothing is downloaded."""
    result = _first_start(tmp_path, monkeypatch, answers=("", "", "n"), local=_LocalModel())

    assert _statuses(result["document"])["MATCHING OF FINDINGS"] == "DONE"
    with connect(result["db"]) as conn:
        assert embedding_settings.read_choice(conn) == "local"
    out = capsys.readouterr().out
    assert "Matching of findings: local model nomic-embed-text:v1.5@sha256:abc" in out
    assert "Type 'yes' or 'no'" not in out


def test_matching_keeps_the_present_default_silently(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Without a local model nothing is downloaded: matching stays deterministic and is one line in the summary."""
    result = _first_start(tmp_path, monkeypatch, answers=("", "", "n"))

    step = next(step for step in result["document"]["steps"] if step["name"] == "MATCHING OF FINDINGS")
    assert step["status"] == "ALREADY" and "deterministic" in step["detail"]
    with connect(result["db"]) as conn:
        assert embedding_settings.read_choice(conn) is None
    assert "Matching of findings: deterministic" in capsys.readouterr().out


def _registration_candidate() -> Any:
    """One advisor candidate whose CLI wants the MCP server registered in its own configuration."""
    from agi_maestro.advisor import AdvisorCandidate
    from agi_maestro.backends.base import InstructionsMode, McpAttach

    return AdvisorCandidate(backend="agy", models=("agy:gemini-4-hydrogen-high",), logged_in=True, quota=(),
                            mcp_attach=McpAttach.REGISTRATION, instructions=InstructionsMode.INITIAL_PROMPT)


def test_yes_never_registers_the_mcp_server_and_names_the_one_command(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """`setup --yes` never registers an MCP client: it prints the command and keeps ADVISOR DONE."""
    from agi_maestro import cli

    registered: list[Any] = []
    monkeypatch.setattr(cli, "mcp_register_command",
                        lambda *args, **kwargs: registered.append((args, kwargs)) or {})
    monkeypatch.setattr(cli, "_require_interactive_yes",
                        lambda question: pytest.fail("--yes asked the human-only MCP registration"))

    result = _first_start(tmp_path, monkeypatch, answers=("n",), auto=True,
                          candidates=[_registration_candidate()])

    document = result["document"]
    assert _statuses(document)["ADVISOR"] == "DONE"
    assert registered == [] and document["mcp_registration"] is None
    advisor = next(step for step in document["steps"] if step["name"] == "ADVISOR")
    assert "agimaestro mcp register --client agy" in advisor["detail"]
    out = capsys.readouterr().out
    assert "The MCP server is not registered by `--yes`: `agimaestro mcp register --client agy`" in " ".join(out.split())


def test_a_refused_registration_leaves_the_advisor_step_done_and_says_so(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A gate that refuses the registration is a line in the advisor's detail, not a FAILED advisor."""
    from agi_maestro import cli
    from agi_maestro.cli_exit import NeedsHuman

    def refuse(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise NeedsHuman("Registering an MCP client needs an interactive terminal.")

    monkeypatch.setattr(cli, "mcp_register_command", refuse)

    result = _first_start(tmp_path, monkeypatch, answers=("", "", "y", "n"),
                          candidates=[_registration_candidate()])

    document = result["document"]
    statuses = _statuses(document)
    assert statuses["ADVISOR"] == "DONE"
    assert statuses["ROUTING TABLE"] == "DONE"
    advisor = next(step for step in document["steps"] if step["name"] == "ADVISOR")
    assert "needs an interactive terminal" in advisor["detail"]
    assert "agimaestro mcp register --client agy" in advisor["detail"]
    assert [settings.backend for settings in result["written"]] == ["agy"]


def test_a_cancelled_advisor_change_keeps_the_advisor_the_next_step_talks_about(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Answering `none` after 'Change it? yes' writes nothing, so the on-disk advisor stays for step 3."""
    from agi_maestro.advisor_settings import AdvisorSettings

    result = _first_start(tmp_path, monkeypatch, answers=("y", "none", "n"),
                          configured=AdvisorSettings(backend="claude", model="opus"))

    document = result["document"]
    advisor = next(step for step in document["steps"] if step["name"] == "ADVISOR")
    assert advisor["status"] == "SKIPPED" and "config.toml was not changed" in advisor["detail"]
    assert result["written"] == []
    assert document["advisor"] == {"backend": "claude", "model": "opus"}
    out = capsys.readouterr().out
    routing_section = out.split("3 ROUTING TABLE")[1].split("4 ENGINE")[0]
    assert "one short turn of the advisor" in " ".join(routing_section.split())
    assert "published ranking" not in routing_section


def test_the_recommended_advisor_follows_plan_quota_attach_login_and_name() -> None:
    """Free plan and <10% quota lose to any other candidate; then FLAG > REGISTRATION, signed-in, quota, name."""
    from agi_maestro import first_start
    from agi_maestro.backends.base import InstructionsMode, McpAttach
    from agi_maestro.advisor import AdvisorCandidate

    def candidate(name: str, *, left: float | None = None, logged: bool | None = None,
                  plan: str | None = None, attach: McpAttach = McpAttach.FLAG) -> Any:
        quota = (QuotaReading(pool="Pool", percent_left=left, window="7d"),) if left is not None else ()
        return AdvisorCandidate(backend=name, models=(f"{name}:m",), logged_in=logged, quota=quota,
                                mcp_attach=attach, instructions=InstructionsMode.INITIAL_PROMPT, plan=plan)

    # Free Codex next to Claude Pro: Claude wins even if Codex is logged in with 100% quota.
    picked, why = first_start.recommended([
        candidate("codex", left=100.0, logged=True, plan="free"),
        candidate("claude", left=42.0, logged=None, plan="pro"),
    ])
    assert picked.backend == "claude" and "Pro plan" in why

    # Less than 10% left loses to another candidate.
    low, _ = first_start.recommended([
        candidate("claude", left=5.0, logged=True, plan="pro"),
        candidate("agy", left=20.0, logged=None, attach=McpAttach.REGISTRATION),
    ])
    assert low.backend == "agy"

    # FLAG beats REGISTRATION.
    flag, _ = first_start.recommended([
        candidate("agy", left=90.0, logged=True, attach=McpAttach.REGISTRATION),
        candidate("claude", left=40.0, logged=None, attach=McpAttach.FLAG),
    ])
    assert flag.backend == "claude"

    # Signed-in beats unknown.
    signed, _ = first_start.recommended([
        candidate("codex", left=90.0, logged=None),
        candidate("claude", left=20.0, logged=True),
    ])
    assert signed.backend == "claude"

    # More quota beats less quota.
    more, _ = first_start.recommended([
        candidate("codex", left=30.0, logged=True),
        candidate("claude", left=80.0, logged=True),
    ])
    assert more.backend == "claude"

    # Name breaks ties.
    tie, _ = first_start.recommended([
        candidate("codex", left=50.0, logged=True),
        candidate("claude", left=50.0, logged=True),
    ])
    assert tie.backend == "claude"
