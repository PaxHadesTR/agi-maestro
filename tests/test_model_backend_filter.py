"""`models setup --backend` / `models sync --backend`: a run measures only the backends it names.

The owner wants to measure one backend's models (say ``vibe``) without spending the other backends' quota, so the
``--backend`` filter (repeatable, validated against ``model_registry.KNOWN_BACKENDS``) reaches every layer that
selects, counts or dispatches model work: the probe candidates, the measurement plan, the pre-spend estimate, the
catalogue sync, the two web sessions and the ``model_measure`` Engine job (its payload, its dedupe key and the
document `models progress` reads).

Every backend here is a fake and every database is a temp file: no test starts a real CLI, an Engine, Docker or the
network. The catalogue and the discovery snapshots are the tests' own rows.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_model_probes import _snapshot  # noqa: E402  (the shared discovery-snapshot helper)

from agi_maestro import cli, cli_exit, discovery, model_ops  # noqa: E402
from agi_maestro import model_benchmarks as mb  # noqa: E402
from agi_maestro import model_catalog as cat  # noqa: E402
from agi_maestro import model_lanes as ml  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro import model_registry as reg  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    Eligibility,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
    canonical_line,
)
from agi_maestro.db import initialize  # noqa: E402
from agi_maestro.engine import jobs, kinds  # noqa: E402
from agi_maestro.engine import models as em  # noqa: E402

# The `agy models` listing: one agy model, so the catalogue sync has something to store.
LISTING = "gemini-4-neon-high\tGemini Neon (High)\n"
AGY_MODEL = "gemini-4-neon-high"
VIBE_MODEL = "vibe:glm-5-3"


# --- the database every layer reads ---------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    return path


def _model(ref: str, family: str, *, pool: str) -> ModelInfo:
    _backend, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=canonical_line(slug),
                     effort=reg.model_effort(slug), quota_pool=pool)


def _active(ref: str) -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.ACTIVE, reason=None, detail="")


def _probe(db: Path, ref: str, *, status: str = "PASSED") -> None:
    """One probe row on the current suite: what makes a model eligible for the gate."""
    backend, _, slug = ref.partition(":")
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": backend, "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": status, "score": 1.0,
        "metrics_json": json.dumps({"suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0,
                                    "total_tokens": 1000, "score": 1.0}),
        "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED", "error": None,
        "started_at": "t", "finished_at": "t",
    })


def _two_backends(db: Path, *, probed: bool = True) -> None:
    """One agy catalogue model and one vibe model, both ACTIVE: the two backends a filter can choose.

    ``probed`` stores the PASSED probe rows the measurement plan and the estimate read; the probe selection is the
    layer before them, so its tests ask for the models that have no probe result yet.
    """
    cat.sync_catalog(db, listing=LISTING)
    discovery.save_snapshot(db, _snapshot(
        _model(f"agy:{AGY_MODEL}", "gemini", pool="Gemini Models"),
        _model(VIBE_MODEL, "glm", pool="Vibe"),
        eligibility=[_active(f"agy:{AGY_MODEL}"), _active(VIBE_MODEL)],
        quota=[("vibe", QuotaReading(pool="Vibe", percent_left=90.0, source="vibe"))],
    ))
    if probed:
        for ref in (f"agy:{AGY_MODEL}", VIBE_MODEL):
            _probe(db, ref)


def _refuse(name: str) -> Any:
    """A seam that must never be reached, and says so when it is."""
    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"a filtered run must not reach {name}")

    return _boom


# --- the selection layers --------------------------------------------------------------------------------------------

def test_the_probe_selection_offers_only_the_backends_the_filter_names(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _two_backends(db, probed=False)

    everything = mp.probe_candidates(db)
    assert set(everything["candidates"]) == {AGY_MODEL, VIBE_MODEL}

    only_vibe = mp.probe_candidates(db, backends=["vibe"])

    assert only_vibe["candidates"] == [VIBE_MODEL]
    # The agy model is not part of this run at all: it is neither a candidate nor a skip.
    assert [row for row in only_vibe["skipped"] if row["model"] == AGY_MODEL] == []


def test_the_single_backend_argument_of_the_probe_selection_still_works(tmp_path: Path) -> None:
    """`probe_candidates(backend=...)` is the older, single-backend form: it keeps selecting one backend."""
    db = _db(tmp_path)
    _two_backends(db, probed=False)
    assert mp.probe_candidates(db, backend="vibe")["candidates"] == [VIBE_MODEL]


def test_a_filtered_probe_run_dispatches_only_that_backends_models(tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _two_backends(db, probed=False)
    dispatched: list[str] = []

    def fake_run_probe(db_path: Path, model: str, **_kwargs: Any) -> dict[str, Any]:
        dispatched.append(model)
        backend, _, slug = model.partition(":")
        return {"probe_run_id": f"P-{slug}", "backend": backend, "model_slug": slug, "status": "PASSED",
                "score": 1.0, "error": None}

    monkeypatch.setattr(mp, "run_probe", fake_run_probe)

    out = mp.probe_models(db, backends=["vibe"], max_probes=10)

    assert dispatched == [VIBE_MODEL]
    assert [row["model_slug"] for row in out["results"]] == ["glm-5-3"]
    assert out["parallel_lanes"] == 1


def test_the_measurement_plan_plans_only_the_filtered_backends(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _two_backends(db)

    everyone = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert {item["model"] for item in everyone["todo"]} == {AGY_MODEL, VIBE_MODEL}

    only_vibe = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10, backends=["vibe"])

    assert [item["model"] for item in only_vibe["todo"]] == [VIBE_MODEL]
    # A model of a backend the run did not choose is not deferred either: it is not part of this run.
    assert [row for row in only_vibe["deferred"] if row["model"] == AGY_MODEL] == []


def test_a_filtered_measurement_gates_only_the_filtered_backends(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _two_backends(db)
    gated: list[str] = []

    def fake_measure_model(db_path: Path, model: str, **_kwargs: Any) -> list[dict[str, Any]]:
        gated.append(model)
        return [{"status": "OK", "error": None}]

    monkeypatch.setattr(mb, "measure_model", fake_measure_model)

    out = mb.run_measurements(db, quota={"Gemini Models": 80.0}, max_models=10, backends=["vibe"])

    assert gated == [VIBE_MODEL]
    assert list(out["measured"]) == [VIBE_MODEL]
    assert out["parallel_lanes"] == 1


def test_the_estimate_lists_only_the_backends_the_filter_names(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _two_backends(db)

    everything = ml.estimate_for_run(db, probe_max=10, measure_max=10, quota={"Gemini Models": 80.0})
    assert set(everything["backends"]) == {"agy", "vibe"}

    only_vibe = ml.estimate_for_run(db, probe_max=10, measure_max=10, quota={"Gemini Models": 80.0},
                                    backends=["vibe"])

    assert set(only_vibe["backends"]) == {"vibe"}
    assert only_vibe["backends"]["vibe"]["probes"] == 1
    assert only_vibe["backends"]["vibe"]["gate_calls"] == 2  # the two gate suites, FIND + VERIFY
    assert only_vibe["lanes"] == 1
    printed = ml.format_estimate(only_vibe)
    assert "  vibe: 1 probe(s), 2 gate call(s)" in printed
    assert "agy" not in printed


# --- the sync itself -------------------------------------------------------------------------------------------------

def _sync_args(**overrides: Any) -> argparse.Namespace:
    """The namespace `models sync` builds, with a step for every flag a filtered run has to skip or keep."""
    values: dict[str, Any] = {
        "models_command": "sync", "probe": True, "measure": True, "evidence": True, "research_new": True,
        "propose": False, "probe_max": 4, "measure_max": 6, "timeout": 90, "backends": None,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def test_a_filtered_sync_skips_the_catalogue_research_and_evidence_but_keeps_the_program_read(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _two_backends(db)
    calls: dict[str, Any] = {}

    monkeypatch.setattr("agi_maestro.model_catalog.sync_catalog", _refuse("`agy models`"))
    monkeypatch.setattr("agi_maestro.model_catalog.routing_table_health", lambda *a, **k: {"status": "OK"})
    monkeypatch.setattr("agi_maestro.model_quota.read_quota", lambda *a, **k: {"Gemini Models": 80.0})
    monkeypatch.setattr("agi_maestro.model_research.unresearched_lines", _refuse("the research plan"))
    monkeypatch.setattr("agi_maestro.model_research.run_research", _refuse("the research session"))
    monkeypatch.setattr("agi_maestro.model_evidence.run_evidence", _refuse("the evidence session"))

    def fake_program_read(db_path: Path, **_kwargs: Any) -> dict[str, Any]:
        calls["program"] = {"status": "OK", "lines": 2}
        return calls["program"]

    def fake_probes(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        calls["probes"] = kwargs.get("backends")
        return {"results": [], "skipped": [], "parallel_lanes": 1}

    def fake_measure(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        calls["measure"] = kwargs.get("backends")
        return {"measured": {}, "deferred": [], "summary": {}}

    monkeypatch.setattr("agi_maestro.model_evidence.run_program_read", fake_program_read)
    monkeypatch.setattr("agi_maestro.model_probes.probe_models", fake_probes)
    monkeypatch.setattr("agi_maestro.model_benchmarks.run_measurements", fake_measure)

    result = cli._models_sync(_sync_args(backends=["vibe"]), db_path=db)

    # The catalogue sync is one backend's (`agy models`), so a run for another backend does not run it.
    assert result["status"] == "SKIPPED"
    assert result["reason"] == "BACKEND_FILTERED"
    assert result["backends"] == ["vibe"]
    # The probes and the gate are told the filter, so they select only vibe's models.
    assert calls["probes"] == ("vibe",)
    assert calls["measure"] == ("vibe",)
    # Both web sessions cover every model line, so a filtered run skips them; the program's own read still runs.
    assert result["research"] == {"status": "SKIPPED", "reason": "BACKEND_FILTERED"}
    assert result["evidence"]["status"] == "SKIPPED"
    assert result["evidence"]["program"] == {"status": "OK", "lines": 2}
    # The pre-spend estimate lists the chosen backend alone.
    assert set(result["estimate"]["backends"]) == {"vibe"}
    # The eligibility refresh still runs (it reads the snapshot's own facts): the proposal needs it.
    assert result["eligibility"]["active"] == 2


def test_an_unfiltered_sync_still_runs_the_catalogue_and_both_sessions(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The control of the test above: without a filter nothing is skipped."""
    db = _db(tmp_path)
    _two_backends(db)
    calls: dict[str, Any] = {}

    def fake_catalog(db_path: Path, **_kwargs: Any) -> dict[str, Any]:
        calls["catalog"] = {"backend": "agy", "status": "UNCHANGED"}
        return calls["catalog"]

    def fake_research(db_path: Path, **_kwargs: Any) -> dict[str, Any]:
        calls["research"] = {"status": "COMPLETED", "report_id": "R-1"}
        return calls["research"]

    def fake_evidence(db_path: Path, **_kwargs: Any) -> dict[str, Any]:
        calls["evidence"] = {"status": "COMPLETED", "report_id": "E-1"}
        return calls["evidence"]

    monkeypatch.setattr("agi_maestro.model_catalog.sync_catalog", fake_catalog)
    monkeypatch.setattr("agi_maestro.model_catalog.routing_table_health", lambda *a, **k: {"status": "OK"})
    monkeypatch.setattr("agi_maestro.model_quota.read_quota", lambda *a, **k: {"Gemini Models": 80.0})
    monkeypatch.setattr("agi_maestro.model_research.unresearched_lines", lambda *a, **k: ["gemini-4-neon"])
    monkeypatch.setattr("agi_maestro.model_research.run_research", fake_research)
    monkeypatch.setattr("agi_maestro.model_evidence.evidence_due", lambda *a, **k: True)
    monkeypatch.setattr("agi_maestro.model_evidence.run_evidence", fake_evidence)
    monkeypatch.setattr("agi_maestro.model_evidence.run_program_read", _refuse("the program read"))
    monkeypatch.setattr("agi_maestro.model_probes.probe_models",
                        lambda db_path, **kwargs: {"results": [], "skipped": [], "parallel_lanes": 1})
    monkeypatch.setattr("agi_maestro.model_benchmarks.run_measurements",
                        lambda db_path, **kwargs: {"measured": {}, "deferred": [], "summary": {}})

    result = cli._models_sync(_sync_args(), db_path=db)

    assert calls["catalog"]["status"] == "UNCHANGED" and result["status"] == "UNCHANGED"
    assert calls["research"]["status"] == "COMPLETED" and result["research"]["status"] == "COMPLETED"
    assert calls["evidence"]["status"] == "COMPLETED" and result["evidence"]["status"] == "COMPLETED"
    assert "backends" not in result


def test_the_catalogue_sync_runs_when_agy_is_in_the_filter(tmp_path: Path,
                                                          monkeypatch: pytest.MonkeyPatch) -> None:
    """`agy models` is the catalogue of `agy`, so naming `agy` keeps it — and the document still carries the filter."""
    db = _db(tmp_path)
    _two_backends(db)
    calls: list[str] = []

    def fake_catalog(db_path: Path, **_kwargs: Any) -> dict[str, Any]:
        calls.append("agy models")
        return {"backend": "agy", "status": "UNCHANGED"}

    monkeypatch.setattr("agi_maestro.model_catalog.sync_catalog", fake_catalog)
    monkeypatch.setattr("agi_maestro.model_catalog.routing_table_health", lambda *a, **k: {"status": "OK"})
    monkeypatch.setattr("agi_maestro.model_quota.read_quota", lambda *a, **k: {"Gemini Models": 80.0})
    monkeypatch.setattr("agi_maestro.model_probes.probe_models",
                        lambda db_path, **kwargs: {"results": [], "skipped": [], "parallel_lanes": 1})
    monkeypatch.setattr("agi_maestro.model_benchmarks.run_measurements",
                        lambda db_path, **kwargs: {"measured": {}, "deferred": [], "summary": {}})

    result = cli._models_sync(_sync_args(backends=["agy"], evidence=False, research_new=False), db_path=db)

    assert calls == ["agy models"]
    assert result["status"] == "UNCHANGED" and result["backends"] == ["agy"]


def test_the_shared_sync_document_hands_the_filter_to_the_command(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    seen: list[Any] = []

    def fake_sync(args: argparse.Namespace, *, db_path: Path, progress: Any = None) -> dict[str, Any]:
        seen.append(getattr(args, "backends", None))
        return {"status": "COMPLETED"}

    monkeypatch.setattr(cli, "_models_sync", fake_sync)

    model_ops.sync_document(db, probe=True, backends=["vibe", "ollama", "vibe"])

    # Canonical (sorted, deduplicated) order, so two runs of the same filter are the same document.
    assert seen == [["ollama", "vibe"]]


def test_the_shared_sync_document_refuses_an_unknown_backend(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with pytest.raises(ValueError, match="Unknown backend 'nope'"):
        model_ops.sync_document(db, probe=True, backends=["nope"])


@pytest.mark.parametrize("argv", [
    ["models", "setup", "--backend", "nope"],
    ["models", "sync", "--backend", "nope"],
])
def test_an_unknown_backend_name_is_a_usage_error(argv: list[str], tmp_path: Path,
                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == cli_exit.USAGE


@pytest.mark.parametrize("argv, expected", [
    (["models", "setup", "--backend", "vibe"], ["vibe"]),
    (["models", "sync", "--backend", "vibe", "--backend", "ollama"], ["vibe", "ollama"]),
    (["models", "sync"], None),
])
def test_the_parser_reads_the_repeatable_backend_option(argv: list[str], expected: list[str] | None) -> None:
    assert cli.build_parser().parse_args(argv).backends == expected


def test_the_setup_command_hands_its_filter_to_the_sync_it_runs(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """`models setup` is a sync with one advisor review and no exam (ADR 0024 §2): the rewrite must keep the filter the owner typed."""
    db = _db(tmp_path)
    seen: list[argparse.Namespace] = []

    def fake_sync(args: argparse.Namespace, *, db_path: Path, progress: Any = None) -> dict[str, Any]:
        seen.append(args)
        return {"status": "UNCHANGED", "table_health": {"status": "OK"}}

    monkeypatch.setattr(cli, "_models_sync", fake_sync)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "setup", "--backend", "vibe", "--json"])

    cli.main()

    assert seen[0].models_command == "sync"
    assert seen[0].backends == ["vibe"]
    assert (seen[0].probe, seen[0].measure, seen[0].evidence, seen[0].research_new) == (False,) * 4
    assert seen[0].review == "always" and seen[0].propose is True


# --- the Engine job --------------------------------------------------------------------------------------------------

def test_the_measurement_job_carries_the_filter_and_its_own_dedupe_key(tmp_path: Path) -> None:
    """A filtered run and an unfiltered run never dedupe into each other; two runs with the same filter do."""
    db = _db(tmp_path)
    home = tmp_path / "home"
    ensure = lambda *args, **kwargs: None  # noqa: E731 - no Engine is started

    unfiltered = em.enqueue_measurement_job(db, home, trigger="setup", ensure=ensure)
    filtered = em.enqueue_measurement_job(db, home, trigger="setup", backends=["vibe"], ensure=ensure)
    same = em.enqueue_measurement_job(db, home, trigger="gui", backends=["vibe"], ensure=ensure)
    again = em.enqueue_measurement_job(db, home, trigger="setup", ensure=ensure)
    reordered = em.enqueue_measurement_job(db, home, trigger="setup", backends=["ollama", "vibe"], ensure=ensure)
    canonical = em.enqueue_measurement_job(db, home, trigger="setup", backends=["vibe", "ollama"], ensure=ensure)

    assert filtered["job_id"] != unfiltered["job_id"]
    assert same["job_id"] == filtered["job_id"] and same["deduplicated"] is True
    assert again["job_id"] == unfiltered["job_id"] and again["deduplicated"] is True
    assert canonical["job_id"] == reordered["job_id"] and canonical["deduplicated"] is True
    assert filtered["backends"] == ["vibe"]
    row = jobs.get_job(db, filtered["job_id"])
    assert json.loads(row["payload_json"]) == {"trigger": "setup", "backends": ["vibe"]}
    assert row["dedupe_key"] == "models:measure:vibe"
    unfiltered_row = jobs.get_job(db, unfiltered["job_id"])
    # A run of every backend takes no argument: its payload is the one it always had.
    assert json.loads(unfiltered_row["payload_json"]) == {"trigger": "setup"}
    assert unfiltered_row["dedupe_key"] == "models:measure"


def _context(db: Path, home: Path, payload: dict[str, Any]) -> kinds.JobContext:
    """The context the Engine's child builds, without a child: the handler runs in this process."""
    job = jobs.enqueue(db, em.MODEL_MEASURE_KIND, payload=payload)
    return kinds.JobContext(job=job, db_path=db, app_home=home, set_step=lambda step: None)


def test_the_measurement_handler_runs_the_filtered_plan_and_reports_it(tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    seen: list[Any] = []

    def fake_setup(*, db_path: Path, progress: Any = None, backends: Any = None) -> dict[str, Any]:
        seen.append(backends)
        return {"status": "COMPLETED", "table_health": {"status": "OK"},
                "measurements": {"measured": {"vibe:glm-5-3": {}}, "deferred": [], "summary": {}},
                "proposal": {"status": "CREATED"}}

    monkeypatch.setattr(cli, "run_models_setup", fake_setup)
    monkeypatch.setattr(em, "_usable_models", lambda db_path: ["vibe:glm-5-3"])
    monkeypatch.setattr(cli, "DB_PATH", db)

    unfiltered = em.model_measure_handler(_context(db, tmp_path, {"trigger": "setup"}))
    filtered = em.model_measure_handler(_context(db, tmp_path, {"trigger": "gui", "backends": ["vibe"]}))

    assert filtered.outcome == "succeeded" and unfiltered.outcome == "succeeded"
    assert seen == [None, ("vibe",)]
    assert unfiltered.result["backends"] is None
    assert filtered.result["backends"] == ["vibe"]
    # The newest job is the filtered one: its payload is what `models progress` reports.
    block = ml.setup_progress(db, tmp_path)
    assert block["backends"] == ["vibe"]
    assert "Backends: vibe" in ml.format_setup_progress(block)


def test_the_progress_block_reports_the_filter_of_the_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, em.MODEL_MEASURE_KIND, payload={"trigger": "setup", "backends": ["vibe", "ollama"]},
                       dedupe_key="models:measure:ollama+vibe")

    block = ml.setup_progress(db, tmp_path)

    assert block["job_id"] == job["job_id"]
    assert block["backends"] == ["vibe", "ollama"]
    text = ml.format_setup_progress(block)
    assert "Backends: vibe, ollama" in text
    assert "Log:" in text


def test_the_progress_block_of_an_unfiltered_job_names_no_backend(tmp_path: Path) -> None:
    db = _db(tmp_path)
    jobs.enqueue(db, em.MODEL_MEASURE_KIND, payload={"trigger": "setup", "backends": []})

    block = ml.setup_progress(db, tmp_path)

    assert block["backends"] is None
    assert "Backends:" not in ml.format_setup_progress(block)


def test_the_measurement_handler_refuses_a_payload_naming_an_unknown_backend(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "run_models_setup", _refuse("a measurement with an unknown backend"))

    result = em.model_measure_handler(_context(db, tmp_path, {"trigger": "setup", "backends": ["nope"]}))

    assert result.outcome == "failed"
    assert "Unknown backend 'nope'" in str(result.error)


# --- the filter itself ----------------------------------------------------------------------------------------------

def test_the_filter_is_canonical_lower_cased_and_deduplicated() -> None:
    assert reg.normalize_backends([" Vibe ", "vibe", "OLLAMA"]) == ("ollama", "vibe")
    assert reg.normalize_backends("vibe") == ("vibe",)
    assert reg.normalize_backends(None) is None and reg.normalize_backends([]) is None
    assert reg.normalize_backends(["", "  "]) is None


def test_an_unknown_backend_in_the_filter_is_a_value_error() -> None:
    with pytest.raises(ValueError, match="Unknown backend 'gemini'"):
        reg.normalize_backends(["vibe", "gemini"])


def test_every_known_backend_is_accepted() -> None:
    assert reg.normalize_backends(list(reg.KNOWN_BACKENDS)) == tuple(sorted(reg.KNOWN_BACKENDS))
