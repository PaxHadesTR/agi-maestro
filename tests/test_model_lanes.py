"""Parallel model lanes, the pre-spend estimate, the progress lines and the background `models setup`.

Nothing here starts an agent CLI: every backend is a fake, and the lanes prove they overlap with a barrier instead
of a long sleep.
"""

from __future__ import annotations

import builtins
import json
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import advisor, cli, discovery  # noqa: E402
from agi_maestro import model_benchmarks as mb  # noqa: E402
from agi_maestro import model_catalog as cat  # noqa: E402
from agi_maestro import model_lanes as ml  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro.advisor import AdvisorCandidate  # noqa: E402
from agi_maestro.advisor_settings import AdvisorSettings  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    InstructionsMode,
    McpAttach,
    ModelInfo,
    QuotaReading,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from test_model_probes import FakeBackend, _perfect_answer, _snapshot  # noqa: E402


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    return path


@pytest.fixture(autouse=True)
def _json_state() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def _listing(*models: str) -> str:
    return "".join(f"{model}\t{model}\n" for model in models)


def _probe_row(slug: str, *, backend: str = "agy", status: str = "PASSED",
               metrics: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": backend, "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": status, "score": 1.0,
        "metrics_json": json.dumps(metrics if metrics is not None else {
            "suite_sha256": mp.suite_sha256(), "latency_seconds": 20.0, "total_tokens": 1000, "score": 1.0}),
        "conversation_id": None, "attestation_status": "RUNTIME_ATTESTED", "error": None,
        "started_at": "t", "finished_at": "t",
    }


def _probe(db: Path, slug: str, *, backend: str = "agy") -> None:
    mp._store(db, _probe_row(slug, backend=backend))


def _probe_ref(db: Path, ref: str) -> None:
    backend, slug = ref.split(":", 1)
    mp._store(db, _probe_row(slug, backend=backend))


def _activate_table(db: Path, assignments: dict[str, str]) -> None:
    from agi_maestro.model_registry import current_host_app

    with connect(db) as conn:
        conn.execute("""INSERT INTO routing_table_versions(version_id, host, status, assignments_json, created_at,
                        decided_at, decided_by) VALUES('RT-lanes', ?, 'ACTIVE', ?, 't', 't', 'tester')""",
                     (current_host_app(), json.dumps(assignments)))
        conn.commit()


class _LaneBackend:
    """A backend that answers honestly for its own models and proves the lanes overlap.

    The first dispatch of each lane waits on a barrier of two parties: two lanes that run one after the other can
    never pass it, so the test fails instead of measuring a sum of times.
    """

    def __init__(self, name: str, barrier: threading.Barrier, family: str) -> None:
        self.name = name
        self.barrier = barrier
        self.family = family
        self.requests: list[DispatchRequest] = []
        self._first = True
        self._lock = threading.Lock()

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        with self._lock:
            first, self._first = self._first, False
        self.requests.append(request)
        if first:
            self.barrier.wait(timeout=5.0)
        return DispatchResult(
            status=DispatchStatus.OK,
            requested_model=request.model_ref,
            observed_model=request.model_ref,
            observed_line=request.model_ref,
            observed_family=self.family,
            structured_output=_perfect_answer(),
            attestation=AttestationLevel.CLI_STREAM,
            input_tokens=100,
            output_tokens=50,
        )


# --- a model line is probed once before its other efforts --------------------------------------------

def test_probe_candidates_put_each_lines_representative_first(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing(
        "claude-opus-5-5-low", "claude-opus-5-5-medium", "claude-opus-5-5-high",
        "claude-sonnet-5-5-low", "claude-sonnet-5-5-medium", "claude-sonnet-5-5-high"))
    sel = mp.probe_candidates(db)
    # The catalogue is alphabetical, so each line's group is high, low, medium: medium is the representative.
    assert sel["candidates"] == [
        "claude-opus-5-5-medium", "claude-opus-5-5-high", "claude-opus-5-5-low",
        "claude-sonnet-5-5-medium", "claude-sonnet-5-5-high", "claude-sonnet-5-5-low",
    ]


def test_a_line_without_medium_starts_with_the_first_effort_of_the_order(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-low", "gemini-4-neon-xhigh", "gemini-4-neon-high"))
    assert mp.probe_candidates(db)["candidates"] == [
        "gemini-4-neon-high", "gemini-4-neon-low", "gemini-4-neon-xhigh"]


def test_a_substituted_representative_is_inherited_without_a_dispatch(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing(
        "claude-opus-5-5-low", "claude-opus-5-5-medium", "claude-opus-5-5-high"))
    backend = FakeBackend({"structured": _perfect_answer(), "observed_line": "claude-sonnet-5-5-medium"},
                          family="claude")
    out = mp.probe_models(db, backend=backend)
    assert [r["model_slug"] for r in out["results"]] == [
        "claude-opus-5-5-medium", "claude-opus-5-5-high", "claude-opus-5-5-low"]
    assert len(backend.requests) == 1  # only the representative was dispatched
    assert out["results"][0]["status"] == "ATTESTATION_FAILED"
    for row in out["results"][1:]:
        assert row["status"] == "ATTESTATION_FAILED"
        assert row["error"].startswith("LINE_FAILED claude-opus-5-5-medium: ")
        assert row["metrics"] == {"inherited_from": "claude-opus-5-5-medium"}
    stored = mp.latest_probe(db, "claude-opus-5-5-low")
    assert stored["status"] == "ATTESTATION_FAILED" and "LINE_FAILED" in stored["error"]
    assert json.loads(stored["metrics_json"]) == {"inherited_from": "claude-opus-5-5-medium"}
    # The inherited row is the newest probe of the effort, so it is not offered again.
    assert {"model": "claude-opus-5-5-low", "reason": "ALREADY_PROBED"} in mp.probe_candidates(db)["skipped"]


def test_a_low_score_representative_is_not_inherited(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing("claude-opus-5-5-low", "claude-opus-5-5-medium"))
    backend = FakeBackend({"structured": {"findings": []}}, family="claude")  # schema-valid, recall 0 -> FAILED
    out = mp.probe_models(db, backend=backend)
    assert [r["model_slug"] for r in out["results"]] == ["claude-opus-5-5-medium"]
    assert out["results"][0]["status"] == "FAILED"
    assert {"model": "claude-opus-5-5-low", "reason": "LINE_REPRESENTATIVE_FAILED"} in out["skipped"]
    assert mp.latest_probe(db, "claude-opus-5-5-low") is None


def test_a_passed_representative_lets_the_other_efforts_be_probed(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing(
        "claude-opus-5-5-low", "claude-opus-5-5-medium", "claude-opus-5-5-high"))
    backend = FakeBackend({"structured": _perfect_answer()}, family="claude")
    out = mp.probe_models(db, backend=backend)
    assert [r["model_slug"] for r in out["results"]] == [
        "claude-opus-5-5-medium", "claude-opus-5-5-high", "claude-opus-5-5-low"]
    assert [r["status"] for r in out["results"]] == ["PASSED", "PASSED", "PASSED"]
    assert len(backend.requests) == 3


# --- a model line is gated once per run --------------------------------------------------------------

def test_measurement_plan_measures_one_effort_per_line(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-low", "gemini-4-neon-medium", "gemini-4-neon-high"))
    for model in ("gemini-4-neon-low", "gemini-4-neon-medium", "gemini-4-neon-high"):
        _probe(db, model)
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert [t["model"] for t in plan["todo"]] == ["gemini-4-neon-high"]
    assert {"model": "gemini-4-neon-medium", "reason": "LINE_REPRESENTATIVE_FIRST"} in plan["deferred"]
    assert {"model": "gemini-4-neon-low", "reason": "LINE_REPRESENTATIVE_FIRST"} in plan["deferred"]


def test_a_table_effort_keeps_its_priority(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-low", "gemini-4-neon-medium", "gemini-4-neon-high"))
    for model in ("gemini-4-neon-low", "gemini-4-neon-medium", "gemini-4-neon-high"):
        _probe(db, model)
    # A valid table needs every tier, and the critical tiers a candidate on another line than STANDARD.
    _activate_table(db, {"ENTRY": "agy:gemini-4-neon-medium", "STANDARD": "agy:gemini-4-neon-high",
                         "CRITICAL": "agy:gemini-4-hydrogen-medium",
                         "CATASTROPHIC": "agy:gemini-4-hydrogen-high"})
    plan = mb.measurement_plan(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert [t["model"] for t in plan["todo"]] == ["gemini-4-neon-high", "gemini-4-neon-medium"]
    assert {"model": "gemini-4-neon-low", "reason": "LINE_REPRESENTATIVE_FIRST"} in plan["deferred"]


def test_a_line_level_gate_failure_defers_the_other_efforts(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-low", "gemini-4-neon-medium", "gemini-4-neon-high"))
    for model in ("gemini-4-neon-low", "gemini-4-neon-medium", "gemini-4-neon-high"):
        _probe(db, model)

    def substituted(db_path: Path, slug: str, **kwargs: Any) -> list[dict[str, Any]]:
        return [{"status": "ATTESTATION_FAILED", "error": "ATTESTATION_FAILED: MODEL_SUBSTITUTED: another line"},
                {"status": "ATTESTATION_FAILED", "error": "ATTESTATION_FAILED: MODEL_SUBSTITUTED: another line"}]

    monkeypatch.setattr(mb, "measure_model", substituted)
    out = mb.run_measurements(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert list(out["measured"]) == ["gemini-4-neon-high"]
    assert {"model": "gemini-4-neon-medium", "reason": "LINE_FAILED"} in out["deferred"]
    assert {"model": "gemini-4-neon-low", "reason": "LINE_FAILED"} in out["deferred"]


def test_a_quality_gate_failure_keeps_the_other_efforts_waiting(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-low", "gemini-4-neon-medium", "gemini-4-neon-high"))
    for model in ("gemini-4-neon-low", "gemini-4-neon-medium", "gemini-4-neon-high"):
        _probe(db, model)

    def weak(db_path: Path, slug: str, **kwargs: Any) -> list[dict[str, Any]]:
        return [{"status": "OK", "error": None}, {"status": "INVALID_OUTPUT", "error": None}]

    monkeypatch.setattr(mb, "measure_model", weak)
    out = mb.run_measurements(db, quota={"Gemini Models": 80.0}, max_models=10)
    assert {"model": "gemini-4-neon-medium", "reason": "LINE_REPRESENTATIVE_FIRST"} in out["deferred"]
    assert not [d for d in out["deferred"] if d["reason"] == "LINE_FAILED"]


# --- backends are measured at the same time ----------------------------------------------------------

def test_two_backend_lanes_probe_at_the_same_time(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        ModelInfo(ref="codex:gpt-5-3", provider_model_id="gpt-5.3", family="gpt", line="gpt-5-3"),
        eligibility=[EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None),
                     EligibilityRow(ref="codex:gpt-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))
    barrier = threading.Barrier(2)
    backends = {"vibe": _LaneBackend("vibe", barrier, "glm"), "codex": _LaneBackend("codex", barrier, "gpt")}
    monkeypatch.setattr(mp.registry, "backend_by_name", lambda name: backends.get(name))

    out = mp.probe_models(db)

    assert out["parallel_lanes"] == 2
    assert [r["backend"] for r in out["results"]] == ["vibe", "codex"]
    assert [r["status"] for r in out["results"]] == ["PASSED", "PASSED"]
    assert all(backend.requests for backend in backends.values())


def test_two_backend_lanes_gate_at_the_same_time(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3",
                  quota_pool="Vibe"),
        ModelInfo(ref="codex:gpt-5-3", provider_model_id="gpt-5.3", family="gpt", line="gpt-5-3",
                  quota_pool="Codex"),
        eligibility=[EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None),
                     EligibilityRow(ref="codex:gpt-5-3", state=Eligibility.ACTIVE, reason=None)],
        quota=[("vibe", QuotaReading(pool="Vibe", percent_left=80.0)),
               ("codex", QuotaReading(pool="Codex", percent_left=80.0))],
    ))
    for ref in ("vibe:glm-5-3", "codex:gpt-5-3"):
        _probe_ref(db, ref)
    barrier = threading.Barrier(2)
    backends = {"vibe": _LaneBackend("vibe", barrier, "glm"), "codex": _LaneBackend("codex", barrier, "gpt")}
    monkeypatch.setattr(mb.registry, "backend_by_name", lambda name: backends.get(name))

    out = mb.run_measurements(db, quota={"Gemini Models": 80.0}, max_models=10)

    assert out["parallel_lanes"] == 2
    assert sorted(out["measured"]) == ["codex:gpt-5-3", "vibe:glm-5-3"]
    assert all(backend.requests for backend in backends.values())


def test_every_store_opens_its_own_connection_with_a_busy_timeout(db: Path) -> None:
    """The lanes write from several threads: each `_store` opens its own connection, in WAL mode, with a busy
    timeout, so a concurrent write waits instead of failing."""
    with connect(db) as conn:
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 30000
        assert str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal"


def test_concurrent_stores_of_two_backends_share_one_database(db: Path) -> None:
    def write(backend: str) -> None:
        for index in range(10):
            mp._store(db, _probe_row(f"{backend}-{index}", backend=backend))

    threads = [threading.Thread(target=write, args=(backend,)) for backend in ("agy", "vibe")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not [thread for thread in threads if thread.is_alive()]
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM model_probe_runs").fetchone()[0] == 20


# --- the estimate ------------------------------------------------------------------------------------

def test_estimate_uses_the_default_call_time_without_past_runs() -> None:
    estimate = ml.estimate_work({"agy": 2, "vibe": 1}, {"agy": 4}, latencies={})
    assert estimate["lanes"] == 2
    assert estimate["spends_quota"] is True
    assert estimate["backends"]["agy"] == {"probes": 2, "gate_calls": 4, "probe_seconds": 60.0,
                                           "gate_seconds": 60.0, "expected_seconds": 360.0}
    assert estimate["backends"]["vibe"]["expected_seconds"] == 60.0
    assert estimate["expected_seconds"] == 210.0  # (360 + 60) / 2 lanes
    assert estimate["expected_minutes"] == 3.5


def test_estimate_reads_the_median_latency_of_this_database(db: Path) -> None:
    for latency in (10.0, 20.0, 60.0):
        mp._store(db, _probe_row(f"gemini-4-neon-{latency}", metrics={"latency_seconds": latency}))
    bench = mb.load_bench()
    for latency in (100.0, 300.0):
        mb._store(db, {"run_id": f"B-{uuid.uuid4().hex}", "backend": "agy", "model_slug": "gemini-4-neon-high",
                       "bench_version": mb.BENCH_VERSION,
                       "bench_sha256": mb.suite_fingerprint(bench, "ledger", "find"), "suite": "find:ledger",
                       "rep": 1, "status": "OK", "score": 1.0, "metrics_json": "{}", "total_tokens": 10,
                       "latency_seconds": latency, "conversation_id": None, "error": None,
                       "started_at": "t", "finished_at": "t"})
    latencies = ml.past_latencies(db)
    assert latencies["agy"]["probe"] == 20.0
    assert latencies["agy"]["gate"] == 200.0
    estimate = ml.estimate_work({"agy": 1}, {"agy": 2}, latencies)
    assert estimate["expected_seconds"] == 420.0  # 20 + 2 * 200
    assert estimate["expected_minutes"] == 7.0


def test_estimate_for_run_counts_probes_and_gate_calls_per_backend(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-high", "gemini-4-neon-medium"))
    estimate = ml.estimate_for_run(db, probe_max=12, measure_max=12, quota={"Gemini Models": 80.0})
    assert estimate["backends"]["agy"]["probes"] == 2
    # Both efforts are one line, and a run gates one effort per line: one model, two gate suites.
    assert estimate["backends"]["agy"]["gate_calls"] == 2
    assert estimate["lanes"] == 1
    assert estimate["expected_minutes"] == 4.0  # (2 + 2) calls * 60 s


def test_estimate_for_run_falls_back_to_the_discovery_snapshot(db: Path) -> None:
    # An agy model is offered by the discovery snapshot but not by a catalogue snapshot, so the probe selection is
    # empty before the first sync: the snapshot's models stand in for the probes.
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:gemini-4-neon-high", provider_model_id="gemini-4-neon-high", family="gemini",
                  line="gemini-4-neon"),
        eligibility=[EligibilityRow(ref="agy:gemini-4-neon-high", state=Eligibility.ACTIVE, reason=None)],
    ))
    assert mp.probe_candidates(db)["candidates"] == []
    estimate = ml.estimate_for_run(db, probe_max=12, measure_max=12, quota=None)
    assert estimate["backends"]["agy"]["probes"] == 1
    assert estimate["backends"]["agy"]["gate_calls"] == 2


def test_estimate_for_run_shares_the_probe_cap_across_backends(db: Path) -> None:
    """The estimate counts the probes the run will really make: the cap is shared, so a backend whose catalogue
    fills it does not hide the other backends' probes (the run and the estimate use the same selection)."""
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-high", "gemini-4-neon-medium", "gemini-4-neon-low"))
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[
            EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=EligibilityReason.UNMEASURED)
            for ref in ("agy:gemini-4-neon-high", "agy:gemini-4-neon-medium", "agy:gemini-4-neon-low")
        ] + [EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))

    estimate = ml.estimate_for_run(db, probe_max=2, measure_max=0, quota=None)

    assert estimate["backends"]["agy"]["probes"] == 1
    assert estimate["backends"]["vibe"]["probes"] == 1
    assert estimate["lanes"] == 2


def test_the_estimate_is_printed_before_the_work_and_kept_in_the_json(db: Path,
                                                                     monkeypatch: pytest.MonkeyPatch,
                                                                     capsys: pytest.CaptureFixture[str]) -> None:
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-high"))
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", db.parent.parent)
    monkeypatch.setattr(cli, "JSONL_PATH", db.parent.parent / "logs" / "audit-events.jsonl")
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "sync", "--probe", "--measure"])
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr("agi_maestro.model_catalog.sync_catalog", lambda *args, **kwargs: {"status": "OK"})
    monkeypatch.setattr("agi_maestro.model_catalog.routing_table_health", lambda *args, **kwargs: {"status": "OK"})
    monkeypatch.setattr("agi_maestro.model_quota.read_quota", lambda *args, **kwargs: {"Gemini Models": 80.0})
    monkeypatch.setattr("agi_maestro.model_probes.probe_models",
                        lambda *args, **kwargs: {"results": [], "skipped": [], "parallel_lanes": 1})
    monkeypatch.setattr("agi_maestro.model_notices.notices_from_sync", lambda *args, **kwargs: [])

    cli.main()

    captured = capsys.readouterr()
    assert "Model measurement estimate (this spends model quota):" in captured.err
    assert "agy: 1 probe(s), 2 gate call(s)" in captured.err
    payload = json.loads(captured.out)
    assert payload["estimate"]["backends"]["agy"]["probes"] == 1
    assert payload["estimate"]["backends"]["agy"]["gate_calls"] == 2


# --- the progress lines ------------------------------------------------------------------------------

def test_progress_lines_report_every_probe_and_the_skipped_efforts(db: Path) -> None:
    cat.sync_catalog(db, listing=_listing(
        "claude-opus-5-5-low", "claude-opus-5-5-medium", "claude-opus-5-5-high"))
    lines: list[str] = []
    backend = FakeBackend({"structured": _perfect_answer(), "observed_line": "claude-sonnet-5-5-medium"},
                          family="claude")
    mp.probe_models(db, backend=backend, progress=lines.append)
    assert lines[0] == "[agy 1/3] claude-opus-5-5-medium probe ..."
    assert lines[1].startswith("[agy 1/3] claude-opus-5-5-medium probe MODEL_SUBSTITUTED (")
    assert lines[1].endswith("s)")
    assert lines[2] == "[agy] claude-opus-5-5-high, -low skipped: LINE_FAILED"


def test_progress_lines_report_every_gate_call(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cat.sync_catalog(db, listing=_listing("gemini-4-neon-high"))
    _probe(db, "gemini-4-neon-high")

    def fake_measure(db_path: Path, slug: str, *, reps: int = 1, timeout_seconds: int = 0,
                     suites: set[str] | None = None, backend: Any = None,
                     progress: Any = None) -> list[dict[str, Any]]:
        for suite in sorted(suites or ()):
            progress(f"{slug} {suite} ...")
            progress(f"{slug} {suite} OK (1s)")
        return [{"status": "OK", "error": None}, {"status": "OK", "error": None}]

    monkeypatch.setattr(mb, "measure_model", fake_measure)
    lines: list[str] = []
    out = mb.run_measurements(db, quota={"Gemini Models": 80.0}, max_models=10, progress=lines.append)
    assert lines == [
        "[agy 1/1] gemini-4-neon-high find:ledger ...",
        "[agy 1/1] gemini-4-neon-high find:ledger OK (1s)",
        "[agy 1/1] gemini-4-neon-high verify:vault ...",
        "[agy 1/1] gemini-4-neon-high verify:vault OK (1s)",
    ]
    assert out["measured"]["gemini-4-neon-high"] == {"reason": "NEW_OR_INCOMPLETE", "runs": 2, "errors": 0}


# --- `setup` does not wait for the measurement -------------------------------------------------------

def _candidate() -> AdvisorCandidate:
    return AdvisorCandidate(backend="claude", models=("claude:opus",), logged_in=True, quota=(),
                            mcp_attach=McpAttach.FLAG, instructions=InstructionsMode.INITIAL_PROMPT)


def _setup_seams(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Everything `setup` touches, except the Engine: discovery, the questions and the config write."""
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", tmp_path / "database" / "auditor.db")
    monkeypatch.setattr(cli, "_require_interactive_terminal", lambda verb: None)
    # `setup` reads `[advisor]` to keep an advisor that is already set; this config file holds none.
    monkeypatch.setattr(cli, "advisor_settings", lambda: AdvisorSettings())
    # Step 5 of `setup` probes the local model read-only and asks nothing (ADR 0016 §4): no runtime is reached here.
    monkeypatch.setattr("agi_maestro.local_models.local_provider",
                        lambda *args, **kwargs: (None, "no local model"))
    # The wizard's questions, in order: the advisor (Enter takes the recommendation), its model and the login entry.
    # `setup` builds the table and starts the Engine by itself (ADR 0026 §4).
    script = ["", "1", "n"]
    asked = [0]

    def answer(prompt: str = "") -> str:
        # The script repeats, so a test can run `setup` twice (a step that is already done says so).
        value = script[asked[0] % len(script)]
        asked[0] += 1
        return value

    monkeypatch.setattr(builtins, "input", answer)
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: _snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends", lambda *args, **kwargs: [])
    monkeypatch.setattr(advisor, "advisor_candidates", lambda snapshot, supports=None: [_candidate()])


def test_setup_builds_the_table_after_the_advisor_is_written(tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    _setup_seams(monkeypatch, tmp_path)
    initialize(cli.DB_PATH)
    written: list[AdvisorSettings] = []
    monkeypatch.setattr(cli, "write_advisor_table",
                        lambda settings: written.append(settings) or tmp_path / "config" / "config.toml")
    ensured: list[dict[str, Any]] = []

    def fake_ensure(home: Path, **kwargs: Any) -> dict[str, Any]:
        # The advisor orders the table (ADR 0024 §2): its choice must be on disk before the job can start.
        assert [settings.backend for settings in written] == ["claude"]
        ensured.append({"home": home, **kwargs})
        return {"pid": 4242, "started": True}

    cli.setup_command(ensure=fake_ensure)

    from agi_maestro.engine import jobs

    found = jobs.list_jobs(cli.DB_PATH, kind="model_measure")
    assert len(found) == 1 and found[0]["state"] == jobs.QUEUED
    assert found[0]["dedupe_key"] == "models:measure"
    assert ensured and ensured[0]["home"] == tmp_path and ensured[0]["db_path"] == cli.DB_PATH
    assert [settings.backend for settings in written] == ["claude"]
    assert [settings.model for settings in written] == ["opus"]


def _measure_job(home: Path, *, state: str = "RUNNING", log: str | None = None) -> str:
    """A `model_measure` job in ``home``'s database, with its log written when ``log`` is given."""
    from agi_maestro import paths
    from agi_maestro.engine import jobs

    db = home / "database" / "auditor.db"
    initialize(db)
    job = jobs.enqueue(db, "model_measure", payload={"trigger": "setup"})
    job_id = str(job["job_id"])
    if state != jobs.QUEUED:
        claimed = jobs.claim(db, "owner-1", lease_seconds=600)
        assert claimed is not None and claimed["job_id"] == job_id
        if state == jobs.SUCCEEDED:
            jobs.complete(db, job_id, {"status": "COMPLETED"}, expected_attempt=claimed["attempts"])
    if log is not None:
        target = paths.engine_logs_dir(home) / f"job-{job_id}.log"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(log, encoding="utf-8")
    return job_id


def test_models_progress_reports_a_running_setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    job_id = _measure_job(tmp_path, log="[agy 1/2] claude-opus-5-5-medium probe ...\n"
                                        "[agy 1/2] claude-opus-5-5-medium probe MODEL_SUBSTITUTED (22s)\n")

    block = ml.setup_progress(tmp_path / "database" / "auditor.db", tmp_path)
    assert block["running"] is True and block["job_id"] == job_id
    assert block["log_path"].endswith(f"job-{job_id}.log")
    assert block["last_lines"][-1] == "[agy 1/2] claude-opus-5-5-medium probe MODEL_SUBSTITUTED (22s)"

    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", tmp_path / "database" / "auditor.db")
    monkeypatch.setattr(sys, "argv", ["cli.py", "models", "progress", "--json"])
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    cli.main()
    payload = json.loads(capsys.readouterr().out)
    assert payload["running"] is True and payload["job_id"] == job_id


def test_models_progress_reports_a_finished_setup(tmp_path: Path) -> None:
    job_id = _measure_job(tmp_path, state="SUCCEEDED", log="[agy 1/1] gemini-4-neon-high probe PASSED (12s)\n")

    block = ml.setup_progress(tmp_path / "database" / "auditor.db", tmp_path)
    assert block["running"] is False and block["job_id"] == job_id
    assert block["state"] == "SUCCEEDED"
    assert block["last_lines"] == ["[agy 1/1] gemini-4-neon-high probe PASSED (12s)"]
    assert "not running" in ml.format_setup_progress(block)


def test_models_progress_without_a_measurement(tmp_path: Path) -> None:
    db = tmp_path / "database" / "auditor.db"
    initialize(db)

    block = ml.setup_progress(db, tmp_path)

    assert block["running"] is False and block["job_id"] is None and block["log_path"] is None
    assert "not running" in ml.format_setup_progress(block)


def test_status_json_includes_the_setup_block(tmp_path: Path) -> None:
    home = tmp_path / "home"
    job_id = _measure_job(home, log="[agy 1/1] gemini-4-neon-high probe ...\n")

    status = AuditorMCPDispatcher(db_path=home / "database" / "auditor.db",
                                  app_home=home).call_tool("agimaestro_get_status", {})

    assert status["models"]["setup"]["running"] is True
    assert status["models"]["setup"]["job_id"] == job_id
    assert status["models"]["setup"]["last_lines"] == ["[agy 1/1] gemini-4-neon-high probe ..."]


def test_a_line_key_includes_the_backend() -> None:
    from agi_maestro.model_lanes import group_by_line, model_line_of

    # agy's Claude line and the claude backend's line are different lines: a substituted model on agy says nothing
    # about the claude backend.
    assert model_line_of("agy:claude-opus-5-5-medium") != model_line_of("claude:claude-opus-5-5-medium")
    assert model_line_of("claude-opus-5-5-high") == model_line_of("agy:claude-opus-5-5-low")  # bare slug = agy
    groups = dict(group_by_line(["agy:claude-opus-5-5-high", "claude:claude-opus-5-5-high",
                                 "agy:claude-opus-5-5-low"]))
    assert len(groups) == 2
