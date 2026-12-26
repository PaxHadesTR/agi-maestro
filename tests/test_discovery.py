"""ADR 0011 §5: discovery collects what every CLI offers, never raises, and keeps the newest 20 snapshots.

Every backend here is a fake: no test starts a real CLI, and the host probes are injected or monkeypatched.
"""

from __future__ import annotations

import json
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import discovery, osplatform, paths
from agi_maestro.backends.base import (
    AttestationLevel,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    DispatchResult,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
    WriteMode,
    canonical_line,
)
from agi_maestro.advisor_settings import AdvisorConfigError
from agi_maestro.db import connect, initialize
from agi_maestro.eligibility import PolicyError


class FakeBackend(Backend):
    """A backend whose whole answer is decided by the test."""

    def __init__(self, name: str, *, installed: bool = True, models: tuple[ModelInfo, ...] = (),
                 quota: tuple[QuotaReading, ...] = (), raises: Exception | None = None,
                 sleep_seconds: float = 0.0, write_mode: WriteMode = WriteMode.NONE) -> None:
        self.name = name
        self._installed = installed
        self._models = list(models)
        self._quota = list(quota)
        self._raises = raises
        self._sleep_seconds = sleep_seconds
        self._write_mode = write_mode

    @property
    def capabilities(self) -> Capabilities:
        return Capabilities(read_only_mode=True, native_schema_output=False, read_only_search=True,
                            attestation=AttestationLevel.CLI_STREAM, write_mode=self._write_mode)

    def discover(self) -> Discovery:
        if self._sleep_seconds:
            time.sleep(self._sleep_seconds)
        if self._raises is not None:
            raise self._raises
        return Discovery(backend=self.name, installed=self._installed, executable=Path("/usr/bin") / self.name,
                         version="1.0.0", logged_in=None, plan=None, notes=("fake",))

    def list_models(self) -> list[ModelInfo]:
        return list(self._models)

    def read_quota(self) -> list[QuotaReading]:
        return list(self._quota)

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        raise NotImplementedError


def _model(ref: str, family: str) -> ModelInfo:
    _, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=canonical_line(slug))


def _probe_row(db: Path, probe_run_id: str, backend: str, slug: str, status: str) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO model_probe_runs(probe_run_id, backend, model_slug, suite_version, status, started_at,
                   finished_at) VALUES(?, ?, ?, 'probe_repo_v1', ?, 't', 't')""",
            (probe_run_id, backend, slug, status),
        )
        conn.commit()


def _snapshot(taken_at: str = "2026-11-27T12:00:00.000000Z", *, redirected: str | None = None) -> discovery.Snapshot:
    host = discovery.HostFacts(os="windows", cpu_count=16, memory_bytes=64 * 1024 ** 3,
                               gpus=[{"name": "NVIDIA GeForce RTX 4090", "memory_mb": 24564}],
                               data_dir="C:/Users/x/AppData/Local/agi-maestro",
                               data_dir_redirected_to=redirected)
    agy = Discovery(backend="agy", installed=True, executable=Path("C:/bin/agy.exe"), version="1.2.3",
                    logged_in=True, plan="pro", features=("image_generation",), notes=("agy note",))
    codex = Discovery(backend="codex", installed=False, notes=("codex executable not found",))
    models = [ModelInfo(ref="agy:gemini-4-neon-high", provider_model_id="gemini-4-neon-high", family="gemini",
                        line="gemini-4-neon", effort="high", context_tokens=1000000,
                        price_usd_per_mtok_in=1.25, price_usd_per_mtok_out=5.0, quota_pool="Gemini Models")]
    quota = [("agy", QuotaReading(pool="Gemini Models", percent_left=80.0, resets_at="2026-11-28T00:00:00Z",
                                  source="agy /usage")),
             ("codex", QuotaReading.unknown("codex", source="codex session log"))]
    eligibility = [
        EligibilityRow(ref="agy:gemini-4-neon-high", state=Eligibility.ACTIVE, reason=None, detail=""),
        EligibilityRow(ref="codex:*", state=Eligibility.EXCLUDED, reason=EligibilityReason.NOT_INSTALLED,
                       detail="CLI not found"),
    ]
    capabilities = {"agy": Capabilities(read_only_mode=True, native_schema_output=True, read_only_search=True,
                                        attestation=AttestationLevel.RUNTIME_ATTESTED, session_resume=True,
                                        web_access=True, reports_cost=False)}
    return discovery.Snapshot(taken_at=taken_at, host=host, discoveries=[agy, codex], models=models, quota=quota,
                              eligibility=eligibility, capabilities=capabilities)


# --- collect --------------------------------------------------------------------------------------------------------

def test_collect_reports_a_failure_and_a_timeout_without_raising(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    normal = FakeBackend("agy", models=(_model("agy:gemini-4-neon-high", "gemini"),),
                         quota=(QuotaReading("Gemini Models", 80.0, source="fake"),))
    missing = FakeBackend("codex", installed=False)
    broken = FakeBackend("vibe", raises=RuntimeError("boom"))
    slow = FakeBackend("ollama", sleep_seconds=1.5)  # sleeps past the tiny timeout
    snapshot = discovery.collect([normal, missing, broken, slow], db_path=None, config={}, timeout_seconds=0.5)
    by_backend = {item.backend: item for item in snapshot.discoveries}
    assert by_backend["agy"].installed is True
    assert by_backend["codex"].installed is False and by_backend["codex"].notes == ("fake",)
    assert by_backend["vibe"].installed is False
    assert by_backend["vibe"].notes == ("discovery failed: RuntimeError",)
    assert by_backend["ollama"].installed is False
    assert by_backend["ollama"].notes == ("timed out after 0.5 s",)
    assert [model.ref for model in snapshot.models] == ["agy:gemini-4-neon-high"]
    assert snapshot.quota == [("agy", QuotaReading("Gemini Models", 80.0, source="fake"))]
    assert snapshot.capabilities["agy"].attestation is AttestationLevel.CLI_STREAM
    assert "ollama" not in snapshot.capabilities  # a backend that never answered reports nothing
    assert snapshot.taken_at.endswith("Z")


def test_collect_marks_every_installed_model_active_and_the_policy_still_narrows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No exam decides a row (ADR 0024 §4): both models are ACTIVE, measured or not, and the policy still wins."""
    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    _probe_row(db, "P1", "agy", "gemini-4-neon-high", "PASSED")
    backend = FakeBackend("agy", models=(_model("agy:gemini-4-neon-high", "gemini"),
                                         _model("agy:gemini-4-neon-low", "gemini")))
    snapshot = discovery.collect([backend], db_path=db, config={})
    states = {row.ref: (row.state, row.reason) for row in snapshot.eligibility}
    assert states["agy:gemini-4-neon-high"] == (Eligibility.ACTIVE, None)
    assert states["agy:gemini-4-neon-low"] == (Eligibility.ACTIVE, None)

    advisor = discovery.collect([backend], db_path=db, config={"policy": {"never_worker": ["agy"]}})
    assert {row.reason for row in advisor.eligibility} == {EligibilityReason.ADVISOR_ONLY}

    with pytest.raises(PolicyError):  # a bad config must be visible, not swallowed
        discovery.collect([backend], db_path=db, config={"policy": {"typo": True}})


def test_collect_marks_the_advisor_backend_as_escalation_only_without_the_spillover_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The advisor's backend, kept out of regular work and able to write, is ESCALATION (ADR 0012 §7).

    Since ADR 0023 §1 the default ``[policy] spillover_backends = ["claude"]`` makes it a regular candidate instead
    (``ACTIVE`` here, measured or not, ADR 0024 §4), and only a policy that takes it out of that list keeps the
    escalation-only row. Both halves are pinned here.
    """
    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    backend = FakeBackend("claude", models=(_model("claude:opus", "claude"),),
                          write_mode=WriteMode.FILE_TOOLS)
    config = {"policy": {"never_worker": ["claude"]}, "advisor": {"backend": "claude"}}

    regular = discovery.collect([backend], db_path=None, config=config)
    assert [(row.state, row.reason) for row in regular.eligibility] == [(Eligibility.ACTIVE, None)]

    escalation_only = {"policy": {"never_worker": ["claude"], "spillover_backends": []},
                       "advisor": {"backend": "claude"}}
    snapshot = discovery.collect([backend], db_path=None, config=escalation_only)
    assert [(row.state, row.reason) for row in snapshot.eligibility] == [
        (Eligibility.ESCALATION, EligibilityReason.ADVISOR_ESCALATION)
    ]

    without_advisor = discovery.collect([backend], db_path=None,
                                        config={"policy": {"never_worker": ["claude"]}})
    assert {row.reason for row in without_advisor.eligibility} == {EligibilityReason.ADVISOR_ONLY}

    no_write = FakeBackend("claude", models=(_model("claude:opus", "claude"),))
    without_write = discovery.collect([no_write], db_path=None, config=config)
    assert {row.reason for row in without_write.eligibility} == {EligibilityReason.ADVISOR_ONLY}

    with pytest.raises(AdvisorConfigError):  # a bad [advisor] table must be visible, not swallowed
        discovery.collect([backend], db_path=None, config={"advisor": {"backend": "nobody"}})


# --- host facts -----------------------------------------------------------------------------------------------------


def test_host_facts_report_a_redirected_data_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    home.mkdir()
    redirected = tmp_path / "Packages" / "Claude_abc" / "LocalCache" / "Local" / "agi-maestro"
    monkeypatch.setattr(paths, "app_home", lambda env=None: home)
    monkeypatch.setattr(osplatform, "redirected_path", lambda path, **kwargs: redirected)
    facts = discovery.host_facts(which=lambda name: None)
    assert facts.data_dir == str(home)
    assert facts.data_dir_redirected_to == str(redirected)
    assert facts.os in ("windows", "linux", "macos")
    assert facts.gpus == []  # no nvidia-smi in the test
    assert facts.memory_bytes is None or facts.memory_bytes > 0

    monkeypatch.setattr(osplatform, "redirected_path", lambda path, **kwargs: None)
    assert discovery.host_facts(which=lambda name: None).data_dir_redirected_to is None

    home.rmdir()  # a data directory that does not exist yet cannot be redirected
    monkeypatch.setattr(osplatform, "redirected_path", lambda path, **kwargs: redirected)
    assert discovery.host_facts(which=lambda name: None).data_dir_redirected_to is None


def test_gpus_come_from_nvidia_smi_when_it_is_on_path() -> None:
    class Proc:
        returncode = 0
        stdout = "NVIDIA GeForce RTX 4090, 24564\nNVIDIA GeForce RTX 3060, 12288\n"

    calls: list[list[str]] = []

    def runner(cmd: list[str], **kwargs: Any) -> Proc:
        calls.append(cmd)
        return Proc()

    assert discovery.gpus(runner, which=lambda name: "/usr/bin/nvidia-smi") == [
        {"name": "NVIDIA GeForce RTX 4090", "memory_mb": 24564},
        {"name": "NVIDIA GeForce RTX 3060", "memory_mb": 12288},
    ]
    assert calls[0][:2] == ["nvidia-smi", "--query-gpu=name,memory.total"]
    assert discovery.gpus(runner, which=lambda name: None) == []  # not on PATH: never started
    assert len(calls) == 1

    def failing(cmd: list[str], **kwargs: Any) -> Proc:
        raise OSError("no driver")

    assert discovery.gpus(failing, which=lambda name: "/usr/bin/nvidia-smi") == []

    class Failed:
        returncode = 1
        stdout = ""

    assert discovery.gpus(lambda cmd, **kwargs: Failed(), which=lambda name: "/usr/bin/nvidia-smi") == []


# --- storage --------------------------------------------------------------------------------------------------------

def test_save_and_latest_round_trip_every_field(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    snapshot = _snapshot()
    snapshot_id = discovery.save_snapshot(db, snapshot)
    assert isinstance(snapshot_id, int) and snapshot_id > 0
    assert discovery.latest_snapshot(db) == snapshot
    assert discovery.latest_snapshot(None) is None
    assert discovery.latest_snapshot(tmp_path / "missing.db") is None


def test_write_mode_round_trips_through_a_snapshot(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    snapshot = _snapshot()
    snapshot = replace(
        snapshot,
        capabilities={
            "agy": replace(snapshot.capabilities["agy"], write_mode=WriteMode.FILE_TOOLS),
        },
    )
    discovery.save_snapshot(db, snapshot)

    loaded = discovery.latest_snapshot(db)
    assert loaded is not None
    assert loaded.capabilities["agy"].write_mode is WriteMode.FILE_TOOLS
    assert loaded == snapshot
    assert discovery.snapshot_to_dict(snapshot)["backends"][0]["capabilities"]["write_mode"] == "FILE_TOOLS"


def test_an_old_snapshot_without_write_mode_loads_none(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    discovery.save_snapshot(db, _snapshot())
    # A snapshot stored before write_mode existed: its capabilities JSON has no such key.
    with connect(db) as conn:
        row = conn.execute("SELECT capabilities_json FROM discovery_backends WHERE backend='agy'").fetchone()
        stored = json.loads(row[0])
        stored.pop("write_mode")
        conn.execute(
            "UPDATE discovery_backends SET capabilities_json=? WHERE backend='agy'", (json.dumps(stored),)
        )
        conn.commit()

    loaded = discovery.latest_snapshot(db)
    assert loaded is not None
    assert loaded.capabilities["agy"].write_mode is WriteMode.NONE
    assert loaded.capabilities["agy"].read_only_mode is True  # the other keys still load


def test_only_the_newest_twenty_snapshots_are_kept(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    for index in range(25):
        discovery.save_snapshot(db, _snapshot(f"2026-11-27T00:00:{index:02d}.000000Z"))
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM discovery_snapshots").fetchone()[0] == 20
        assert conn.execute("SELECT COUNT(*) FROM discovery_backends").fetchone()[0] == 40
        assert conn.execute("SELECT COUNT(*) FROM discovery_models").fetchone()[0] == 20
        assert conn.execute("SELECT COUNT(*) FROM discovery_quota").fetchone()[0] == 40
        assert conn.execute("SELECT COUNT(*) FROM model_eligibility").fetchone()[0] == 40
    assert discovery.latest_snapshot(db).taken_at == "2026-11-27T00:00:24.000000Z"


def test_a_duplicate_alias_that_goes_is_no_withdrawal(tmp_path: Path) -> None:
    """A ref that was only one spelling of a model the list still offers gets no ``NOT_OFFERED`` row.

    vibe 3.2.7 listed the owner's model under its built-in alias and under the owner's alias, at the same thinking;
    the listing now names only the owner's alias. The built-in ref disappears without a withdrawal - the model never
    left - while a model that really went keeps its row.
    """
    moment = datetime(2026, 12, 21, 9, 0, tzinfo=timezone.utc)
    db = tmp_path / "database" / "agi-maestro.db"
    builtin = ModelInfo(ref="vibe:deepseek-v4-1-flash-1017", provider_model_id="deepseek-v4-1-flash-1017",
                        family="deepseek", line="deepseek-v4-1-flash-1017", effort="high")
    alias = ModelInfo(ref="vibe:deepseek-v4-flash", provider_model_id="deepseek-v4-1-flash-1017",
                      family="deepseek", line="deepseek-v4-1-flash-1017", effort="high")
    withdrawn = ModelInfo(ref="vibe:zai-glm-5-3", provider_model_id="zai-glm-5-3", family="glm",
                          line="glm-5-3", effort="high")
    discovery.save_snapshot(db, discovery.Snapshot(
        taken_at="2026-12-14T00:00:00.000000Z",
        host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        discoveries=[Discovery(backend="vibe", installed=True, logged_in=True)],
        models=[builtin, alias, withdrawn],
    ))

    refreshed = discovery.refresh_models(db, {"vibe": [alias]}, config={}, now=moment)

    assert refreshed is not None
    assert [model.ref for model in refreshed.models] == [alias.ref]
    rows = {row.ref: row for row in refreshed.eligibility}
    assert builtin.ref not in rows  # no phantom row and no withdrawal
    assert rows[alias.ref].state is Eligibility.ACTIVE  # no measurement is needed (ADR 0024 §4)
    assert rows[withdrawn.ref].reason is EligibilityReason.NOT_OFFERED  # a model that really went still is
    assert discovery.latest_snapshot(db) == refreshed


def test_snapshot_to_dict_has_stable_keys() -> None:
    data = discovery.snapshot_to_dict(_snapshot())
    assert list(data) == ["taken_at", "host", "backends", "models", "quota", "eligibility"]
    assert data["backends"][0]["backend"] == "agy"
    assert data["backends"][0]["capabilities"]["attestation"] == "RUNTIME_ATTESTED"
    assert data["eligibility"][1] == {"ref": "codex:*", "state": "EXCLUDED", "reason": "NOT_INSTALLED",
                                      "detail": "CLI not found"}
    assert json.loads(json.dumps(data))["host"]["gpus"][0]["memory_mb"] == 24564


def test_refresh_models_keeps_the_measured_pool_capacities(tmp_path: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    """A metadata-only model-list refresh keeps the measured capacities, so a small pool stays excluded.

    ``refresh_models`` recomputes the eligibility table from the snapshot's own facts. The measured pool capacities are
    facts of the moment like the policy is, and ``refresh_eligibility`` passes them too: without them a pool excluded
    as too small (ADR 0023 §3) came back ACTIVE in the snapshot the six-hourly model-list check writes, the check then
    read that as "model added", and the advisor was asked to review a change nobody made.
    """
    from agi_maestro import quota_capacity

    moment = datetime(2026, 12, 22, 9, 0, tzinfo=timezone.utc)
    db = tmp_path / "database" / "agi-maestro.db"
    small = ModelInfo(ref="agy:claude-opus-5-5", provider_model_id="claude-opus-5-5", family="claude",
                      line="claude-opus-5", effort="high", quota_pool="Claude and GPT models")
    large = ModelInfo(ref="agy:gemini-4-neon-high", provider_model_id="gemini-4-neon-high", family="gemini",
                      line="gemini-4-neon", effort="high", quota_pool="Gemini Models")
    discovery.save_snapshot(db, discovery.Snapshot(
        taken_at="2026-12-22T00:00:00.000000Z",
        host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        discoveries=[Discovery(backend="agy", installed=True, logged_in=True)],
        models=[small, large],
        eligibility=[EligibilityRow(ref=small.ref, state=Eligibility.EXCLUDED,
                                    reason=EligibilityReason.QUOTA_TOO_SMALL, detail="about 8 calls per weekly window"),
                     EligibilityRow(ref=large.ref, state=Eligibility.ACTIVE, reason=None, detail="")],
    ))
    capacity = {
        "Claude and GPT models": quota_capacity.PoolEstimate(
            pool="Claude and GPT models",
            windows=(quota_capacity.WindowEstimate(pool="Claude and GPT models", window="weekly", calls=12, pairs=3,
                                                   percent_per_call=12.5, calls_per_window=8.0),)),
        "Gemini Models": quota_capacity.PoolEstimate(
            pool="Gemini Models",
            windows=(quota_capacity.WindowEstimate(pool="Gemini Models", window="weekly", calls=12, pairs=3,
                                                   percent_per_call=2.0, calls_per_window=50.0),)),
    }
    monkeypatch.setattr(discovery, "pool_capacity", lambda path: capacity)

    # The backend's list moved (a model of another backend was pulled, say): the refresh writes a new snapshot.
    refreshed = discovery.refresh_models(db, {"agy": [small, large]}, config={}, now=moment)

    assert refreshed is not None
    rows = {row.ref: row for row in refreshed.eligibility}
    assert (rows[small.ref].state, rows[small.ref].reason) == (Eligibility.EXCLUDED,
                                                               EligibilityReason.QUOTA_TOO_SMALL)
    assert rows[large.ref].state is Eligibility.ACTIVE
def test_a_metadata_refresh_keeps_the_collection_time_of_its_facts(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A refresh writes a new row and copies old facts: the age of the facts, not of the row, is what ``is_stale`` reads.

    A pin edit, a proposal, a review, a version bump or a model-list change each store a snapshot without asking a
    backend (``refresh_eligibility``, ``refresh_versions``, ``refresh_models``). Every one of them used to stamp
    ``taken_at = now`` on facts collected days earlier, so the pipeline preflight never refreshed discovery again and
    a CLI installed, removed, logged in or upgraded in between was noticed only by the weekly sync.
    """
    moment = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
    collected = "2026-12-20T00:00:00.000000Z"
    db = tmp_path / "database" / "agi-maestro.db"
    discovery.save_snapshot(db, replace(_snapshot(collected), collected_at=collected))

    refreshed = discovery.refresh_eligibility(db, config={}, now=moment)

    assert refreshed is not None
    assert refreshed.taken_at == "2026-12-22T12:00:00.000000Z"  # the row is new
    assert refreshed.collected_at == collected  # the facts are not
    assert discovery.snapshot_age(refreshed, now=moment) == timedelta(days=2, hours=12)
    assert discovery.is_stale(refreshed, timedelta(hours=24), now=moment) is True
    # The stored row says the same after a reload, and so does the model-list refresh the six-hourly check writes.
    assert discovery.latest_snapshot(db) == refreshed
    renamed = discovery.refresh_models(db, {"agy": list(refreshed.models)}, config={}, now=moment)
    assert renamed is not None and renamed.collected_at == collected
    assert discovery.is_stale(discovery.latest_snapshot(db), timedelta(hours=24), now=moment) is True
    # A full collection is both times at once.
    fresh = replace(discovery.latest_snapshot(db), taken_at="2026-12-22T12:00:00.000000Z",
                    collected_at="2026-12-22T12:00:00.000000Z")
    assert discovery.is_stale(fresh, timedelta(hours=24), now=moment) is False


def test_facts_an_older_version_collected_are_stale_after_an_update(tmp_path: Path) -> None:
    """A new version reads facts the old one did not: they would otherwise stay unknown until the snapshot aged."""
    db = tmp_path / "agi-maestro.db"
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    host = discovery.HostFacts(os="windows", cpu_count=1, memory_bytes=1)
    discovery.save_snapshot(db, discovery.Snapshot(taken_at=stamp, host=host, collected_at=stamp))
    stored = discovery.latest_snapshot(db)
    assert stored.facts_version == discovery.FACTS_VERSION and discovery.is_stale(stored, now=now) is False

    with connect(db) as conn:  # a row as the version before the field wrote it
        conn.execute("UPDATE discovery_snapshots SET host_json='{\"os\": \"windows\"}'")
        conn.commit()
    old = discovery.latest_snapshot(db)
    assert old.facts_version == 1 and discovery.is_stale(old, now=now) is True
    # A refresh copies old facts, so it stays stale: only a full collection reads the new ones.
    assert discovery.refresh_eligibility(db, config={}).facts_version == 1
    assert discovery.is_stale(discovery.latest_snapshot(db), now=now) is True


# --- the samples a pool's own runs reported ---------------------------------------------------------------------------

def test_a_pool_with_no_reader_is_read_from_the_samples_its_runs_reported(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`claude` has no reader of its own, but every run's stream reports the pool's windows: discovery reads them."""
    from agi_maestro import model_quota

    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    moment = datetime.now(timezone.utc)
    resets = (moment + timedelta(hours=4)).isoformat()
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    model_quota.record_samples(db, [
        QuotaReading(pool="claude", percent_left=42.0, resets_at=resets, source="claude stream", window="5h"),
        QuotaReading(pool="claude", percent_left=75.0, resets_at=resets, source="claude stream", window="weekly"),
    ], read_at=moment - timedelta(minutes=12))
    backend = FakeBackend("claude", models=(_model("claude:opus", "claude"),),
                          quota=(QuotaReading.no_reader("claude", source="claude"),))

    snapshot = discovery.collect([backend], db_path=db, config={})

    readings = [reading for backend_name, reading in snapshot.quota if backend_name == "claude"]
    assert [(reading.window, reading.percent_left) for reading in readings] == [("5h", 42.0), ("weekly", 75.0)]
    # One reading per window, and the source says where the number came from and how old it is.
    assert {reading.source for reading in readings} == {"claude stream, 12 min"}
    assert {reading.resets_at for reading in readings} == {resets}


def test_a_sample_whose_window_already_reset_leaves_the_no_reader_answer(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import model_quota

    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    moment = datetime.now(timezone.utc)
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    model_quota.record_samples(db, [
        QuotaReading(pool="claude", percent_left=42.0, resets_at=(moment - timedelta(hours=1)).isoformat(),
                     source="claude stream", window="5h"),
    ], read_at=moment - timedelta(hours=6))
    backend = FakeBackend("claude", models=(_model("claude:opus", "claude"),),
                          quota=(QuotaReading.no_reader("claude", source="claude"),))

    snapshot = discovery.collect([backend], db_path=db, config={})

    readings = [reading for backend_name, reading in snapshot.quota if backend_name == "claude"]
    assert readings == [QuotaReading.no_reader("claude", source="claude")]


def test_a_stored_reading_keeps_its_age_through_every_discovery(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Shown in place of a missing answer, never recorded again: a two-day-old number must not look just read."""
    from agi_maestro import model_quota

    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    moment = datetime.now(timezone.utc)
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    model_quota.record_samples(db, [
        QuotaReading(pool="claude", percent_left=42.0, resets_at=(moment + timedelta(hours=4)).isoformat(),
                     source="claude stream", window="5h"),
    ], read_at=moment - timedelta(minutes=5))
    backend = FakeBackend("claude", models=(_model("claude:opus", "claude"),),
                          quota=(QuotaReading.no_reader("claude", source="claude"),))

    first = discovery.take_snapshot(db, [backend], config={})
    second = discovery.take_snapshot(db, [backend], config={})

    def source_of(snapshot: "discovery.Snapshot") -> str:
        return next(reading.source for backend_name, reading in snapshot.quota if backend_name == "claude")

    assert source_of(first) == source_of(second) == "claude stream, 5 min"
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM quota_samples WHERE percent_left IS NOT NULL").fetchone()[0] == 1


# --- a backend that did not answer keeps what the last snapshot knew (models-b-4) -------------------------------------

def test_a_second_collect_whose_backend_hangs_keeps_it_installed_with_its_models(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """models-b-4: agy's own probes (10+60+90 s) can exceed the whole budget, so one timeout said "not installed".

    The latest snapshot had it installed: its discovery, its models and its capabilities stand, with the failure note
    added and no fresh quota, instead of the models dropping out of the table until the Engine's six-hourly check.
    """
    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    first = FakeBackend("agy", models=(_model("agy:gemini-4-neon-high", "gemini"),),
                        quota=(QuotaReading("Gemini Models", 80.0, source="fake"),))
    collected = discovery.collect([first], db_path=db, config={})
    discovery.save_snapshot(db, collected)
    assert [row.state for row in collected.eligibility] == [Eligibility.ACTIVE]

    hanging = FakeBackend("agy", sleep_seconds=1.5)
    second = discovery.collect([hanging], db_path=db, config={}, timeout_seconds=0.5)

    by_backend = {item.backend: item for item in second.discoveries}
    assert by_backend["agy"].installed is True
    assert by_backend["agy"].version == "1.0.0"
    assert by_backend["agy"].notes[-1] == "timed out after 0.5 s"
    assert [model.ref for model in second.models] == ["agy:gemini-4-neon-high"]
    assert [row.ref for row in second.eligibility if row.state is Eligibility.ACTIVE] == ["agy:gemini-4-neon-high"]
    # No fresh quota: a backend that did not answer reports nothing new.
    assert second.quota == []
    # A machine where it never answers in time gets one note about it, not one more with every collection.
    discovery.save_snapshot(db, second)
    third = discovery.collect([hanging], db_path=db, config={}, timeout_seconds=0.4)
    assert [note for note in third.discoveries[0].notes if "timed out" in note] == ["timed out after 0.4 s"]
    assert second.capabilities["agy"].attestation is AttestationLevel.CLI_STREAM


def test_a_backend_that_never_answered_is_reported_not_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The other half: nothing earlier showed it installed, so the failure stands as "not installed"."""
    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    discovery.save_snapshot(db, discovery.collect([FakeBackend("codex", installed=False)], db_path=db, config={}))

    broken = FakeBackend("codex", raises=RuntimeError("boom"))
    second = discovery.collect([broken], db_path=db, config={}, timeout_seconds=5)

    entry = {item.backend: item for item in second.discoveries}["codex"]
    assert entry.installed is False
    assert entry.notes == ("discovery failed: RuntimeError",)
    assert second.models == []
