"""ADR 0011 §5: `agimaestro agents` shows the stored snapshot, and `schedule install` refuses a redirected data
directory. Every backend and every collection is faked: no test starts a real CLI.
"""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, discovery, osplatform, weekly_scheduler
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
)
from agi_maestro.db import initialize


def _snapshot(*, redirected: str | None = None) -> discovery.Snapshot:
    host = discovery.HostFacts(os="windows", cpu_count=16, memory_bytes=64 * 1024 ** 3, gpus=[],
                               data_dir="C:/Users/x/AppData/Local/agi-maestro",
                               data_dir_redirected_to=redirected)
    agy = Discovery(backend="agy", installed=True, executable=Path("C:/bin/agy.exe"), version="1.2.3",
                    logged_in=None, plan="pro", notes=())
    codex = Discovery(backend="codex", installed=False, notes=("codex executable not found",))
    models = [ModelInfo(ref="agy:gemini-4-neon-high", provider_model_id="gemini-4-neon-high", family="gemini",
                        line="gemini-4-neon", effort="high", quota_pool="Gemini Models")]
    quota = [("agy", QuotaReading(pool="Gemini Models", percent_left=80.0, source="agy /usage")),
             ("codex", QuotaReading.unknown("codex", source="codex session log"))]
    eligibility = [
        EligibilityRow(ref="agy:gemini-4-neon-high", state=Eligibility.ACTIVE, reason=None, detail=""),
        EligibilityRow(ref="codex:*", state=Eligibility.EXCLUDED, reason=EligibilityReason.NOT_INSTALLED,
                       detail="CLI not found"),
    ]
    capabilities = {"agy": Capabilities(read_only_mode=True, native_schema_output=True, read_only_search=True,
                                        attestation=AttestationLevel.RUNTIME_ATTESTED)}
    return discovery.Snapshot(taken_at="2026-11-27T12:00:00.000000Z", host=host, discoveries=[agy, codex],
                              models=models, quota=quota, eligibility=eligibility, capabilities=capabilities)


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def test_agents_json_prints_the_stored_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["agents", "--json"])
    snapshot = _snapshot()
    discovery.save_snapshot(db, snapshot)
    monkeypatch.setattr(discovery, "collect", lambda *a, **k: pytest.fail("a stored snapshot must be shown as is"))
    cli.main()
    out = json.loads(capsys.readouterr().out)
    assert out["taken_at"] == snapshot.taken_at
    assert [backend["backend"] for backend in out["backends"]] == ["agy", "codex"]
    assert out["backends"][0]["capabilities"]["attestation"] == "RUNTIME_ATTESTED"
    assert out["eligibility"][0] == {"ref": "agy:gemini-4-neon-high", "state": "ACTIVE", "reason": None,
                                     "detail": ""}


def test_agents_text_shows_the_backends_the_eligibility_table_and_the_summary(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["agents"])
    discovery.save_snapshot(db, _snapshot())
    cli.main()
    out = capsys.readouterr().out
    assert "BACKENDS" in out and "ELIGIBILITY" in out
    assert "Gemini Models 80%" in out
    assert "agy:gemini-4-neon-high" in out and "gemini" in out
    assert "1 active, 0 reserve, 0 escalation, 1 excluded" in out
    assert "WARNING" not in out


def test_agents_warns_when_the_data_directory_is_redirected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["agents"])
    redirected = "C:/Users/x/AppData/Local/Packages/Claude_abc/LocalCache/Local/agi-maestro"
    discovery.save_snapshot(db, _snapshot(redirected=redirected))
    cli.main()
    out = capsys.readouterr().out
    assert out.startswith("WARNING: the data directory is redirected")
    assert redirected in out
    assert "Run AGI Maestro from a normal terminal" in out


def test_agents_collects_and_stores_a_snapshot_when_none_exists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["agents", "--json"])
    snapshot = _snapshot()
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(discovery, "collect", lambda **kwargs: (calls.append(kwargs), snapshot)[1])
    cli.main()
    assert calls == [{"db_path": db}]
    assert discovery.latest_snapshot(db) == snapshot
    assert json.loads(capsys.readouterr().out)["taken_at"] == snapshot.taken_at


def test_agents_refresh_collects_even_when_a_snapshot_exists(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                             capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["agents", "--refresh", "--json"])
    discovery.save_snapshot(db, _snapshot())
    fresh = replace(_snapshot(), taken_at="2026-11-28T00:00:00.000000Z")
    monkeypatch.setattr(discovery, "collect", lambda **kwargs: fresh)
    cli.main()
    assert json.loads(capsys.readouterr().out)["taken_at"] == "2026-11-28T00:00:00.000000Z"
    assert discovery.latest_snapshot(db).taken_at == "2026-11-28T00:00:00.000000Z"


class _FakeBackend(Backend):
    """One installed backend, so the real collect() runs without a CLI."""

    name = "agy"

    @property
    def capabilities(self) -> Capabilities:
        return Capabilities(read_only_mode=True, native_schema_output=True, read_only_search=True,
                            attestation=AttestationLevel.RUNTIME_ATTESTED)

    def discover(self) -> Discovery:
        return Discovery(backend=self.name, installed=True, executable=Path("C:/bin/agy.exe"), version="1.2.3")

    def list_models(self) -> list[ModelInfo]:
        return [ModelInfo(ref="agy:gemini-4-neon-high", provider_model_id="gemini-4-neon-high", family="gemini",
                          line="gemini-4-neon")]

    def read_quota(self) -> list[QuotaReading]:
        return [QuotaReading(pool="Gemini Models", percent_left=80.0, source="fake")]

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        raise NotImplementedError


def test_agents_collects_through_the_backend_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      capsys: pytest.CaptureFixture[str]) -> None:
    db = _cli(tmp_path, monkeypatch, ["agents", "--json"])
    monkeypatch.setattr(discovery, "default_backends", lambda: [_FakeBackend()])
    monkeypatch.setattr(discovery, "host_facts", lambda *a, **k: _snapshot().host)
    cli.main()
    out = json.loads(capsys.readouterr().out)
    assert [backend["backend"] for backend in out["backends"]] == ["agy"]
    # No exam decides a row (ADR 0024 §4): the model is ACTIVE although nothing measured it.
    assert out["eligibility"] == [{"ref": "agy:gemini-4-neon-high", "state": "ACTIVE", "reason": None, "detail": ""}]
    assert discovery.latest_snapshot(db) is not None


def test_schedule_install_refuses_a_redirected_data_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                              capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["schedule", "install"])
    redirected = tmp_path / "Packages" / "Claude_abc" / "LocalCache" / "Local" / "agi-maestro"
    monkeypatch.setattr(osplatform, "redirected_path", lambda path, **kwargs: redirected)
    monkeypatch.setattr(weekly_scheduler, "install", lambda *a, **k: pytest.fail("the task must not be registered"))
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code == 4  # Refused: a gate, not a usage error (docs/cli.md)
    err = capsys.readouterr().err
    assert "WARNING: the data directory is redirected" in err
    assert str(redirected) in err
    assert "Run AGI Maestro from a normal terminal" in err


def test_agents_shows_the_measured_capacity_of_a_pool_next_to_its_models(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """ADR 0023 §3: a pool whose window holds a few dozen calls says so in the row of every model that draws on it."""
    from agi_maestro import quota_capacity

    db = _cli(tmp_path, monkeypatch, ["agents"])
    snapshot = _snapshot()
    discovery.save_snapshot(db, replace(snapshot, eligibility=[
        EligibilityRow(ref="agy:gemini-4-neon-high", state=Eligibility.EXCLUDED,
                       reason=EligibilityReason.QUOTA_TOO_SMALL,
                       detail="about 35 calls per weekly window (threshold 100)"),
        EligibilityRow(ref="codex:*", state=Eligibility.EXCLUDED, reason=EligibilityReason.NOT_INSTALLED,
                       detail="CLI not found"),
    ]))
    # The estimate is read from the samples and the dispatches of the database; the test writes it as the reader does.
    monkeypatch.setattr(
        quota_capacity, "estimates",
        lambda *a, **k: {"Gemini Models": quota_capacity.PoolEstimate(
            pool="Gemini Models",
            windows=(quota_capacity.WindowEstimate(pool="Gemini Models", window="weekly", calls=12, pairs=3,
                                                   percent_per_call=2.86, calls_per_window=35.0),),
        )},
    )
    cli.main()
    out = capsys.readouterr().out
    # The row's own detail already carries the sentence: it is printed once, never twice.
    assert out.count("about 35 calls per weekly window") == 1
    assert "QUOTA_TOO_SMALL" in out
