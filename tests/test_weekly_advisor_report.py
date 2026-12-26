"""The advisor's report on the weekly job (ADR 0013 §3).

The advisor turn is faked: no test starts a real CLI. The job's own steps are faked too, so nothing runs an audit.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import advisor, paths
from agi_maestro import weekly_scheduler as ws
from agi_maestro.advisor_settings import AdvisorConfigError, AdvisorSettings
from agi_maestro.db import connect, initialize


# --- fixtures ------------------------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('svc1', 'Svc', ?, 'ag')", (str(tmp_path / "repo"),))
        conn.execute("INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-1', 'svc1', 'COMPLETED')")
        conn.execute("INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, severity, "
                     "confidence, evidence, impact, recommendation, lifecycle, verification_status) "
                     "VALUES('F-1', 'svc1', 'RUN-1', 'fp-1', 'T', 'SECURITY', 'HIGH', 'CONFIRMED', 'e', 'i', 'r', "
                     "'OPEN', 'VERIFIED')")
        conn.commit()
    return db


def _runner(calls: list[list[str]], *, exit_code: int = 0) -> Any:
    def run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        calls.append(cmd[3:])
        kwargs["stdout"].write("step output\n")
        return subprocess.CompletedProcess(cmd, exit_code)

    return run


def _config(monkeypatch: pytest.MonkeyPatch, table: dict[str, Any]) -> None:
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": table} if table else {})


def _events(db: Path, kind: str) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [json.loads(r[0] or "{}") for r in conn.execute(
            "SELECT details FROM audit_events WHERE event_type=? ORDER BY event_id", (kind,))]


def _turn(answer: str = "Two projects audited; one audit failed on quota.") -> advisor.AdvisorTurn:
    return advisor.AdvisorTurn(turn_id="TURN-W", created_at="2026-11-29T04:10:00+00:00", backend="claude",
                               model="opus", question="weekly", answer=answer, status="OK")


# --- the report ----------------------------------------------------------------------------------------------------

def test_the_weekly_job_stores_the_report_writes_the_file_and_records_the_event(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _config(monkeypatch, {"backend": "claude", "model": "opus"})
    asked: list[str] = []

    def fake_ask(question: str, **kwargs: Any) -> advisor.AdvisorTurn:
        asked.append(question)
        return _turn()

    monkeypatch.setattr(advisor, "ask", fake_ask)

    out = ws.run_weekly(tmp_path, db, runner=_runner([]))

    # The prompt is built from the job's own summary, and the summary is framed as untrusted data.
    assert len(asked) == 1
    prompt = asked[0]
    assert "UNTRUSTED DATA" in prompt
    assert "svc1" in prompt and "RUN-1" in prompt
    assert "OPEN" in prompt  # the finding counts of the run
    assert "file:line" not in prompt  # a report, not an analysis task

    # The report is stored as the turn, written as a file, and the event carries the turn id.
    report = out["advisor_report"]
    assert report["status"] == "REPORTED" and report["turn_id"] == "TURN-W"
    path = Path(report["path"])
    assert path.parent == tmp_path / "reports" / "weekly"
    assert path.name.endswith("-advisor-report.md")
    text = path.read_text(encoding="utf-8")
    assert "Two projects audited" in text and "TURN-W" in text and "RUN-1" in text

    events = _events(db, "WEEKLY_ADVISOR_REPORT")
    assert len(events) == 1
    assert events[0]["turn_id"] == "TURN-W" and events[0]["path"] == str(path)
    assert _events(db, "WEEKLY_ADVISOR_REPORT_SKIPPED") == []


def test_the_summary_names_the_failures_and_the_model_changes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _config(monkeypatch, {"backend": "claude"})
    asked: list[str] = []
    monkeypatch.setattr(advisor, "ask", lambda question, **kwargs: asked.append(question) or _turn())

    ws.run_weekly(tmp_path, db, runner=_runner([], exit_code=2))

    prompt = asked[0]
    assert "failures" in prompt
    assert "audit:svc1" in prompt and '"exit_code": 2' in prompt


def test_a_failed_advisor_records_the_skipped_event_and_the_job_still_succeeds(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _config(monkeypatch, {"backend": "claude"})

    def refuse(question: str, **kwargs: Any) -> advisor.AdvisorTurn:
        raise RuntimeError("the CLI is not installed")

    monkeypatch.setattr(advisor, "ask", refuse)

    out = ws.run_weekly(tmp_path, db, runner=_runner([]))

    assert out["advisor_report"]["status"] == "SKIPPED"
    assert "the CLI is not installed" in out["advisor_report"]["reason"]
    assert [step["exit_code"] for step in out["steps"]] == [0, 0, 0]  # the job itself succeeded
    skipped = _events(db, "WEEKLY_ADVISOR_REPORT_SKIPPED")
    assert len(skipped) == 1 and "the CLI is not installed" in skipped[0]["reason"]
    assert _events(db, "WEEKLY_ADVISOR_REPORT") == []
    assert not (tmp_path / "reports" / "weekly").exists()


def test_a_turn_that_ended_failed_is_skipped_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _config(monkeypatch, {"backend": "claude"})
    monkeypatch.setattr(advisor, "ask", lambda question, **kwargs: advisor.AdvisorTurn(
        turn_id="TURN-W", created_at="2026-11-29T04:10:00+00:00", backend="claude", model=None,
        question="weekly", answer="", status="FAILED", error="the CLI refused"))

    out = ws.run_weekly(tmp_path, db, runner=_runner([]))

    assert out["advisor_report"]["status"] == "SKIPPED"
    assert "FAILED" in out["advisor_report"]["reason"]
    assert _events(db, "WEEKLY_ADVISOR_REPORT") == []


def test_weekly_report_false_skips_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _config(monkeypatch, {"backend": "claude", "weekly_report": False})
    asked: list[str] = []
    monkeypatch.setattr(advisor, "ask", lambda question, **kwargs: asked.append(question) or _turn())

    out = ws.run_weekly(tmp_path, db, runner=_runner([]))

    assert asked == []
    assert out["advisor_report"] == {"status": "SKIPPED", "reason": "[advisor] weekly_report = false"}
    assert len(_events(db, "WEEKLY_ADVISOR_REPORT_SKIPPED")) == 1


def test_no_advisor_skips_the_report_without_failing_the_job(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _config(monkeypatch, {})
    asked: list[str] = []
    monkeypatch.setattr(advisor, "ask", lambda question, **kwargs: asked.append(question) or _turn())

    out = ws.run_weekly(tmp_path, db, runner=_runner([]))

    assert asked == []
    assert out["advisor_report"] == {"status": "SKIPPED", "reason": "no advisor is set"}
    assert _events(db, "WEEKLY_ADVISOR_REPORT_SKIPPED")[0]["reason"] == "no advisor is set"


def test_an_unreadable_advisor_table_skips_the_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)

    def broken(path: Path | None = None) -> dict[str, Any]:
        raise paths.ConfigError("config.toml: bad TOML")

    monkeypatch.setattr(paths, "load_config", broken)

    out = ws.run_weekly(tmp_path, db, runner=_runner([]))

    assert out["advisor_report"]["status"] == "SKIPPED"
    assert "unreadable" in out["advisor_report"]["reason"]


# --- the setting ----------------------------------------------------------------------------------------------------

def test_weekly_report_defaults_to_on_and_is_off_only_when_the_user_says_so() -> None:
    assert AdvisorSettings.from_config({"advisor": {"backend": "claude"}}).weekly_report_enabled is True
    assert AdvisorSettings.from_config({"advisor": {"backend": "claude", "weekly_report": False}}) \
        .weekly_report_enabled is False
    assert AdvisorSettings.from_config({"advisor": {"backend": "claude", "weekly_report": True}}) \
        .weekly_report_enabled is True


def test_weekly_report_is_written_only_when_the_user_set_it() -> None:
    assert AdvisorSettings(backend="claude").to_table() == {"backend": "claude"}
    assert AdvisorSettings(backend="claude", weekly_report=False).to_table() == {
        "backend": "claude", "weekly_report": False,
    }


def test_an_unknown_key_is_still_an_error() -> None:
    with pytest.raises(AdvisorConfigError, match="Unknown"):
        AdvisorSettings.from_config({"advisor": {"backend": "claude", "weekly_reports": True}})


def test_a_non_boolean_weekly_report_is_an_error() -> None:
    with pytest.raises(AdvisorConfigError, match="weekly_report"):
        AdvisorSettings.from_config({"advisor": {"backend": "claude", "weekly_report": "no"}})


def test_writing_the_table_keeps_a_weekly_report_the_user_turned_off(tmp_path: Path) -> None:
    from agi_maestro.advisor_settings import write_advisor_table

    config = tmp_path / "config" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text('[advisor]\nbackend = "claude"\nweekly_report = false\n', encoding="utf-8")

    write_advisor_table(AdvisorSettings(backend="claude", model="opus"), config)

    assert paths.load_config(config)["advisor"] == {"backend": "claude", "model": "opus", "weekly_report": False}
