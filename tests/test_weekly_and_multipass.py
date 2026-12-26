"""Multi-pass primary audit (lenses) and the old weekly job. No real agy / schtasks is run."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli  # noqa: E402
from agi_maestro import primary_lenses  # noqa: E402
from agi_maestro import osplatform  # noqa: E402
from agi_maestro import weekly_scheduler as ws  # noqa: E402
from agi_maestro.backends.base import DispatchStatus  # noqa: E402
from agi_maestro.db import connect  # noqa: E402
from dispatch_fakes import (  # noqa: E402
    DEFAULT_PRIMARY,
    DEFAULT_VERIFIER,
    PromptBackend,
    agy_backend,
    install_dispatcher,
    make_result,
    proven_models,
    vibe_backend,
)
from test_model_router_phase2 import _seed_db  # noqa: E402
from test_structured_delivery import FINDING  # noqa: E402


def _cli_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_path, _ = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "3")
    return db_path


def _events(db_path: Path, kind: str) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [json.loads(r[0] or "{}") for r in conn.execute(
            "SELECT details FROM audit_events WHERE event_type=? ORDER BY event_id", (kind,))]


def test_three_lenses_run_and_merge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    other = {**FINDING, "finding_id": "F-SD-1", "fingerprint": "fp-other", "title": "Charge has no audit log",
             "check_id": "BUG-ERRORS", "subcategory": "RESILIENCE", "line_start": 2, "line_end": 3}
    agy = PromptBackend("agy", {
        "PASS 1/3": {"findings": [FINDING]},
        "PASS 2/3": {"findings": [FINDING, other]},  # FINDING again: merged; `other` collides by id
        "PASS 3/3": make_result(DEFAULT_PRIMARY, status=DispatchStatus.TIMEOUT, error_message="timed out"),
    })
    vibe = vibe_backend()
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    # The passes run at the same time, and a model without one recorded success hands a timed-out pass over to the next
    # candidate (ADR 0024 §4). Which pass is recorded first is chance, so the model is one that has proved itself.
    monkeypatch.setattr("agi_maestro.model_outcomes.candidate_on_trial", lambda *args, **kwargs: False)

    out = cli.dispatch("p2")

    assert len(agy.requests) == 3 and all("MULTI-PASS AUDIT" in r.prompt for r in agy.requests)
    assert all(r.timeout_seconds == primary_lenses.PRIMARY_LENS_TIMEOUT_SECONDS for r in agy.requests)
    assert vibe.requests == []
    assert out["candidate_count"] == 2
    assert [e["lens"] for e in _events(db_path, "PRIMARY_PASS_FINISHED")] == ["security", "reliability"]
    failed = _events(db_path, "PRIMARY_PASS_FAILED")
    assert failed and failed[0]["errors"][0].startswith("correctness:")
    with connect(db_path) as conn:
        ids = sorted(r[0] for r in conn.execute(
            "SELECT candidate_finding_id FROM candidate_findings WHERE run_id=?", (out["run_id"],)))
    assert ids == ["F-SD-1", "reliability-F-SD-1"]


def test_a_lens_that_hits_the_quota_is_published_as_a_partial_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """One pass blocked by provider quota and two that finished: the finished work is published, visibly partial.

    Parking the whole run would throw the two passes away; reporting it as a clean audit would hide that the security
    checks never ran. The result names the failed pass (the Engine job's ``partial_passes``), the progress line and
    the report's scope section say the coverage is partial (ADR 0015 §3).
    """
    from agi_maestro.review import generate_review_report

    db_path = _cli_env(tmp_path, monkeypatch)
    quota = make_result(DEFAULT_PRIMARY, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="rate limited")
    agy = PromptBackend("agy", {
        "PASS 1/3": {"findings": [FINDING]},
        "PASS 2/3": quota,
        "PASS 3/3": {"findings": []},
    })
    # The reliability pass's other candidate is quota-blocked too, so the pass is a quota failure, not a plain one.
    vibe = PromptBackend("vibe", {
        "PASS 2/3": make_result(DEFAULT_VERIFIER, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="rate limited"),
        "PASS": {"findings": []},
    }, read_only_search=False)
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})

    out = cli.dispatch("p2")

    assert out["partial"] is True, out
    assert [item["pass"] for item in out["partial_passes"]] == ["reliability"], out["partial_passes"]
    assert out["partial_passes"][0]["quota"] is True
    # The two finished passes are published: the run waits for its verification, it is not parked for the quota.
    with connect(db_path) as conn:
        status = conn.execute("SELECT status FROM audit_runs WHERE run_id=?", (out["run_id"],)).fetchone()[0]
    assert status == "VERIFICATION_PENDING"
    progress = capsys.readouterr().out
    assert "PARTIAL" in progress and "reliability" in progress
    # The report says which pass did not finish, with its checks and its reason.
    text = generate_review_report(db_path, project_key="p2", run_id=out["run_id"])
    scope = text[text.index("## 4. Scope"):]
    assert "**Audit Coverage:** `PARTIAL`" in scope
    assert "**Passes That Did Not Finish:**" in scope
    assert "`reliability` (provider quota exhausted): Every candidate was blocked by provider quota" in scope
    assert "checks not covered:" in scope


def test_all_lenses_on_quota_park_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)
    agy = agy_backend(
        [make_result(DEFAULT_PRIMARY, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota")],
        repeat_last=True,
    )
    vibe = vibe_backend(
        [make_result(DEFAULT_VERIFIER, status=DispatchStatus.QUOTA_EXHAUSTED, error_message="quota")],
        repeat_last=True,
    )
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    with pytest.raises(cli.ProviderQuotaExhausted):
        cli.dispatch("p2")


def test_all_lenses_failing_fails_the_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = _cli_env(tmp_path, monkeypatch)

    def crash(_request: Any) -> Any:
        raise RuntimeError("agy crashed")

    agy = agy_backend([crash], repeat_last=True)
    vibe = vibe_backend()
    proven_models(monkeypatch)
    install_dispatcher(db_path, monkeypatch, backends={"agy": agy, "vibe": vibe})
    with pytest.raises(RuntimeError, match="agy crashed"):
        cli.dispatch("p2")


def test_single_pass_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "1")
    assert primary_lenses.active_lenses() == []
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "x")
    assert len(primary_lenses.active_lenses()) == 3


def test_merge_keeps_the_higher_severity() -> None:
    low = {**FINDING, "fingerprint": "fingerprint-a", "severity": "LOW"}
    high = {**FINDING, "finding_id": "X", "fingerprint": "fingerprint-b", "severity": "HIGH"}  # same place+check
    merged = primary_lenses.merge_lens_findings([("l1", [low]), ("l2", [high])])
    assert len(merged) == 1 and merged[0]["severity"] == "HIGH" and merged[0]["finding_id"] == "F-SD-1"
    elsewhere = {**FINDING, "fingerprint": "fingerprint-c", "line_start": 40, "line_end": 41}
    assert len(primary_lenses.merge_lens_findings([("l1", [low]), ("l2", [elsewhere])])) == 2


# --- Windows weekly task ----------------------------------------------------------------------------------------


class FakePs:
    def __init__(self) -> None:
        self.scripts: list[str] = []
        self.stdout = ""

    def __call__(self, cmd: list[str]) -> subprocess.CompletedProcess:
        self.scripts.append(cmd[-1])
        return subprocess.CompletedProcess(cmd, 0, self.stdout, "")


def test_install_registers_the_task_and_writes_the_marker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)  # the Task Scheduler backend, faked by FakePs
    ps = FakePs()
    monkeypatch.setattr(ws, "RUN", ps)
    ws.install(tmp_path, day="mon", time="4:05")
    script = ps.scripts[0]
    assert "Register-ScheduledTask" in script and "-StartWhenAvailable" in script and "IgnoreNew" in script
    assert "Monday" in script and "'04:05'" in script and "'-m agi_maestro weekly'" in script
    assert ws.uses_windows_task(tmp_path)
    with pytest.raises(ValueError):
        ws.install(tmp_path, day="XYZ")
    with pytest.raises(ValueError):
        ws.install(tmp_path, time="25:00")


def test_status_parses_task_info(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)  # the Task Scheduler backend, faked by FakePs
    ps = FakePs()
    ps.stdout = json.dumps({"state": "Ready", "last_run": "", "last_result": 267011, "next_run": "11/23/2026 4:00"})
    monkeypatch.setattr(ws, "RUN", ps)
    st = ws.status()
    assert st["installed"] and st["state"] == "Ready"
    ps.stdout = ""
    assert ws.status() == {"installed": False}


def test_weekly_runs_model_sync_then_every_enabled_project(tmp_path: Path) -> None:
    db_path, _ = _seed_db(tmp_path, run_id="RUN-W", status="COMPLETED")
    with connect(db_path) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, enabled) "
                     "VALUES('off', 'Off', ?, 'x', 0)", (str(tmp_path),))
        conn.commit()
    calls: list[list[str]] = []

    def runner(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess:
        assert cmd[1:3] == ["-m", "agi_maestro"]
        calls.append(cmd[3:])
        kw["stdout"].write("step output\n")
        return subprocess.CompletedProcess(cmd, 0 if ("models" in cmd or "agents" in cmd) else 2)

    out = ws.run_weekly(tmp_path, db_path, runner=runner)
    assert calls == [["agents", "--refresh"],
                     ["models", "sync", "--probe", "--research-new", "--evidence", "--measure", "--propose"],
                     ["scheduled-audit", "--project", "p2"]]
    assert [s["exit_code"] for s in out["steps"]] == [0, 0, 2]
    assert "step output" in Path(out["log_path"]).read_text(encoding="utf-8")
    with connect(db_path) as conn:
        details = json.loads(conn.execute(
            "SELECT details FROM audit_events WHERE event_type='WEEKLY_RUN_FINISHED'").fetchone()[0])
    assert details["steps"][2] == {"step": "audit:p2", "exit_code": 2}


def test_merge_normalizes_fingerprints_and_bounds_ids() -> None:
    a = {**FINDING, "fingerprint": "Charge-Negative-Amount", "severity": "LOW"}
    b = {**FINDING, "finding_id": "Y", "fingerprint": "  charge-negative-amount ", "severity": "HIGH",
         "line_start": 90, "line_end": 91}
    merged = primary_lenses.merge_lens_findings([("l1", [a]), ("l2", [b])])
    assert len(merged) == 1 and merged[0]["severity"] == "HIGH"
    long_id = "X" * 128
    c = {**FINDING, "finding_id": long_id, "fingerprint": "fp-c-long", "line_start": 50, "line_end": 51}
    d = {**FINDING, "finding_id": long_id, "fingerprint": "fp-d-long", "line_start": 70, "line_end": 71}
    e = {**FINDING, "finding_id": long_id, "fingerprint": "fp-e-long", "line_start": 80, "line_end": 81}
    ids = [m["finding_id"] for m in primary_lenses.merge_lens_findings([("correctness", [c, d, e])])]
    assert len(set(ids)) == 3 and all(len(i) <= 128 for i in ids)


def test_schedule_install_refuses_because_the_engine_runs_the_schedules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """ADR 0015 §4: `schedule install` refuses; the Engine's schedules replaced the Windows task."""
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)  # the Task Scheduler backend, faked by FakePs
    db_path, _ = _seed_db(tmp_path, run_id="RUN-S", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    ps = FakePs()
    monkeypatch.setattr(ws, "RUN", ps)
    monkeypatch.setattr(sys, "argv", ["cli.py", "schedule", "install"])

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 4  # Refused: a gate, not a usage error (docs/cli.md)
    assert "The Engine runs the schedules now" in capsys.readouterr().err
    assert ps.scripts == []  # no task was registered
    assert not ws.uses_windows_task(tmp_path)


def test_weekly_researches_new_model_lines(tmp_path: Path) -> None:
    db_path, _ = _seed_db(tmp_path, run_id="RUN-R", status="COMPLETED")
    calls: list[list[str]] = []

    def runner(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess:
        assert cmd[1:3] == ["-m", "agi_maestro"]
        calls.append(cmd[3:])
        return subprocess.CompletedProcess(cmd, 0)

    ws.run_weekly(tmp_path, db_path, runner=runner)
    assert calls[:2] == [["agents", "--refresh"],  # the audits of the registered projects follow
                     ["models", "sync", "--probe", "--research-new", "--evidence", "--measure", "--propose"]]


def test_unresearched_lines(tmp_path: Path) -> None:
    from agi_maestro.model_catalog import sync_catalog
    from agi_maestro.model_research import unresearched_lines

    db_path, _ = _seed_db(tmp_path, run_id="RUN-L", status="COMPLETED")
    listing = ("gemini-4-hydrogen-high\tGemini 4 Hydrogen (High)\ngemini-4-neon-medium\tGemini 4 Neon (Medium)\n"
               "claude-opus-5-5-high\tClaude Opus 5.5 (High)\n")
    sync_catalog(db_path, listing=listing)
    # No model is denied by name (ADR 0011 §4), so every catalogue line is a research target.
    assert unresearched_lines(db_path) == ["claude-opus-5-5", "gemini-4-hydrogen", "gemini-4-neon"]
    with connect(db_path) as conn:
        cols = {r[1]: r for r in conn.execute("PRAGMA table_info(model_research_reports)")}
        row = {"report_id": "R1", "backend": "agy", "status": "COMPLETED",
               "report_json": json.dumps({"lines": [{"model_line": "gemini-4-hydrogen"}]})}
        for name, info in cols.items():
            if info[3] and info[4] is None and name not in row and not info[5]:
                row[name] = "x"
        conn.execute(f"INSERT INTO model_research_reports({','.join(row)}) VALUES({','.join('?' for _ in row)})",
                     tuple(row.values()))
        conn.commit()
    assert unresearched_lines(db_path) == ["claude-opus-5-5", "gemini-4-neon"]


def test_register_reports_the_project_schedule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    """ADR 0015 §4: `register` names the Engine schedule the project gets, not the old Windows task."""
    db_path, _ = _seed_db(tmp_path, run_id="RUN-REG", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)

    def register(key: str) -> str:
        repo = tmp_path / key
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        cli.register(cli.argparse.Namespace(key=key, path=str(repo), project_id=f"ag-{key}", name=key,
                                            cron="0 3 * * 1"))
        return capsys.readouterr().out

    out = register("rega")
    assert "the Engine runs this project's schedule" in out
    assert "audit:rega" in out and "0 3 * * 1" in out
    assert "schedule list" in out
    # The message no longer depends on the old Windows task's marker file.
    assert "schedule install" not in out


def test_scheduler_uses_agimaestro_task_path_and_never_antigravity_auditor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    ps = FakePs()
    ps.stdout = json.dumps({"state": "Ready", "last_run": "", "last_result": 0, "next_run": ""})
    monkeypatch.setattr(ws, "RUN", ps)

    assert ws.TASK_PATH == "\\AGIMaestro\\"
    ws.install(tmp_path, day="mon", time="04:00")
    ws.status()
    ws.remove(tmp_path)

    assert len(ps.scripts) == 4  # install (Register + status), status, remove
    for script in ps.scripts:
        assert "\\AGIMaestro\\" in script
        assert "AntigravityAuditor" not in script
        assert "Antigravity Auditor" not in script


# --- the schedule's gate (ADR 0015 §4) -------------------------------------------------------------------------------
#
# A scheduled audit runs the schedule's own gate: unchanged code is skipped whether or not a report waits, and a report
# the user is acting on is never replaced. `audit-now` (manual) keeps its rules, and `schedule run-now` is the user
# asking now, so it is manual too.

def _timeline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, status: str = "READY_FOR_REVIEW",
              tree_hash: str | None = None) -> tuple[Path, Path]:
    """The seeded project with the finished run set to ``status``, audited at the tree ``tree_hash`` says."""
    db_path = _cli_env(tmp_path, monkeypatch)
    repo = tmp_path / "repo"
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo).decode().strip()
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET status=?, base_commit=?, working_tree_hash=?, finished_at=CURRENT_TIMESTAMP "
            "WHERE run_id='RUN-OLD'",
            (status, head, tree_hash if tree_hash is not None else cli.working_tree_hash(repo)),
        )
        conn.commit()
    return db_path, repo


def _authorized_fix(db_path: Path, run_id: str = "RUN-OLD") -> None:
    """An approval still in force for the run: the user has a fix under way (ADR 0015 §3)."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(approval_id, project_key, run_id, approval_token,
                                               approved_finding_ids, base_commit, working_tree_hash, expires_at)
               VALUES('APR-1', 'p2', ?, 'token-1', '["F-1"]', 'abc', 'tree', '2999-01-01T00:00:00+00:00')""",
            (run_id,),
        )
        conn.commit()


def test_a_scheduled_audit_skips_unchanged_code_even_while_a_report_waits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Engine's schedule does not spend a full audit on an idle repository, waiting report or not (ADR 0015 §4)."""
    _timeline(tmp_path, monkeypatch)
    called: list[dict[str, Any]] = []
    monkeypatch.setattr(cli, "dispatch", lambda project_key, **kw: called.append(kw) or None)

    summary = cli.scheduled_audit("p2", manual=True, scheduled=True)

    assert summary["result"] == "SKIPPED_NO_CHANGES" and summary["run_id"] == "RUN-OLD", summary
    assert called == []


def test_a_scheduled_audit_replaces_the_waiting_report_of_changed_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With new code the waiting report is replaced, as `alerts.py` documents (ADR 0015 §4)."""
    _timeline(tmp_path, monkeypatch, tree_hash="a tree this run never audited")
    called: list[dict[str, Any]] = []
    monkeypatch.setattr(cli, "dispatch",
                        lambda project_key, **kw: called.append(kw) or {"status": "SKIPPED", "reason": "ACTIVE_RUN"})

    summary = cli.scheduled_audit("p2", manual=True, scheduled=True)

    assert called and called[0]["supersede_run_id"] == "RUN-OLD", called
    assert summary["result"] != "SKIPPED_NO_CHANGES"


def test_a_scheduled_audit_leaves_a_report_the_user_is_acting_on_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An AUTHORIZED fix waiting to start is the user's work: the schedule skips instead of failing (ADR 0015 §4)."""
    db_path, _repo = _timeline(tmp_path, monkeypatch, status="PENDING_APPROVAL",
                               tree_hash="a tree this run never audited")
    _authorized_fix(db_path)
    called: list[dict[str, Any]] = []
    monkeypatch.setattr(cli, "dispatch", lambda project_key, **kw: called.append(kw) or None)

    summary = cli.scheduled_audit("p2", manual=True, scheduled=True)

    assert summary["result"] == "SKIPPED_AWAITING_REVIEW" and summary["run_id"] == "RUN-OLD", summary
    assert called == []
    with connect(db_path) as conn:  # the report keeps its work
        assert conn.execute("SELECT status FROM audit_runs WHERE run_id='RUN-OLD'").fetchone()[0] == "PENDING_APPROVAL"
        assert conn.execute("SELECT status FROM execution_approvals").fetchone()[0] == "AUTHORIZED"


def test_a_manual_audit_still_refuses_a_report_the_user_is_acting_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`audit-now` behaves as it always did: the gate supersedes, and dispatch refuses the busy report."""
    db_path, _repo = _timeline(tmp_path, monkeypatch, status="PENDING_APPROVAL",
                               tree_hash="a tree this run never audited")
    _authorized_fix(db_path)

    summary = cli.scheduled_audit("p2", manual=True)

    assert summary["result"] == "PRIMARY_FAILED", summary
    assert "pending fix approval" in str(summary["primary"]["error"])


def test_the_legacy_scheduled_audit_command_still_skips_a_waiting_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No flag at all is the old command's rule: a waiting report skips the project, then unchanged code does."""
    _timeline(tmp_path, monkeypatch)

    assert cli._weekly_gate("p2", manual=False)["result"] == "SKIPPED_AWAITING_REVIEW"
    assert cli._weekly_gate("p2", manual=False, scheduled=True)["result"] == "SKIPPED_NO_CHANGES"
