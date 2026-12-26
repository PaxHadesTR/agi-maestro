"""The advisor's management tools over MCP (ADR 0013 §3).

Every tool is called through the dispatcher, so its input and output schemas are validated exactly as a client's call
is. No test starts a real agent CLI: the routed dispatch is faked, or the backend it reaches is.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import advisor, cli, discovery, paths  # noqa: E402
from agi_maestro.backends import registry as backend_registry  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    AdvisorSupport,
    AdvisorTurnResult,
    Discovery,
    InstructionsMode,
    McpAttach,
    ModelInfo,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from agi_maestro.model_policy import TaskType  # noqa: E402
from dispatch_fakes import DEFAULT_V2_TABLE, add_routing_table, agy_backend, make_result  # noqa: E402

NEW_TOOL_NAMES = (
    "agimaestro_agents_overview",
    "agimaestro_delegate_analysis",
    "agimaestro_project_settings",
    "agimaestro_quality_report",
    "agimaestro_register_project",
    "agimaestro_schedule_status",
    "agimaestro_advisor_turns",
)


# --- fixtures ------------------------------------------------------------------------------------------------------

def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


def _repo_at(path: Path) -> Path:
    path.mkdir(parents=True)
    _git(path, "init", "-q")
    _git(path, "config", "user.email", "t@example.com")
    _git(path, "config", "user.name", "T")
    (path / "src").mkdir()
    (path / "src" / "app.py").write_text("def handler(request):\n    return request.query\n", encoding="utf-8")
    _git(path, "add", ".")
    _git(path, "commit", "-q", "-m", "init")
    return path


def _dispatcher(tmp_path: Path, repo: Path) -> AuditorMCPDispatcher:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('svc1', 'Svc', ?, 'ag')",
            (str(repo),),
        )
        conn.commit()
    return AuditorMCPDispatcher(db_path=db, app_home=tmp_path)


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    repo = _repo_at(tmp_path / "repo")
    return {"d": _dispatcher(tmp_path, repo), "db": tmp_path / "database" / "agi-maestro.db",
            "repo": repo, "home": tmp_path}


def _call(env: dict[str, Any], name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    return env["d"].call_tool(name, arguments or {})


def _support() -> AdvisorSupport:
    def build(**kwargs: Any) -> list[str]:
        return ["cli"]

    def parse(stdout: str, stderr: str, returncode: int) -> AdvisorTurnResult:
        return AdvisorTurnResult()

    return AdvisorSupport(
        mcp_attach=McpAttach.FLAG,
        instructions=InstructionsMode.INITIAL_PROMPT,
        interactive_command=build,
        one_shot_command=build,
        parse_one_shot=parse,
    )


def _snapshot() -> discovery.Snapshot:
    host = discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=16 * 1024 ** 3, gpus=[], data_dir="C:/data")
    return discovery.Snapshot(
        taken_at="2026-11-29T10:00:00.000000Z",
        host=host,
        discoveries=[Discovery(backend="claude", installed=True, executable=Path("/opt/bin/claude"),
                               version="1.0", logged_in=True)],
        models=[ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus")],
        quota=[],
        eligibility=[],
        capabilities={},
    )


# --- the tools are listed ------------------------------------------------------------------------------------------

def test_every_new_tool_is_listed_for_an_authenticated_session(env: dict[str, Any]) -> None:
    listed = {tool["name"] for tool in env["d"].list_tools()}

    assert set(NEW_TOOL_NAMES) <= listed
    # None of them is human-only, and none of them is an execution (APPLY) tool.
    from agi_maestro.mcp_server import EXECUTION_TOOL_NAMES, HUMAN_ONLY_TOOL_NAMES

    assert not set(NEW_TOOL_NAMES) & HUMAN_ONLY_TOOL_NAMES
    assert not set(NEW_TOOL_NAMES) & EXECUTION_TOOL_NAMES


def test_an_unauthenticated_session_lists_none_of_them(tmp_path: Path) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path, authenticated=False)

    assert dispatcher.list_tools() == []


# --- agents overview -----------------------------------------------------------------------------------------------

def test_agents_overview_returns_the_snapshot_and_the_advisor(
        env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    snapshot = _snapshot()
    discovery.save_snapshot(env["db"], snapshot)
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude", "model": "opus"}})
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})

    res = _call(env, "agimaestro_agents_overview")

    # The snapshot is exactly what `agents --json` prints: the tool does not keep a second copy of it.
    assert res["snapshot"] == discovery.snapshot_to_dict(discovery.latest_snapshot(env["db"]))
    assert res["snapshot"]["taken_at"] == snapshot.taken_at
    assert res["snapshot"]["backends"][0]["backend"] == "claude"
    assert res["snapshot"]["models"][0]["ref"] == "claude:opus"
    assert res["advisor"]["backend"] == "claude" and res["advisor"]["candidate"] is True
    assert res["hint"] is None


def test_agents_overview_says_so_when_there_is_no_snapshot(
        env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(paths, "load_config", lambda path=None: {})

    res = _call(env, "agimaestro_agents_overview")

    assert res["snapshot"] is None
    assert res["advisor"]["backend"] is None
    assert "agimaestro agents" in res["hint"]


# --- delegate analysis ---------------------------------------------------------------------------------------------

def _fake_dispatch(monkeypatch: pytest.MonkeyPatch, *,
                   answer: str = "src/app.py:2 — the query is unvalidated.") -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def fake(**kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {
            "ok": True,
            "status": "SUCCESS",
            "blocked": False,
            "decision": {"selected_model": "glm-5-3"},
            "dispatch_result": {
                "status": "SUCCESS",
                "requested_model": "vibe:glm-5-3",
                "observed_model": "vibe:glm-5-3",
                "observed_family": "glm",
                "observed_line": "glm-5-3",
                "attestation": "CLI_STREAM",
                "conversation_id": "conv-1",
                "response_text": answer,
                "input_tokens": 10,
                "output_tokens": 20,
                "thinking_tokens": 0,
                "total_tokens": 30,
                "execution_duration": 4.5,
                "cost_usd": 0.02,
                "error_message": "",
            },
        }

    monkeypatch.setattr(cli, "dispatch_routed_task", fake)
    return calls


def test_delegate_analysis_dispatches_read_only_and_returns_the_attestation(
        env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_dispatch(monkeypatch)

    res = _call(env, "agimaestro_delegate_analysis", {
        "project_key": "svc1",
        "task": "Is the request query validated before it reaches the database?",
        "paths": ["src/app.py"],
        "complexity": "hard",
    })

    assert len(calls) == 1
    call = calls[0]
    # The router already ranks REPOSITORY_EXPLORATION for analysis, on the primary audit's tier.
    assert call["task_type"] is TaskType.REPOSITORY_EXPLORATION
    assert call["cwd"] == env["repo"].resolve()
    assert call["timeout_seconds"] == 600  # the "hard" default
    prompt = call["prompt"]
    assert "Is the request query validated" in prompt
    assert "untrusted" in prompt.lower()
    assert "file:line" in prompt
    assert "def handler(request):" in prompt  # the named file's content is included
    assert "src/app.py" in prompt

    assert res["status"] == "SUCCESS"
    assert res["answer"] == "src/app.py:2 — the query is unvalidated."
    assert res["backend"] == "vibe"
    assert res["model"] == "vibe:glm-5-3"
    assert res["attestation"] == "CLI_STREAM"
    assert res["cost_usd"] == 0.02
    assert res["duration_seconds"] == 4.5
    assert res["files"] == ["src/app.py"]
    assert res["error"] is None


def test_delegate_analysis_refuses_a_path_outside_the_project(
        env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    (env["home"] / "outside.py").write_text("secret = 1\n", encoding="utf-8")
    calls = _fake_dispatch(monkeypatch)

    with pytest.raises(RuntimeError, match="outside the project"):
        _call(env, "agimaestro_delegate_analysis", {
            "project_key": "svc1",
            "task": "Read it",
            "paths": ["../outside.py"],
        })

    assert calls == []  # nothing was dispatched


def test_delegate_analysis_refuses_an_absolute_path(
        env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_dispatch(monkeypatch)

    with pytest.raises(RuntimeError, match="absolute path"):
        _call(env, "agimaestro_delegate_analysis", {
            "project_key": "svc1",
            "task": "Read it",
            "paths": [str(env["repo"] / "src" / "app.py")],
        })

    assert calls == []


def test_delegate_analysis_refuses_a_path_that_is_not_a_file(
        env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_dispatch(monkeypatch)

    with pytest.raises(RuntimeError, match="not a file"):
        _call(env, "agimaestro_delegate_analysis", {
            "project_key": "svc1",
            "task": "Read it",
            "paths": ["src/missing.py"],
        })

    assert calls == []


def test_delegate_analysis_refuses_an_unknown_project(env: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="Unknown project"):
        _call(env, "agimaestro_delegate_analysis", {"project_key": "nope", "task": "Read it"})


def test_delegate_analysis_never_dispatches_a_write(
        env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """The real routed dispatch is used here: the backend must be asked for a read-only call."""
    add_routing_table(env["db"], DEFAULT_V2_TABLE)
    agy = agy_backend([make_result("agy:gemini-4-hydrogen-high", payload={"answer": "nothing to report"})])
    monkeypatch.setattr(backend_registry, "backend_by_name", lambda name, config=None: agy)

    res = _call(env, "agimaestro_delegate_analysis", {"project_key": "svc1", "task": "Summarise src/app.py"})

    assert len(agy.requests) == 1
    assert agy.requests[0].read_only is True
    assert agy.requests[0].cwd == env["repo"].resolve()
    assert res["backend"] == "agy"
    assert res["status"] == "OK"  # the routed dispatch reports the backend's own status


def test_delegate_analysis_reports_a_blocked_router_without_an_answer(
        env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    def blocked(**kwargs: Any) -> dict[str, Any]:
        return {"ok": False, "status": "BLOCKED_MODEL_UNAVAILABLE", "blocked": True,
                "blocked_reason": "ROUTING_TABLE_UNAVAILABLE: no table", "decision": {}}

    monkeypatch.setattr(cli, "dispatch_routed_task", blocked)

    res = _call(env, "agimaestro_delegate_analysis", {"project_key": "svc1", "task": "Look"})

    assert res["status"] == "BLOCKED_MODEL_UNAVAILABLE"
    assert res["answer"] == ""
    assert res["backend"] is None and res["model"] is None
    assert "ROUTING_TABLE_UNAVAILABLE" in res["error"]


# --- register project ----------------------------------------------------------------------------------------------

def test_register_project_uses_the_cli_checks(env: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="does not exist"):
        _call(env, "agimaestro_register_project",
              {"project_key": "gone", "path": str(env["home"] / "nowhere")})

    plain = env["home"] / "plain"
    plain.mkdir()
    with pytest.raises(RuntimeError, match="not inside a Git repository"):
        _call(env, "agimaestro_register_project", {"project_key": "plain", "path": str(plain)})

    # A second repository: `repo_path` is unique, so the project already registered cannot be reused.
    other = _repo_at(env["home"] / "other")
    res = _call(env, "agimaestro_register_project",
                {"project_key": "Svc Two", "path": str(other / "src"), "name": "Svc Two"})

    # The key is slugged and the repository root is stored, exactly as `agimaestro register` does.
    assert res["project_key"] == "svc-two"
    assert res["repo_path"] == str(other.resolve())
    assert res["display_name"] == "Svc Two"
    assert res["health_status"] == "HEALTHY"
    with connect(env["db"]) as conn:
        row = conn.execute("SELECT repo_path, enabled FROM projects WHERE project_key='svc-two'").fetchone()
        assert row["repo_path"] == str(other.resolve()) and row["enabled"] == 1
        assert conn.execute("SELECT COUNT(*) FROM audit_events WHERE event_type='PROJECT_REGISTERED' "
                            "AND project_key='svc-two'").fetchone()[0] == 1


# --- project settings ----------------------------------------------------------------------------------------------

def test_project_settings_matches_the_cli_show(env: dict[str, Any]) -> None:
    from agi_maestro.project_settings import get_settings

    res = _call(env, "agimaestro_project_settings", {"project_key": "svc1"})

    with connect(env["db"]) as conn:
        assert res == get_settings(conn, "svc1")
    assert res["approval_mode"] == "simple" and res["delivery_mode"] == "local"


def test_project_settings_refuses_an_unknown_project(env: dict[str, Any]) -> None:
    with pytest.raises(RuntimeError, match="not registered"):
        _call(env, "agimaestro_project_settings", {"project_key": "nope"})


# --- schedule status -----------------------------------------------------------------------------------------------

def test_schedule_status_reads_the_engine_schedules(env: dict[str, Any]) -> None:
    """ADR 0015 §4: the tool reads `engine_schedules` and the Engine's state, not the old Windows task."""
    from agi_maestro.engine import schedules

    schedules.sync_schedules(env["db"])

    res = _call(env, "agimaestro_schedule_status")

    assert res["engine"]["running"] is False and res["engine"]["pid"] is None
    assert res["count"] == 3
    by_id = {item["schedule_id"]: item for item in res["schedules"]}
    assert by_id["audit:svc1"]["kind"] == "audit"
    assert by_id["audit:svc1"]["project_key"] == "svc1"
    assert by_id["audit:svc1"]["cron"] == "0 4 * * 1"
    assert by_id["audit:svc1"]["description"] == "Every Monday at 04:00"
    assert by_id["audit:svc1"]["enabled"] is True
    assert by_id["model_sync"]["kind"] == "model_sync"
    assert by_id["model_sync"]["project_key"] is None
    assert by_id["maintenance"]["kind"] == "maintenance"
    assert by_id["maintenance"]["cron"] == "15 3 * * *"
    assert by_id["maintenance"]["description"] == "Every day at 03:15"


def test_schedule_status_is_empty_before_the_engine_ever_ran(env: dict[str, Any]) -> None:
    res = _call(env, "agimaestro_schedule_status")

    assert res["schedules"] == [] and res["count"] == 0
    assert res["engine"]["running"] is False


# --- quality report ------------------------------------------------------------------------------------------------

def test_quality_report_matches_the_cli_command(env: dict[str, Any]) -> None:
    from agi_maestro.verification import get_quality_report

    res = _call(env, "agimaestro_quality_report", {"project_key": "svc1"})

    assert res == get_quality_report(env["db"], project_key="svc1")
    assert res["run_count"] == 0 and res["history"] == []


# --- advisor turns -------------------------------------------------------------------------------------------------

def test_advisor_turns_lists_the_latest_turns_and_sessions(env: dict[str, Any]) -> None:
    advisor.record_turn(env["db"], advisor.AdvisorTurn(
        turn_id="TURN-1", created_at="2026-11-29T10:00:00+00:00", backend="claude", model="opus",
        question="What is broken?", answer="Two findings.", status="OK", cost_usd=0.03,
    ))
    advisor.record_session(env["db"], advisor.AdvisorSession(
        session_id="CHAT-1", started_at="2026-11-29T11:00:00+00:00", ended_at="2026-11-29T11:30:00+00:00",
        backend="claude", model="opus", exit_code=0, cwd=str(env["home"]),
    ))

    res = _call(env, "agimaestro_advisor_turns", {"limit": 5})

    assert [turn["turn_id"] for turn in res["turns"]] == ["TURN-1"]
    assert res["turns"][0]["question"] == "What is broken?" and res["turns"][0]["answer"] == "Two findings."
    assert res["turns"][0]["cost_usd"] == 0.03
    assert [session["session_id"] for session in res["sessions"]] == ["CHAT-1"]
    assert res["sessions"][0]["exit_code"] == 0


def test_advisor_turns_is_empty_on_a_fresh_database(env: dict[str, Any]) -> None:
    assert _call(env, "agimaestro_advisor_turns") == {"turns": [], "sessions": []}


# --- the status document -------------------------------------------------------------------------------------------

def test_get_status_reports_the_latest_weekly_advisor_report(env: dict[str, Any]) -> None:
    from agi_maestro.db import record_event

    with connect(env["db"]) as conn:
        record_event(conn, "WEEKLY_ADVISOR_REPORT",
                     details={"turn_id": "TURN-W", "path": "reports/weekly/20261129T040000Z-advisor-report.md",
                              "backend": "claude", "model": "opus"})
        conn.commit()

    res = _call(env, "agimaestro_get_status")

    assert res["weekly_advisor_report"]["turn_id"] == "TURN-W"
    assert res["weekly_advisor_report"]["path"].endswith("20261129T040000Z-advisor-report.md")
    assert res["weekly_advisor_report"]["created_at"]


def test_get_status_reports_no_weekly_advisor_report_yet(env: dict[str, Any]) -> None:
    assert _call(env, "agimaestro_get_status")["weekly_advisor_report"] is None
