"""ADR 0019 §2: the operation framework, the elevation window and the ten Routine operations.

Every test here is hermetic. The API tests start the real server in a thread on port 0 against a `tmp_path` home and
call it with `http.client`; the twin-database tests build a second database with the same seed and call the terminal
function on it, so "the GUI runs the terminal's own code path" is a comparison of rows and not a claim. No test starts
a real Engine, an agent CLI, a browser, Docker or a download, and no test sleeps: the clock is a seam.

What is pinned:

- the class of every family: `findings.decide` is `critical` with an APPLY and `routine` without one,
  `findings.unmerge` and `learning.undo` stay `routine` as ADR 0018 §3 made them, and every other family of ADR 0018
  §3 is `critical`; the preview answers `class` and `critical == (class != "routine")`;
- `/ui/api/ops/preview` and `/ui/api/ops/commit` are the decision routes' own mechanics, and the decision routes stay
  as their aliases;
- a `routine` family commits with the session alone, a `critical` one still needs the password, and the bearer token
  alone reaches neither route;
- the elevation window: it opens at sign-in, at a critical commit and at `POST /ui/api/elevate`, it is ten minutes on
  the moved clock, it closes at sign-out, at the lock and at the end of the session, and it never skips a critical
  commit's password; a wrong password at `elevate` counts into the same lock as sign-in;
- each of the ten Routine families: the preview says what will happen, and the commit leaves exactly the rows the
  terminal path leaves on a twin database (Engine, Docker, git and model calls faked);
- `jobs.resume` on a job that is not `NEEDS_ATTENTION` is `invalid` at the preview;
- `audit.start` refuses exactly what the MCP guard refuses;
- the alert of a failed verification carries the `verification.recover` operation, and the alerts whose fix is a
  screen alone carry none.
"""

from __future__ import annotations

import http.client
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import (
    alerts,
    audit_catalog,
    audit_launcher,
    cli,
    db as database,
    gui_auth,
    gui_decisions,
    maintenance,
    notifications,
    paths,
    verification,
)
from agi_maestro.db import connect, initialize
from agi_maestro.engine import api, jobs as queue, schedules
from agi_maestro.mcp_server import AuditorMCPDispatcher
from gui_setup import password_payload

PASSWORD = "mango-tuesday-42"
OTHER_PASSWORD = "walnut-friday-77"


@pytest.fixture(autouse=True)
def _cli_process_state() -> Any:
    """`cli.main()` pins process state: never let this file's terminal run reach the next test."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- the environment -------------------------------------------------------------------------------------------------

class _Clock:
    """A clock a test moves by hand: the sessions, the lock, the window and the preview tokens read it."""

    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: Any) -> None:
        self.now = self.now + timedelta(**kwargs)


def _seed(db_path: Path) -> None:
    """One project, one run ready for review, two findings, one learning rule, one schedule and two jobs.

    `F-1` is a plain verified finding and `F-M` is a merge survivor, so `findings.decide` and `findings.unmerge` both
    have a state to preview; `LR-1` gives `learning.undo` one. `JOB-PARK` is a `NEEDS_ATTENTION` maintenance job, so
    `jobs.resume` has something to requeue and the audit guards are not short-circuited by a parked audit; `JOB-DONE`
    is `SUCCEEDED`, so a resume of it is refused at the preview. `RUN-1` waits for review, so `audit.start` answers
    the guard's refusal until a test asks to replace it.
    """
    repo = db_path.parent / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    # The jobs are an hour old on the real clock, so `job_failed`'s fourteen-day window always holds them.
    recent = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    sources = [
        {
            "finding_id": "F-M",
            "role": "survivor",
            "origin": "agent",
            "evidence_class": "E2",
            "check_id": "BUG-LOGIC",
            "fingerprint": "fp-F-M",
            "lifecycle": "OPEN",
            "execution_eligible": 1,
            "tool_evidence_json": None,
            "repro_json": None,
        },
        {
            "finding_id": "F-S",
            "role": "merged",
            "origin": "tool",
            "evidence_class": "E1",
            "check_id": "BUG-LOGIC",
            "fingerprint": "fp-F-S",
            "lifecycle": "OPEN",
            "execution_eligible": 0,
            "tool_evidence_json": None,
            "repro_json": None,
        },
    ]
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('alpha', 'Alpha', ?, 'p-1')""",
            (str(repo),),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-1', 'alpha', 'READY_FOR_REVIEW')"
        )
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
                   severity, confidence, file_path, line_start, line_end, evidence, impact, recommendation,
                   lifecycle, verification_status, execution_eligible, remediation_safe,
                   evidence_validation_status, last_seen_run_id)
               VALUES('F-1', 'alpha', 'RUN-1', 'fp-F-1', 'Unbounded integer operation', 'V3', 'BUG-LOGIC', 'E2',
                      'HIGH', 'CONFIRMED', 'service.py', 10, 10, 'x', 'y', 'z', 'OPEN', 'VERIFIED', 1, 1,
                      'PASSED', 'RUN-1')"""
        )
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
                   severity, confidence, file_path, line_start, line_end, evidence, impact, recommendation,
                   lifecycle, verification_status, execution_eligible, remediation_safe,
                   evidence_validation_status, last_seen_run_id, merge_method, merged_sources_json)
               VALUES('F-M', 'alpha', 'RUN-1', 'fp-F-M', 'Unvalidated payload', 'V3', 'BUG-LOGIC', 'E2',
                      'HIGH', 'CONFIRMED', 'service.py', 30, 30, 'x', 'y', 'z', 'OPEN', 'VERIFIED', 1, 1,
                      'PASSED', 'RUN-1', 'family', ?)""",
            (json.dumps(sources),),
        )
        conn.execute(
            """INSERT INTO learning_rules(
                   rule_id, project_key, check_id, file_path, group_id, exemplar_text, exemplar_finding_id,
                   provider, model, threshold, dismissals, runs, applies, run_ids_json, first_dismissed_at,
                   last_dismissed_at, state)
               VALUES('LR-1', 'alpha', 'BUG-LOGIC', 'service.py', 'GRP-1', 'exemplar', 'F-1',
                      'deterministic', 'shingle', 0.3, 3, 2, 0, '["RUN-1","RUN-2"]',
                      '2026-12-01 10:00:00', '2026-12-02 10:00:00', 'ACTIVE')"""
        )
        conn.execute(
            """INSERT INTO engine_schedules(
                   schedule_id, kind, project_key, cron, payload_json, enabled, catch_up, user_owned,
                   next_run_at, last_run_at, last_job_id)
               VALUES('audit:alpha', 'audit', 'alpha', '0 4 * * 1', '{}', 1, 1, 0,
                      '2026-12-21 04:00:00', NULL, NULL)"""
        )
        conn.execute(
            """INSERT INTO engine_jobs(
                   job_id, kind, project_key, payload_json, state, priority, attempts, max_attempts,
                   error, created_at, updated_at, finished_at)
               VALUES('JOB-PARK', 'maintenance', NULL, '{}', 'NEEDS_ATTENTION', 0, 1, 3,
                      'The budget limit was reached', ?, ?, ?)""",
            (recent, recent, recent),
        )
        conn.execute(
            """INSERT INTO engine_jobs(
                   job_id, kind, project_key, payload_json, state, priority, attempts, max_attempts,
                   created_at, updated_at, finished_at)
               VALUES('JOB-DONE', 'maintenance', NULL, '{}', 'SUCCEEDED', 0, 1, 3, ?, ?, ?)""",
            (recent, recent, recent),
        )
        conn.commit()


def _twin_db(env: dict[str, Any], name: str) -> Path:
    """A second database with the same seed: the terminal path runs on it, and the rows are compared."""
    db_path = env["home"] / "database" / f"{name}.db"
    initialize(db_path)
    _seed(db_path)
    return db_path


def _rows(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


@pytest.fixture()
def env(tmp_path: Path) -> Any:
    """A throw-away database, its seed, and the real API server on it."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _seed(db_path)
    clock = _Clock()
    api.ensure_token(tmp_path)
    log: list[tuple[str, dict[str, Any]]] = []
    server = api.start_server(
        home=tmp_path, db_path=db_path, clock=clock, log=lambda event, **fields: log.append((event, fields))
    )
    environment = {
        "home": tmp_path,
        "db": db_path,
        "server": server,
        "clock": clock,
        "cookie": _cookie(server),
        "log": log,
    }
    try:
        yield environment
    finally:
        server.stop()


# --- HTTP helpers ----------------------------------------------------------------------------------------------------

def _request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    cookie: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One request with `http.client`; the headers come back lower-cased."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": f"127.0.0.1:{server.port}"}
        if cookie is not None:
            sent["Cookie"] = cookie
        if body is not None:
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        raw = response.read()
        return response.status, {name.lower(): value for name, value in response.getheaders()}, raw
    finally:
        connection.close()


def _json(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8")) if raw else None


def _origin(server: api.EngineApi) -> str:
    return f"http://127.0.0.1:{server.port}"


def _gui_post(
    server: api.EngineApi,
    path: str,
    payload: Any,
    *,
    cookie: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    """One `/ui/api` POST with the same-origin `Origin` and the custom header."""
    sent = {"Origin": _origin(server), "X-AGI-Maestro": "1"}
    sent.update(headers or {})
    status, response_headers, raw = _request(
        server, "POST", path, cookie=cookie, headers=sent, body=json.dumps(payload).encode("utf-8")
    )
    return status, response_headers, _json(raw)


def _get(server: api.EngineApi, path: str, *, cookie: str | None = None) -> tuple[int, Any]:
    status, _, raw = _request(server, "GET", path, cookie=cookie)
    return status, _json(raw)


def _cookie(server: api.EngineApi, password: str = PASSWORD) -> str:
    """Set the GUI password on the first call and sign in on the next, and answer the `Cookie` header."""
    status, headers, raw = _request(
        server,
        "POST",
        "/ui/api/password",
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps(password_payload(server.home, password)).encode("utf-8"),
    )
    if status == 409:
        status, headers, raw = _request(
            server,
            "POST",
            "/ui/api/session",
            headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
            body=json.dumps({"password": password}).encode("utf-8"),
        )
    assert status == 200, raw
    return headers["set-cookie"].split(";", 1)[0]


def _preview(env: dict[str, Any], family: str, payload: Any, *, cookie: str | None = None) -> dict[str, Any]:
    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": family, "payload": payload},
        cookie=cookie or env["cookie"],
    )
    assert status == 200, body
    return body


def _preview_status(
    env: dict[str, Any], family: str, payload: Any, *, cookie: str | None = None
) -> tuple[int, Any]:
    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": family, "payload": payload},
        cookie=cookie or env["cookie"],
    )
    return status, body


def _commit(
    env: dict[str, Any],
    family: str,
    payload: Any,
    token: Any,
    *,
    password: Any = None,
    cookie: str | None = None,
    path: str = "/ui/api/ops/commit",
) -> tuple[int, Any]:
    body: dict[str, Any] = {"family": family, "payload": payload, "preview_token": token}
    if password is not None:
        body["password"] = password
    status, _, answer = _gui_post(env["server"], path, body, cookie=cookie or env["cookie"])
    return status, answer


def _commit_ok(env: dict[str, Any], family: str, payload: Any, **kwargs: Any) -> dict[str, Any]:
    """Preview and commit one family with the session alone, and answer the commit's result."""
    preview = _preview(env, family, payload)
    status, answer = _commit(env, family, payload, preview["preview_token"], **kwargs)
    assert status == 200, answer
    return answer["result"]


def _state(env: dict[str, Any], cookie: str | None = None) -> dict[str, Any]:
    status, body = _get(env["server"], "/ui/api/state", cookie=cookie or env["cookie"])
    assert status == 200, body
    return body


def _elevate(env: dict[str, Any], password: Any, *, cookie: str | None = None) -> tuple[int, Any]:
    status, _, body = _gui_post(
        env["server"], "/ui/api/elevate", {"password": password}, cookie=cookie or env["cookie"]
    )
    return status, body


# --- the classes -----------------------------------------------------------------------------------------------------

def test_every_family_answers_a_class_and_a_critical_flag(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0019 §2.1: the preview names the class, and `critical` stays `class != "routine"`."""
    # The prune's preview runs the command's own dry run, which probes the container runtime: the program's own
    # switch answers "no runtime" without calling any CLI. The notify preview reads a fixed configuration.
    monkeypatch.setenv("AGI_MAESTRO_SKIP_DOCKER", "1")
    # The pass reads `[retention]` from the program's own file: a fixed empty table keeps this test off it.
    monkeypatch.setattr("agi_maestro.paths.load_config", lambda *args, **kwargs: {})
    monkeypatch.setattr(
        notifications,
        "settings_from_config",
        lambda *args, **kwargs: notifications.NotificationSettings(desktop=True, webhook=False),
    )
    payloads = {
        "findings.decide": {"run_id": "RUN-1", "decisions": [{"finding_id": "F-1", "decision": "DEFER"}]},
        "findings.unmerge": {"finding_id": "F-1"},
        "learning.undo": {"rule_id": "LR-1"},
        "execution.authorize": {"project_key": "alpha"},
        "execution.resume": {"exec_id": "EXEC-1"},
        "project.settings": {"project_key": "alpha", "changes": {"approval_mode": "strict"}},
        "config.set": {"key": "engine.max_jobs", "value": 2},
        "config.reset": {"key": "engine.max_jobs"},
        "routing.proposal.approve": {"version_id": "RT-1"},
        "routing.proposal.reject": {"version_id": "RT-1"},
        "routing.restore": {"version_id": "RT-1"},
        "routing.deactivate": {},
        "routing.auto_approve": {"state": "on"},
        "rubrics.approve": {"project_key": "alpha"},
        "rubrics.revoke": {"project_key": "alpha"},
        "suppressions.approve": {"project_key": "alpha"},
        "suppressions.revoke": {"project_key": "alpha"},
        "learning.disable": {},
        "learning.enable": {},
        "delivery.start": {"project_key": "alpha", "exec_id": "EXEC-1"},
        "audit.start": {"project_key": "alpha"},
        "schedule.run_now": {"schedule_id": "audit:alpha"},
        "jobs.cancel": {"job_id": "JOB-PARK"},
        "jobs.resume": {"job_id": "JOB-PARK"},
        "verification.recover": {"project_key": "alpha", "run_id": "RUN-1", "action": "requeue"},
        "maintenance.backup": {},
        "maintenance.integrity_check": {},
        "maintenance.prune": {"dry_run": True},
        "notify.test": {},
        "gui.logout_all": {},
        "config.set_table": {"table": "rubrics", "value": []},
        "schedule.set": {"schedule_id": "audit:alpha", "cron": "0 6 * * 2"},
        "schedule.enable": {"schedule_id": "audit:alpha"},
        "schedule.disable": {"schedule_id": "audit:alpha"},
        "project.register": {"key": "beta", "path": "/nope/does/not/exist"},
        "project.remove": {"project_key": "alpha"},
        "apply_policy.set": {"project_key": "alpha", "enable": True},
        "apply_policy.remove": {"project_key": "alpha"},
        "advisor.set": {"backend": "claude"},
        # The quota-spending model operations and the Engine's control (ADR 0019 §2, part 5): this seed has no
        # catalogue, no discovery snapshot and no approval, so most of them are `invalid` here; the class is what a
        # preview that answers names.
        "models.sync": {"probe": True, "measure": True},
        "models.measure": {},
        "models.probe": {},
        "models.research": {},
        "models.evidence": {},
        "models.setup": {},
        "models.propose": {},
        "models.review": {},
        "models.dispatch": {"task_type": "ROUTINE_VERIFICATION", "prompt": "Read the ledger module."},
        "remediations.replan": {"project_key": "alpha", "run_id": "RUN-1"},
        "execution.start": {"project_key": "alpha"},
        "engine.restart": {},
        "engine.stop": {},
        # The Off-machine and install families (ADR 0019 §2.1, part 6a): each payload is refused before the preview
        # reaches a container runtime, an Ollama runtime or a client CLI, so this seed probes no machine.
        "tools.pull": {"tools": "gitleaks"},
        "embeddings.set": {"provider": "nope"},
        # The remote provider of ADR 0021 §2: an unknown preset and a missing provider are refused before the preview
        # reaches a provider, so this seed sends nothing.
        "embeddings.provider_set": {"name": "work", "preset": "nope", "key": "x"},
        "embeddings.provider_remove": {},
        "engine.install": {"shortcut": "yes"},
        "engine.uninstall": {},
        "mcp.register": {"client": "nope"},
        "mcp.revoke": {"name": "nobody"},
        # The repository's code and runtime (ADR 0019 §2.1 and §2.2, part 6b): each payload is refused before the
        # preview reaches a container runtime, a sandbox or a benchmark, so this seed probes no machine.
        "context.set": {"project": "alpha", "context": {"image": "x"}},
        "context.remove": {"project": "alpha"},
        "context.check": {"project": "alpha"},
        "runtime.add": {"project": "alpha", "source": "nope"},
        "runtime.remove": {"project": "alpha", "id": 99},
        "runtime.exposure": {"project": "alpha", "exposure": "nope"},
        "bench.run": {"project": "alpha"},
        "runtime.pull": {"project": "alpha"},
        "schedule.run_all": {},
        "maintenance.recover": {},
        "maintenance.verify_backup": {},
        # The off-machine sends and the credentials (ADR 0019 §2.1 and §2.4, part 6c): each payload is refused before
        # the preview reaches `gh` or writes a secret, so this seed calls nothing and stores nothing.
        "report.upload": {"run_id": "RUN-NOPE"},
        "advisories.export": {"run_id": "RUN-NOPE"},
        "notify.webhook_set": {"url": "http://nope.example.com/hook"},
        "notify.webhook_remove": {},
        "engine.rotate_token": {},
        # The two ways the owner edits the routing table by hand (ADR 0011 §11): the preview of the pins reads
        # config.toml and writes nothing, and the manual table needs an active table this seed does not have.
        "routing.pins.set": {"pins": {"CRITICAL": ["agy:gemini-4-neon-high"]}},
        "routing.table.apply": {"tiers": {"ENTRY": ["agy:gemini-4-hydrogen-medium"]}},
        # The program's own upkeep and updates (ADR 0025 §5, §6): a preview asks no origin and starts nothing.
        "upkeep.undo": {"action_id": "UPK-NOPE"},
        "upkeep.run": {},
        "update.check": {},
        "update.install": {},
    }
    assert set(payloads) == set(gui_decisions.ALL_FAMILIES)
    for family, payload in payloads.items():
        status, body = _preview_status(env, family, payload)
        # A family whose state this seed does not have is `invalid`; the class is what a preview that answers names.
        if status != 200:
            assert status == 400, (family, body)
            assert "Unknown decision family" not in body["message"], (family, body)
            continue
        assert body["class"] in gui_decisions.CLASSES, (family, body)
        assert body["critical"] is (body["class"] != gui_decisions.CLASS_ROUTINE), (family, body)


def test_the_class_of_each_family_is_the_one_adr_0019_gives_it() -> None:
    """The static table: the decisions of ADR 0018 §3, and the Routine operations of ADR 0019 §2.1."""
    routine = {
        "findings.unmerge",
        "learning.undo",
        "audit.start",
        "schedule.run_now",
        "jobs.cancel",
        "jobs.resume",
        "verification.recover",
        "maintenance.backup",
        "maintenance.integrity_check",
        "maintenance.prune",
        "notify.test",
        "gui.logout_all",
        "runtime.pull",
        "schedule.run_all",
        "maintenance.recover",
        "maintenance.verify_backup",
        # ADR 0025 §6: undoing one action, running the pass now and asking the origin change nothing that matters.
        "upkeep.undo",
        "upkeep.run",
        "update.check",
    }
    assert set(gui_decisions.OPERATION_FAMILIES) == routine - {"findings.unmerge", "learning.undo"}
    assert (
        set(gui_decisions.FAMILIES)
        | set(gui_decisions.OPERATION_FAMILIES)
        | set(gui_decisions.SETTINGS_FAMILIES)
        | set(gui_decisions.MODEL_FAMILIES)
        | set(gui_decisions.ENGINE_FAMILIES)
        | set(gui_decisions.UPDATE_FAMILIES)
        | set(gui_decisions.OFFMACHINE_FAMILIES)
        | set(gui_decisions.REPOSITORY_FAMILIES)
        | set(gui_decisions.SEND_FAMILIES)
        == set(gui_decisions.ALL_FAMILIES)
    )
    assert set(gui_decisions.OPERATION_LABELS) == set(gui_decisions.ALL_FAMILIES)
    assert gui_decisions.CLASSES == ("routine", "critical", "offmachine")


def test_the_decisions_adr_0018_left_to_the_session_are_routine(env: dict[str, Any]) -> None:
    """`findings.unmerge` and `learning.undo` need only the session, exactly as ADR 0018 §3 made them."""
    unmerge = _preview(env, "findings.unmerge", {"finding_id": "F-M"})
    undo = _preview(env, "learning.undo", {"rule_id": "LR-1"})

    assert unmerge["class"] == gui_decisions.CLASS_ROUTINE
    assert unmerge["critical"] is False
    assert undo["class"] == gui_decisions.CLASS_ROUTINE
    assert undo["critical"] is False


def test_findings_decide_is_routine_without_an_apply_and_critical_with_one(env: dict[str, Any]) -> None:
    without = _preview(
        env, "findings.decide", {"run_id": "RUN-1", "decisions": [{"finding_id": "F-1", "decision": "DEFER"}]}
    )
    with_apply = _preview(
        env, "findings.decide", {"run_id": "RUN-1", "decisions": [{"finding_id": "F-1", "decision": "APPLY"}]}
    )

    assert without["class"] == gui_decisions.CLASS_ROUTINE
    assert without["critical"] is False
    assert with_apply["class"] == gui_decisions.CLASS_CRITICAL
    assert with_apply["critical"] is True


# --- the routes ------------------------------------------------------------------------------------------------------

def test_the_ops_routes_are_the_decision_routes(env: dict[str, Any]) -> None:
    """ADR 0019 §2.7: the same body, the same answers and the same registry; the decision routes stay as aliases."""
    payload = {"family": "jobs.cancel", "payload": {"job_id": "JOB-PARK"}}

    status, _, ops = _gui_post(env["server"], "/ui/api/ops/preview", payload, cookie=env["cookie"])
    assert status == 200, ops
    status, _, decisions = _gui_post(env["server"], "/ui/api/decisions/preview", payload, cookie=env["cookie"])
    assert status == 200, decisions

    assert ops["family"] == decisions["family"] == "jobs.cancel"
    assert ops["class"] == decisions["class"] == gui_decisions.CLASS_ROUTINE
    assert ops["title"] == decisions["title"]
    assert ops["items"] == decisions["items"]
    assert ops["warnings"] == decisions["warnings"]
    assert ops["critical"] == decisions["critical"] is False


def test_a_routine_family_commits_with_the_session_alone(env: dict[str, Any]) -> None:
    preview = _preview(env, "jobs.cancel", {"job_id": "JOB-PARK"})

    status, answer = _commit(env, "jobs.cancel", {"job_id": "JOB-PARK"}, preview["preview_token"])

    assert status == 200, answer
    assert answer["result"]["state"] == queue.CANCELLED
    # No password was asked, and none was counted.
    assert gui_auth.attempts_left(env["home"]) == gui_auth.MAX_ATTEMPTS


def test_a_critical_family_still_needs_the_password(env: dict[str, Any]) -> None:
    payload = {"run_id": "RUN-1", "decisions": [{"finding_id": "F-1", "decision": "APPLY"}]}
    preview = _preview(env, "findings.decide", payload)
    assert preview["class"] == gui_decisions.CLASS_CRITICAL

    status, answer = _commit(env, "findings.decide", payload, preview["preview_token"])
    assert status == 401
    assert answer["error"] == "password_required"

    status, answer = _commit(env, "findings.decide", payload, preview["preview_token"], password=PASSWORD)
    assert status == 200, answer


def test_the_bearer_token_alone_reaches_no_ops_route(env: dict[str, Any]) -> None:
    token = api.read_token(env["home"])
    assert token
    payload = {"family": "jobs.cancel", "payload": {"job_id": "JOB-PARK"}}

    status, _, body = _gui_post(
        env["server"], "/ui/api/ops/preview", payload, headers={"Authorization": f"Bearer {token}"}
    )
    assert status == 401
    assert body["error"] == "A GUI session is required."

    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/commit",
        {**payload, "preview_token": "0.x"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert status == 401
    assert body["error"] == "A GUI session is required."
    # Nothing was cancelled.
    assert _rows(env["db"], "SELECT state FROM engine_jobs WHERE job_id='JOB-PARK'")[0]["state"] == (
        queue.NEEDS_ATTENTION
    )


def test_an_ops_route_is_not_under_api_v1(env: dict[str, Any]) -> None:
    token = api.read_token(env["home"])
    status, _, _ = _request(
        env["server"],
        "POST",
        "/api/v1/ops/preview",
        headers={"Authorization": f"Bearer {token}"},
        body=json.dumps({"family": "jobs.cancel", "payload": {"job_id": "JOB-PARK"}}).encode("utf-8"),
    )

    assert status == 404


# --- the elevation window (ADR 0019 §2.2) ----------------------------------------------------------------------------

def test_the_window_opens_at_sign_in_and_lasts_ten_minutes(env: dict[str, Any]) -> None:
    state = _state(env)

    assert state["elevated_until"] is not None
    until = datetime.fromisoformat(state["elevated_until"])
    assert until == env["clock"].now + timedelta(seconds=gui_auth.ELEVATION_SECONDS)

    env["clock"].advance(minutes=9)
    assert _state(env)["elevated_until"] is not None

    env["clock"].advance(minutes=2)
    assert _state(env)["elevated_until"] is None


def test_the_window_opens_at_a_critical_commit(env: dict[str, Any]) -> None:
    """A correct password at a critical commit opens the window, and the commit still asked for it."""
    env["clock"].advance(minutes=11)
    assert _state(env)["elevated_until"] is None
    payload = {"run_id": "RUN-1", "decisions": [{"finding_id": "F-1", "decision": "APPLY"}]}
    preview = _preview(env, "findings.decide", payload)

    status, answer = _commit(env, "findings.decide", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, answer
    assert _state(env)["elevated_until"] is not None


def test_the_window_does_not_skip_a_critical_commits_password(env: dict[str, Any]) -> None:
    """The window is for the advisor's cards and acting turns; a critical commit asks every time."""
    assert _state(env)["elevated_until"] is not None
    payload = {"run_id": "RUN-1", "decisions": [{"finding_id": "F-1", "decision": "APPLY"}]}
    preview = _preview(env, "findings.decide", payload)

    status, answer = _commit(env, "findings.decide", payload, preview["preview_token"])

    assert status == 401
    assert answer["error"] == "password_required"
    assert _rows(env["db"], "SELECT COUNT(*) AS n FROM decisions")[0]["n"] == 0


def test_the_window_opens_at_elevate(env: dict[str, Any]) -> None:
    env["clock"].advance(minutes=11)
    assert _state(env)["elevated_until"] is None

    status, body = _elevate(env, PASSWORD)

    assert status == 200, body
    assert body["elevated_until"] is not None
    assert _state(env)["elevated_until"] == body["elevated_until"]


def test_elevate_needs_a_session(env: dict[str, Any]) -> None:
    status, _, body = _gui_post(env["server"], "/ui/api/elevate", {"password": PASSWORD})

    assert status == 401
    assert body["error"] == "A GUI session is required."


def test_elevate_needs_a_password(env: dict[str, Any]) -> None:
    status, _, body = _gui_post(env["server"], "/ui/api/elevate", {}, cookie=env["cookie"])

    assert status == 400
    assert body["error"] == "password is required."


def test_a_wrong_password_at_elevate_counts_into_the_lock(env: dict[str, Any]) -> None:
    answers = [_elevate(env, f"wrong-one-{index}") for index in range(gui_auth.MAX_ATTEMPTS)]

    assert [status for status, _ in answers] == [403, 403, 403, 403, 423]
    assert [body["attempts_left"] for _, body in answers[:4]] == [4, 3, 2, 1]
    assert answers[-1][1]["error"] == "locked"
    assert answers[-1][1]["locked_until"]
    # The same persisted counter as sign-in, and the outbox recorded the lock.
    assert gui_auth.attempts_left(env["home"]) == 0
    assert gui_auth.locked_until(env["home"], clock=env["clock"]) is not None
    events = [row["event"] for row in _rows(env["db"], "SELECT event FROM notification_outbox ORDER BY notification_id")]
    assert notifications.GUI_LOCKED in events


def test_the_window_closes_at_sign_out(env: dict[str, Any]) -> None:
    assert _state(env)["elevated_until"] is not None

    status, _, _ = _gui_post(env["server"], "/ui/api/logout", {}, cookie=env["cookie"])

    assert status == 200
    assert _state(env)["signed_in"] is False
    assert _state(env)["elevated_until"] is None


def test_the_window_closes_at_the_lock(env: dict[str, Any]) -> None:
    assert _state(env)["elevated_until"] is not None

    for index in range(gui_auth.MAX_ATTEMPTS):
        status, _, _ = _gui_post(
            env["server"], "/ui/api/session", {"password": f"wrong-one-{index}"}, cookie=None
        )
        assert status in (401, 423)
    assert gui_auth.locked_until(env["home"], clock=env["clock"]) is not None

    assert _state(env)["elevated_until"] is None


def test_the_window_closes_when_the_session_ends(env: dict[str, Any]) -> None:
    """`gui --logout-all` bumps the epoch, so the session and its window are gone at the next request."""
    assert _state(env)["elevated_until"] is not None

    gui_auth.logout_all(env["home"])

    state = _state(env)
    assert state["signed_in"] is False
    assert state["elevated_until"] is None


def test_the_window_belongs_to_one_session(env: dict[str, Any]) -> None:
    other = _cookie(env["server"], PASSWORD)
    assert other != env["cookie"]
    env["clock"].advance(minutes=11)
    assert _state(env)["elevated_until"] is None
    assert _state(env, other)["elevated_until"] is None

    status, body = _elevate(env, PASSWORD, cookie=other)

    assert status == 200, body
    # The second session's password opened its own window and left the first one closed.
    assert _state(env)["elevated_until"] is None
    assert _state(env, other)["elevated_until"] is not None


# --- audit.start -----------------------------------------------------------------------------------------------------

def test_the_audit_start_preview_names_the_project_and_the_profile(env: dict[str, Any]) -> None:
    preview = _preview(env, "audit.start", {"project_key": "alpha"})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    kinds = [item["kind"] for item in preview["items"]]
    assert kinds == ["project", "profile"]
    assert preview["items"][0]["id"] == "alpha"
    assert preview["items"][0]["label"] == "Alpha"
    default = audit_catalog.default_profile_name()
    assert preview["items"][1]["id"] == default
    assert default in preview["title"]


def test_the_audit_start_preview_warns_when_a_waiting_report_is_replaced(env: dict[str, Any]) -> None:
    plain = _preview(env, "audit.start", {"project_key": "alpha"})
    replacing = _preview(env, "audit.start", {"project_key": "alpha", "replace_pending_report": True})

    assert not any("RUN-1" in warning for warning in plain["warnings"])
    assert any("RUN-1" in warning for warning in replacing["warnings"])


def test_the_audit_start_preview_refuses_an_unknown_project(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "audit.start", {"project_key": "nowhere"})

    assert status == 400
    assert body["error"] == "invalid"
    assert "not registered" in body["message"]


def test_the_audit_start_preview_refuses_an_unknown_profile(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "audit.start", {"project_key": "alpha", "profile": "no-such-profile"})

    assert status == 400
    assert body["error"] == "invalid"


def test_audit_start_refuses_exactly_what_the_mcp_guard_refuses(env: dict[str, Any]) -> None:
    """The same guarded path as `agimaestro_audit_now`: the same refusal, field for field."""
    twin = _twin_db(env, "twin-audit-refusal")
    twin_dispatcher = AuditorMCPDispatcher(db_path=twin, app_home=env["home"])

    preview = _preview(env, "audit.start", {"project_key": "alpha"})
    status, answer = _commit(env, "audit.start", {"project_key": "alpha"}, preview["preview_token"])
    assert status == 200, answer
    tool = twin_dispatcher.call_tool("agimaestro_audit_now", {"project_key": "alpha"})

    assert answer["result"]["status"] == tool["status"] == "REPORT_WAITING_FOR_REVIEW"
    assert answer["result"]["run_id"] == tool["run_id"] == "RUN-1"
    assert answer["result"]["hint"] == tool["hint"]
    # Neither surface queued a job.
    assert _rows(env["db"], "SELECT COUNT(*) AS n FROM engine_jobs WHERE kind='audit' AND state='QUEUED'")[0]["n"] == 0
    assert _rows(twin, "SELECT COUNT(*) AS n FROM engine_jobs WHERE kind='audit' AND state='QUEUED'")[0]["n"] == 0


def test_the_audit_start_family_commits_exactly_as_the_terminal_path_does(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The commit queues the same job `audit_launcher.start_audit_now` queues, with the trigger `api`."""
    twin = _twin_db(env, "twin-audit-start")
    monkeypatch.setattr(audit_launcher, "_ensure_engine", lambda *args, **kwargs: None)

    result = _commit_ok(env, "audit.start", {"project_key": "alpha", "replace_pending_report": True})
    expected = audit_launcher.start_audit_now(
        twin, env["home"], project_key="alpha", replace_pending_report=True, trigger=audit_launcher.API_TRIGGER
    )

    assert result["status"] == expected["status"] == "STARTED"
    assert result["project_key"] == expected["project_key"] == "alpha"
    assert result["replaces_run_id"] == expected["replaces_run_id"] == "RUN-1"
    assert result["chat_audits_left_today"] == expected["chat_audits_left_today"]
    columns = "kind, project_key, state, payload_json"
    assert _rows(env["db"], f"SELECT {columns} FROM engine_jobs WHERE kind='audit' AND state='QUEUED'") == _rows(
        twin, f"SELECT {columns} FROM engine_jobs WHERE kind='audit' AND state='QUEUED'"
    )
    payload = json.loads(
        _rows(env["db"], "SELECT payload_json FROM engine_jobs WHERE kind='audit' AND state='QUEUED'")[0][
            "payload_json"
        ]
    )
    assert payload["trigger"] == audit_launcher.API_TRIGGER
    assert payload["replace_pending_report"] is True


# --- schedule.run_now ------------------------------------------------------------------------------------------------

def test_the_schedule_preview_names_the_schedule_and_its_cron(env: dict[str, Any]) -> None:
    preview = _preview(env, "schedule.run_now", {"schedule_id": "audit:alpha"})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    assert preview["items"][0]["id"] == "audit:alpha"
    assert "0 4 * * 1" in preview["items"][0]["detail"]
    assert preview["items"][0]["after"] == "one job queued now"


def test_the_schedule_preview_refuses_an_unknown_schedule(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "schedule.run_now", {"schedule_id": "audit:nowhere"})

    assert status == 400
    assert body["error"] == "invalid"
    assert "Unknown schedule" in body["message"]


def test_the_schedule_family_commits_exactly_as_the_terminal_path_does(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    twin = _twin_db(env, "twin-schedule")
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", lambda *args, **kwargs: None)

    result = _commit_ok(env, "schedule.run_now", {"schedule_id": "audit:alpha"})
    expected = schedules.run_now_document(twin, env["home"], "audit:alpha")

    assert result["status"] == expected["status"] == "STARTED"
    assert result["schedule_id"] == expected["schedule_id"] == "audit:alpha"
    assert result["deduplicated"] == expected["deduplicated"] is False
    assert result["job"]["kind"] == expected["job"]["kind"] == "audit"
    assert result["job"]["project_key"] == expected["job"]["project_key"] == "alpha"
    columns = "kind, project_key, state, dedupe_key, schedule_id, payload_json"
    assert _rows(env["db"], f"SELECT {columns} FROM engine_jobs WHERE kind='audit' AND state='QUEUED'") == _rows(
        twin, f"SELECT {columns} FROM engine_jobs WHERE kind='audit' AND state='QUEUED'"
    )
    # The next occurrence is not moved by a run-now, on either surface.
    assert _rows(env["db"], "SELECT next_run_at FROM engine_schedules") == _rows(
        twin, "SELECT next_run_at FROM engine_schedules"
    )
    # Each surface recorded the job it queued and the moment it ran; the two jobs are their own.
    gui_row = _rows(env["db"], "SELECT last_job_id, last_run_at FROM engine_schedules")[0]
    twin_row = _rows(twin, "SELECT last_job_id, last_run_at FROM engine_schedules")[0]
    assert gui_row["last_job_id"] and twin_row["last_job_id"]
    assert gui_row["last_job_id"] != twin_row["last_job_id"]
    assert gui_row["last_run_at"] and twin_row["last_run_at"]


def test_the_schedule_preview_warns_when_the_queue_already_holds_the_job(env: dict[str, Any]) -> None:
    _commit_ok(env, "schedule.run_now", {"schedule_id": "audit:alpha"})

    preview = _preview(env, "schedule.run_now", {"schedule_id": "audit:alpha"})

    assert any("already holds job" in warning for warning in preview["warnings"])


# --- jobs.cancel -----------------------------------------------------------------------------------------------------

def test_the_cancel_preview_names_the_job_and_what_cancelling_does(env: dict[str, Any]) -> None:
    preview = _preview(env, "jobs.cancel", {"job_id": "JOB-PARK"})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    assert preview["items"][0]["id"] == "JOB-PARK"
    assert preview["items"][0]["before"] == queue.NEEDS_ATTENTION
    assert "cancelled now" in preview["items"][0]["after"]


def test_the_cancel_preview_refuses_an_unknown_job(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "jobs.cancel", {"job_id": "JOB-NOWHERE"})

    assert status == 400
    assert body["error"] == "invalid"
    assert "Unknown job" in body["message"]


def test_the_cancel_family_commits_exactly_as_the_terminal_path_does(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-cancel")

    result = _commit_ok(env, "jobs.cancel", {"job_id": "JOB-PARK"})
    expected = queue.cancel(twin, "JOB-PARK", home=env["home"])

    # The GUI's database also holds the notify job that setting the GUI password queued; the twin never signed in.
    assert result["state"] == expected["state"] == queue.CANCELLED
    columns = "job_id, state, cancel_requested"
    assert _rows(env["db"], f"SELECT {columns} FROM engine_jobs WHERE kind != 'notify' ORDER BY job_id") == _rows(
        twin, f"SELECT {columns} FROM engine_jobs WHERE kind != 'notify' ORDER BY job_id"
    )
    # Both recorded a finish time; the two are the wall clock's, not the injected one's.
    assert all(
        row["finished_at"]
        for row in _rows(env["db"], "SELECT finished_at FROM engine_jobs WHERE job_id='JOB-PARK'")
    )


# --- jobs.resume -----------------------------------------------------------------------------------------------------

def test_the_resume_preview_names_the_reason_the_job_waits(env: dict[str, Any]) -> None:
    preview = _preview(env, "jobs.resume", {"job_id": "JOB-PARK"})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    assert preview["items"][0]["id"] == "JOB-PARK"
    assert "The budget limit was reached" in preview["items"][0]["detail"]
    assert preview["items"][0]["after"] == queue.QUEUED
    assert preview["warnings"]


def test_resuming_a_job_that_is_not_needs_attention_is_invalid_at_preview(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "jobs.resume", {"job_id": "JOB-DONE"})

    assert status == 400
    assert body["error"] == "invalid"
    assert "there is nothing to resume" in body["message"]
    # Nothing was requeued.
    assert _rows(env["db"], "SELECT state FROM engine_jobs WHERE job_id='JOB-DONE'")[0]["state"] == queue.SUCCEEDED


def test_resuming_an_unknown_job_is_invalid_at_preview(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "jobs.resume", {"job_id": "JOB-NOWHERE"})

    assert status == 400
    assert body["error"] == "invalid"
    assert "Unknown job" in body["message"]


def test_the_resume_family_commits_exactly_as_the_terminal_path_does(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-resume")

    result = _commit_ok(env, "jobs.resume", {"job_id": "JOB-PARK"})
    expected = queue.resume(twin, "JOB-PARK", home=env["home"])

    # The GUI's database also holds the notify job that setting the GUI password queued; the twin never signed in.
    assert result["state"] == expected["state"] == queue.QUEUED
    columns = "job_id, kind, payload_json, state, error, result_json, not_before, cancel_requested"
    assert _rows(env["db"], f"SELECT {columns} FROM engine_jobs WHERE kind != 'notify' ORDER BY job_id") == _rows(
        twin, f"SELECT {columns} FROM engine_jobs WHERE kind != 'notify' ORDER BY job_id"
    )


# --- verification.recover --------------------------------------------------------------------------------------------

def _verification_seed(db_path: Path) -> None:
    """A verification run and its queue row, in the state a crashed worker leaves behind."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO audit_snapshots(
                   snapshot_id, run_id, project_key, repo_path, base_commit_sha, working_tree_hash, file_hashes_json)
               VALUES('SNAP-1', 'RUN-1', 'alpha', ?, 'UNCOMMITTED_WORKTREE', '', '{}')""",
            (str(db_path.parent / "repo"),),
        )
        conn.execute(
            """INSERT INTO audit_verification_runs(
                   verification_run_id, audit_run_id, project_key, snapshot_id, base_commit_sha, status,
                   verifier_conversation_id, idempotency_key)
               VALUES('VRUN-1', 'RUN-1', 'alpha', 'SNAP-1', 'UNCOMMITTED_WORKTREE', 'FAILED',
                      'conv-verifier-1', 'IDEM-VRUN-1')"""
        )
        conn.execute(
            """INSERT INTO verification_dispatch_queue(
                   job_id, verification_run_id, audit_run_id, project_key, snapshot_id, status,
                   idempotency_key, attempt_count, max_attempts, last_error_code, last_error_message)
               VALUES('VJOB-1', 'VRUN-1', 'RUN-1', 'alpha', 'SNAP-1', 'FAILED', 'IDEM-VJOB-1', 1, 3,
                      'WORKER_EXCEPTION', 'the worker exited 1')"""
        )
        conn.execute("UPDATE audit_runs SET status='VERIFICATION_PENDING' WHERE run_id='RUN-1'")
        conn.commit()


def test_the_recover_preview_names_the_run_and_the_action(env: dict[str, Any]) -> None:
    _verification_seed(env["db"])

    preview = _preview(
        env, "verification.recover", {"project_key": "alpha", "run_id": "RUN-1", "action": "requeue"}
    )

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    kinds = [item["kind"] for item in preview["items"]]
    assert kinds == ["run", "verification", "queue"]
    assert preview["items"][0]["id"] == "RUN-1"
    assert preview["items"][1]["id"] == "VRUN-1"
    assert preview["items"][2]["before"] == "FAILED"
    assert preview["items"][2]["after"] == "QUEUED for a fresh dispatch"
    assert "WORKER_EXCEPTION" in preview["items"][2]["detail"]


def test_the_recover_preview_refuses_an_unknown_action(env: dict[str, Any]) -> None:
    _verification_seed(env["db"])

    status, body = _preview_status(
        env, "verification.recover", {"project_key": "alpha", "run_id": "RUN-1", "action": "block"}
    )

    assert status == 400
    assert body["error"] == "invalid"
    assert "action must be one of" in body["message"]


def test_the_recover_preview_refuses_a_run_without_a_verification(env: dict[str, Any]) -> None:
    status, body = _preview_status(
        env, "verification.recover", {"project_key": "alpha", "run_id": "RUN-1", "action": "requeue"}
    )

    assert status == 400
    assert body["error"] == "invalid"
    assert "No verification run" in body["message"]


def test_the_recover_preview_needs_a_conversation_to_attach(env: dict[str, Any]) -> None:
    _verification_seed(env["db"])

    status, body = _preview_status(
        env, "verification.recover", {"project_key": "alpha", "run_id": "RUN-1", "action": "attach-conversation"}
    )

    assert status == 400
    assert body["error"] == "invalid"
    assert "conversation_id" in body["message"]


def test_the_recover_family_commits_exactly_as_the_terminal_path_does(env: dict[str, Any]) -> None:
    _verification_seed(env["db"])
    twin = _twin_db(env, "twin-recover")
    _verification_seed(twin)

    result = _commit_ok(
        env, "verification.recover", {"project_key": "alpha", "run_id": "RUN-1", "action": "requeue"}
    )
    expected = verification.recover_verification_job(
        twin, project_key="alpha", audit_run_id="RUN-1", action="requeue"
    )

    assert result["status"] == expected["status"]
    # A requeue opens a fresh verification run whose id carries a random suffix: both paths name the same run.
    assert result["verification_run_id"].startswith("VRUN-RUN-1-R")
    assert expected["verification_run_id"].startswith("VRUN-RUN-1-R")
    assert result["action"] == expected["action"] == "requeue"
    columns = "status, last_error_code, attempt_count"
    assert _rows(env["db"], f"SELECT {columns} FROM verification_dispatch_queue") == _rows(
        twin, f"SELECT {columns} FROM verification_dispatch_queue"
    )
    assert _rows(env["db"], "SELECT status FROM audit_runs WHERE run_id='RUN-1'") == _rows(
        twin, "SELECT status FROM audit_runs WHERE run_id='RUN-1'"
    )


# --- maintenance.backup ----------------------------------------------------------------------------------------------

def test_the_backup_preview_names_the_database_and_the_copy(env: dict[str, Any]) -> None:
    preview = _preview(env, "maintenance.backup", {})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    assert preview["items"][0]["kind"] == "backup"
    assert "byte(s)" in preview["items"][0]["detail"]
    assert preview["items"][0]["after"] == "one verified backup in backups/database"


def test_the_backup_family_commits_exactly_as_the_terminal_path_does(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-backup")

    result = _commit_ok(env, "maintenance.backup", {})
    expected = database.backup_and_verify(twin)

    assert result["verified"] is True
    assert expected["verified"] is True
    assert sorted(result["table_counts"]) == sorted(expected["table_counts"])
    assert result["table_counts"] == expected["table_counts"]
    # The copy is a real file inside the data directory's backups, and it is not the database itself.
    backup = Path(result["backup_path"])
    assert backup.is_file()
    assert backup.parent == paths.backups_dir(env["home"]) / "database"
    assert backup != env["db"]
    assert _rows(env["db"], "SELECT COUNT(*) AS n FROM audit_events WHERE event_type='DATABASE_BACKUP_CREATED'")[0][
        "n"
    ] == 1


# --- maintenance.integrity_check -------------------------------------------------------------------------------------

def test_the_integrity_preview_runs_the_check_and_names_the_answer(env: dict[str, Any]) -> None:
    preview = _preview(env, "maintenance.integrity_check", {})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    assert preview["items"][0]["id"] == "integrity"
    assert preview["items"][0]["after"] == "ok"
    assert preview["warnings"] == []


def test_the_integrity_family_commits_exactly_as_the_terminal_path_does(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-integrity")

    result = _commit_ok(env, "maintenance.integrity_check", {})
    expected = database.check_database_integrity(twin)

    assert result == expected
    assert result["ok"] is True
    assert result["integrity_check"] == ["ok"]
    assert result["foreign_key_violations"] == []


# --- maintenance.prune -----------------------------------------------------------------------------------------------

def test_the_prune_preview_lists_one_item_per_category(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGI_MAESTRO_SKIP_DOCKER", "1")
    # The pass reads `[retention]` from the program's own file: a fixed empty table keeps this test off it.
    monkeypatch.setattr("agi_maestro.paths.load_config", lambda *args, **kwargs: {})
    expected = maintenance.prune(env["db"], env["home"], dry_run=True)

    preview = _preview(env, "maintenance.prune", {"dry_run": True})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    kinds = [item["kind"] for item in preview["items"]]
    assert kinds[-1] == "total"
    assert [item["id"] for item in preview["items"]][:-1] == list(expected["categories"])
    assert all(item["after"] == "listed only" for item in preview["items"])
    assert any("deletes nothing" in warning for warning in preview["warnings"])


def test_the_prune_preview_of_a_real_pass_says_it_deletes(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGI_MAESTRO_SKIP_DOCKER", "1")
    # The pass reads `[retention]` from the program's own file: a fixed empty table keeps this test off it.
    monkeypatch.setattr("agi_maestro.paths.load_config", lambda *args, **kwargs: {})

    preview = _preview(env, "maintenance.prune", {"dry_run": False})

    assert all(item["after"] == "deleted" for item in preview["items"])
    assert any("deletes what the [retention] limits allow" in warning for warning in preview["warnings"])


def test_the_prune_preview_refuses_a_dry_run_that_is_not_a_boolean(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "maintenance.prune", {"dry_run": "yes"})

    assert status == 400
    assert body["error"] == "invalid"
    assert "dry_run must be true or false" in body["message"]


def test_the_prune_family_commits_exactly_as_the_terminal_path_does(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dry run deletes nothing on either surface, and the two documents agree category by category."""
    twin = _twin_db(env, "twin-prune")
    monkeypatch.setenv("AGI_MAESTRO_SKIP_DOCKER", "1")
    # The pass reads `[retention]` from the program's own file: a fixed empty table keeps this test off it.
    monkeypatch.setattr("agi_maestro.paths.load_config", lambda *args, **kwargs: {})

    result = _commit_ok(env, "maintenance.prune", {"dry_run": True})
    expected = maintenance.prune(twin, env["home"], dry_run=True)

    assert result["dry_run"] is True
    assert expected["dry_run"] is True
    assert result["count"] == expected["count"]
    assert result["bytes"] == expected["bytes"]
    assert sorted(result["categories"]) == sorted(expected["categories"])
    for name, block in result["categories"].items():
        assert block["count"] == expected["categories"][name]["count"], name
        assert block["bytes"] == expected["categories"][name]["bytes"], name
    assert result["checkpoint"] is None


# --- notify.test -----------------------------------------------------------------------------------------------------

def test_the_notify_preview_names_the_enabled_channels(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        notifications,
        "settings_from_config",
        lambda *args, **kwargs: notifications.NotificationSettings(desktop=True, webhook=False),
    )

    preview = _preview(env, "notify.test", {})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    # The desktop channel is on by default and the webhook is off, so one channel is named.
    assert [item["id"] for item in preview["items"]] == [notifications.CHANNEL_DESKTOP]
    assert preview["items"][0]["detail"] == "one desktop notification"


def test_the_notify_preview_names_the_webhook_by_its_host_only(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0019 §2.4: the scheme and the host, never the path, the query or the secret."""
    monkeypatch.setattr(
        notifications,
        "settings_from_config",
        lambda *args, **kwargs: notifications.NotificationSettings(desktop=False, webhook=True),
    )
    monkeypatch.setattr(
        notifications,
        "read_webhook",
        lambda *args, **kwargs: {"url": "https://hooks.example.com/services/T0/B0/xyz", "format": "generic"},
    )

    preview = _preview(env, "notify.test", {})

    assert [item["id"] for item in preview["items"]] == [notifications.CHANNEL_WEBHOOK]
    detail = preview["items"][0]["detail"]
    assert "https://hooks.example.com" in detail
    assert "services" not in detail
    assert "xyz" not in detail


def test_the_notify_preview_refuses_when_no_channel_is_enabled(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        notifications,
        "settings_from_config",
        lambda *args, **kwargs: notifications.NotificationSettings(desktop=False, webhook=False),
    )

    status, body = _preview_status(env, "notify.test", {})

    assert status == 400
    assert body["error"] == "invalid"
    assert "No notification channel is enabled" in body["message"]
    assert "Settings > Notifications" in body["message"] and "config.toml" not in body["message"]


def test_the_notify_family_commits_exactly_as_the_terminal_path_does(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[tuple[str, str]] = []

    def _desktop(title: str, message: str) -> dict[str, Any]:
        sent.append((title, message))
        return {"status": notifications.SENT, "reason": None}

    monkeypatch.setattr("agi_maestro.osplatform.desktop_notify", _desktop)
    monkeypatch.setattr(
        notifications,
        "settings_from_config",
        lambda *args, **kwargs: notifications.NotificationSettings(desktop=True, webhook=False),
    )

    result = _commit_ok(env, "notify.test", {})
    expected = notifications.send_test_document()

    assert [one["channel"] for one in result["channels"]] == [notifications.CHANNEL_DESKTOP]
    assert [one["channel"] for one in expected["channels"]] == [notifications.CHANNEL_DESKTOP]
    assert result["channels"][0]["status"] == expected["channels"][0]["status"] == notifications.SENT
    assert len(sent) == 2


# --- gui.logout_all --------------------------------------------------------------------------------------------------

def test_the_logout_all_preview_names_every_session(env: dict[str, Any]) -> None:
    preview = _preview(env, "gui.logout_all", {})

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    assert preview["items"][0]["id"] == "gui"
    assert "fresh cookie" in preview["items"][0]["detail"]


def test_the_logout_all_family_ends_every_session_and_keeps_this_browser_signed_in(env: dict[str, Any]) -> None:
    other = _cookie(env["server"], PASSWORD)
    before = gui_auth.read_epoch(env["home"])
    preview = _preview(env, "gui.logout_all", {})

    status, headers, answer = _gui_post(
        env["server"],
        "/ui/api/ops/commit",
        {"family": "gui.logout_all", "payload": {}, "preview_token": preview["preview_token"]},
        cookie=env["cookie"],
    )

    assert status == 200, answer
    assert answer["result"]["status"] == "LOGGED_OUT_ALL"
    assert answer["result"]["epoch"] == before + 1
    # This browser gets a fresh cookie, exactly as a password change gives it one.
    fresh = headers["set-cookie"].split(";", 1)[0]
    assert fresh.startswith(f"{gui_auth.COOKIE_NAME}=")
    assert fresh != env["cookie"]
    assert _state(env, fresh)["signed_in"] is True
    # Every other session is gone.
    assert _state(env, other)["signed_in"] is False
    assert _state(env)["signed_in"] is False


def test_the_logout_all_family_commits_exactly_as_the_terminal_path_does(
    env: dict[str, Any], tmp_path: Path
) -> None:
    other_home = tmp_path / "other-home"
    other_home.mkdir()
    before = gui_auth.read_epoch(env["home"])

    result = _commit_ok(env, "gui.logout_all", {})
    expected = gui_auth.logout_all(other_home)

    assert result["status"] == expected["status"] == "LOGGED_OUT_ALL"
    assert result["epoch"] == before + 1
    assert expected["epoch"] == 1
    assert gui_auth.read_epoch(env["home"]) == before + 1
    assert gui_auth.read_epoch(other_home) == 1


# --- the alerts' remedy.operation (ADR 0019 §1) ----------------------------------------------------------------------

def _alert_of(document: dict[str, Any], code: str) -> dict[str, Any]:
    for alert in document["alerts"]:
        if alert["code"] == code:
            return alert
    raise AssertionError(f"no {code} alert in {[one['code'] for one in document['alerts']]}")


def _failed_verification_seed(db_path: Path) -> None:
    """An audit job that failed because its verification worker crashed, and the queue row that says so."""
    _verification_seed(db_path)
    recent = (datetime.now(timezone.utc) - timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S")
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO engine_jobs(
                   job_id, kind, project_key, payload_json, state, priority, attempts, max_attempts,
                   error, created_at, updated_at, finished_at)
               VALUES('JOB-VERIFY', 'audit', 'alpha', '{}', 'FAILED', 0, 1, 3,
                      'The verification worker crashed', ?, ?, ?)""",
            (recent, recent, recent),
        )
        conn.execute("UPDATE audit_runs SET engine_job_id='JOB-VERIFY' WHERE run_id='RUN-1'")
        conn.commit()


def test_the_alert_of_a_failed_verification_carries_the_verification_recover_operation(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _failed_verification_seed(env["db"])
    monkeypatch.setattr(alerts, "autostart_document", lambda *args, **kwargs: {"checking": True})
    monkeypatch.setattr("agi_maestro.tool_runner.tools_disabled", lambda: True)

    document = alerts.collect(env["db"], env["home"], {}, now=env["clock"].now)
    alert = _alert_of(document, "job_failed")

    operation = alert["remedy"]["operation"]
    assert operation["family"] == gui_decisions.FAMILY_VERIFICATION_RECOVER
    assert operation["payload"] == {"project_key": "alpha", "run_id": "RUN-1", "action": "requeue"}
    assert operation["label"] == "Requeue the verification"
    # The terminal command stays: it is the same fix.
    assert alert["remedy"]["command"] == (
        "agimaestro recover-verification --project alpha --run-id RUN-1 --action requeue"
    )


def test_the_operation_of_a_failed_verification_alert_is_one_the_gui_previews(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The payload an alert carries is the one the family's preview takes, so the GUI can offer it as it is."""
    _failed_verification_seed(env["db"])
    monkeypatch.setattr(alerts, "autostart_document", lambda *args, **kwargs: {"checking": True})
    monkeypatch.setattr("agi_maestro.tool_runner.tools_disabled", lambda: True)
    operation = _alert_of(alerts.collect(env["db"], env["home"], {}, now=env["clock"].now), "job_failed")["remedy"][
        "operation"
    ]

    preview = _preview(env, operation["family"], operation["payload"])

    assert preview["class"] == gui_decisions.CLASS_ROUTINE
    assert preview["items"][0]["id"] == "RUN-1"


def test_a_parked_job_alert_carries_the_jobs_resume_operation(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(alerts, "autostart_document", lambda *args, **kwargs: {"checking": True})
    monkeypatch.setattr("agi_maestro.tool_runner.tools_disabled", lambda: True)

    document = alerts.collect(env["db"], env["home"], {}, now=env["clock"].now)
    alert = _alert_of(document, "job_failed")

    assert alert["subject"]["id"] == "JOB-PARK"
    assert alert["remedy"]["operation"]["family"] == gui_decisions.FAMILY_JOBS_RESUME
    assert alert["remedy"]["operation"]["payload"] == {"job_id": "JOB-PARK"}


def test_a_report_waiting_carries_no_operation(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its fix is a screen and a decision on each finding, not one of the Routine families."""
    monkeypatch.setattr(alerts, "autostart_document", lambda *args, **kwargs: {"checking": True})
    monkeypatch.setattr("agi_maestro.tool_runner.tools_disabled", lambda: True)

    document = alerts.collect(env["db"], env["home"], {}, now=env["clock"].now)

    waiting = _alert_of(document, "report_waiting")
    assert "operation" not in waiting["remedy"]
    assert waiting["remedy"]["screen"] == "/ui/runs/RUN-1"


def test_a_parked_verification_carries_the_audit_start_operation(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0019 §2.1: the command the remedy names is the `audit.start` family, so the alert offers it.

    `audit.start` is Routine (no password) and resumes the parked verification instead of starting a second one, so
    the GUI can run exactly what the terminal command would.
    """
    _verification_seed(env["db"])
    with connect(env["db"]) as conn:
        conn.execute(
            """UPDATE verification_dispatch_queue
                  SET status='RETRYABLE_FAILURE', next_attempt_at='2026-12-15 12:00:00'
                WHERE job_id='VJOB-1'"""
        )
        conn.commit()
    monkeypatch.setattr(alerts, "autostart_document", lambda *args, **kwargs: {"checking": True})
    monkeypatch.setattr("agi_maestro.tool_runner.tools_disabled", lambda: True)

    document = alerts.collect(env["db"], env["home"], {}, now=env["clock"].now)

    parked = _alert_of(document, "verification_parked")
    assert parked["remedy"]["operation"]["family"] == gui_decisions.FAMILY_AUDIT_START
    assert parked["remedy"]["operation"]["payload"] == {"project_key": "alpha"}
    assert parked["remedy"]["command"] == "agimaestro audit-now --project alpha"


def test_a_failed_notification_carries_the_notify_test_operation(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO notification_outbox(
                   project_key, event_type, payload, channels_json, attempts, last_error, created_at)
               VALUES('alpha', 'REPORT_READY', '{}',
                      '{"desktop": {"state": "failed", "reason": "no notification service"}}', 1,
                      'no notification service', '2026-12-14 11:00:00')"""
        )
        conn.commit()
    monkeypatch.setattr(alerts, "autostart_document", lambda *args, **kwargs: {"checking": True})
    monkeypatch.setattr("agi_maestro.tool_runner.tools_disabled", lambda: True)

    document = alerts.collect(env["db"], env["home"], {}, now=env["clock"].now)

    alert = _alert_of(document, "notification_failed")
    assert alert["remedy"]["operation"]["family"] == gui_decisions.FAMILY_NOTIFY_TEST
    assert alert["remedy"]["operation"]["payload"] == {}


def test_every_operation_an_alert_carries_names_a_registered_family(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _failed_verification_seed(env["db"])
    monkeypatch.setattr(alerts, "autostart_document", lambda *args, **kwargs: {"checking": True})
    monkeypatch.setattr("agi_maestro.tool_runner.tools_disabled", lambda: True)

    document = alerts.collect(env["db"], env["home"], {}, now=env["clock"].now)

    for alert in document["alerts"]:
        operation = alert["remedy"].get("operation")
        if operation is None:
            continue
        assert operation["family"] in gui_decisions.ALL_FAMILIES, alert["id"]
        assert operation["label"].strip(), alert["id"]
        assert isinstance(operation["payload"], dict), alert["id"]


# --- the shared functions the commands now call ---------------------------------------------------------------

def test_the_command_and_the_gui_share_one_logout_all(tmp_path: Path) -> None:
    before = gui_auth.read_epoch(tmp_path)

    document = gui_auth.logout_all(tmp_path)

    assert document == {"status": "LOGGED_OUT_ALL", "epoch": before + 1}
    assert gui_auth.read_epoch(tmp_path) == before + 1


def test_the_command_and_the_gui_share_one_notify_test(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        notifications.send_test_document(
            config={"notifications": {"desktop": False, "webhook": False}}
        )


def test_the_command_and_the_gui_share_one_resume(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _seed(db_path)

    with pytest.raises(ValueError):
        queue.resume_preview(db_path, "JOB-DONE")
    with pytest.raises(ValueError):
        queue.resume(db_path, "JOB-NOWHERE")

    document = queue.resume(db_path, "JOB-PARK")
    assert document["state"] == queue.QUEUED


def test_the_recovery_actions_are_one_list() -> None:
    assert verification.RECOVERY_ACTIONS == (
        "attach-conversation",
        "requeue",
        "archive-unverifiable",
        "archive-run",
    )
    assert set(gui_decisions.RECOVERY_AFTER) == set(verification.RECOVERY_ACTIONS)


def test_the_run_now_preview_refuses_a_disabled_project(env: dict[str, Any]) -> None:
    from agi_maestro.engine import schedules

    schedule = next(
        (row for row in schedules.list_schedules(env["db"]) if str(row.get("kind")) == "audit"), None
    )
    if schedule is None:
        pytest.skip("the seed holds no audit schedule")
    with connect(env["db"]) as conn:
        conn.execute("UPDATE projects SET enabled=0 WHERE project_key=?", (schedule["project_key"],))
        conn.commit()

    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": "schedule.run_now", "payload": {"schedule_id": schedule["schedule_id"]}},
        cookie=env["cookie"],
    )

    assert status == 400
    assert "disabled" in body["message"]


# --- the upkeep's own operations (ADR 0025 §6) ------------------------------------------------------------------------

def test_the_upkeep_families_are_registered_with_their_class() -> None:
    """`upkeep.undo` and `upkeep.run` are Routine; `update.check` is Routine and `update.install` is Critical."""
    for family in ("upkeep.undo", "upkeep.run", "update.check", "update.install"):
        assert family in gui_decisions.ALL_FAMILIES, family
    assert gui_decisions.family_of("upkeep.undo") == "upkeep.undo"
    assert gui_decisions.OPERATION_LABELS["update.install"] == "Install the new version"


def test_upkeep_run_preview_queues_no_job(env: dict[str, Any]) -> None:
    """A preview writes nothing (ADR 0018 §3): the pass is queued by the commit alone."""
    before = queue.list_jobs(env["db"], kind="upkeep")

    document = _preview(env, "upkeep.run", {})

    assert document["class"] == "routine" and document["critical"] is False
    assert queue.list_jobs(env["db"], kind="upkeep") == before
    assert document["warnings"]


def test_upkeep_run_commit_queues_one_pass(env: dict[str, Any]) -> None:
    result = _commit_ok(env, "upkeep.run", {})

    assert result["status"] == "STARTED"
    rows = queue.list_jobs(env["db"], kind="upkeep")
    assert [row["job_id"] for row in rows] == [result["job_id"]]


def test_upkeep_undo_refuses_an_unknown_action_at_the_preview(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "upkeep.undo", {"action_id": "UPK-NOT-THERE"})

    assert status == 400
    assert "UPK-NOT-THERE" in body["message"]


def test_update_install_refuses_when_nothing_is_offered(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "update.install", {})

    assert status == 400
    assert "no newer version" in body["message"]


def test_update_check_preview_names_the_origin_and_asks_nothing(env: dict[str, Any]) -> None:
    from agi_maestro import updates

    source = updates.InstallSource(
        kind=updates.KIND_CHECKOUT, url="https://example.invalid/repo.git", requested=None,
        commit="aaa1111", branch="main", path=env["home"], reason=None,
    )
    original = updates.install_source
    updates.install_source = lambda **kwargs: source
    try:
        document = _preview(env, "update.check", {})
    finally:
        updates.install_source = original

    assert document["class"] == "routine"
    assert document["items"][0]["id"] == "checkout"
    assert "example.invalid" in document["items"][0]["detail"]
    assert updates.read_state(env["home"]) == {}
