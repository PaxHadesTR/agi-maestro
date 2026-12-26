"""ADR 0019 §2.6: `discover-projects` as a read and `model-dispatch` as a critical family.

Every test here is hermetic. The API tests start the real server in a thread on port 0 against a `tmp_path` home and
call it with `http.client`; the discovery and the dispatcher are fakes this file owns, so no Antigravity configuration
is read from the developer's machine and no model, backend, network, Docker or Engine loop is ever started. The
routing table and the discovery snapshot are seeded rows (`dispatch_fakes`), and the clock is a seam.

What is pinned:

- the read route: a GUI session is required (the bearer token never reaches it), the answer is the terminal's own list
  with each item marked `registered` against the registered projects by resolved path, it decides nothing, and
  `/api/v1/projects/discover` is `404`;
- the family's validation: an unknown key, a missing or oversized prompt, a task type, severity or intent the router
  does not know, an escalation without its reason (and a reason without the escalation), a timeout outside 10..1800
  and a project that is not registered are all `400 invalid` before the password is asked;
- the preview: the routing decision the program's own router makes — the model, the backend, the reason and whether
  the budget would refuse it — the timeout, the project and the prompt's length, with the fake dispatcher never called
  and the prompt's text never echoed past its first 200 characters;
- the password: `password_required` without one, `wrong_password` for a wrong one, and the advisor guard;
- the commit: exactly one `model_dispatch` job with the canonical payload, the answer's `job_id`, and no prompt text in
  an event or an audit record;
- the job handler: it calls `cli.dispatch_routed_task` with the payload and records the status, the model, the answer
  and the usage; a blocked dispatch and a budget refusal are recorded as the queue records them;
- `state_changed` when the routing decision moved between the preview and the commit;
- the family is proposable as an advisor card, exactly as `models.measure` is.
"""

from __future__ import annotations

import http.client
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_setup import password_payload  # noqa: E402

from agi_maestro import budget, cli, gui_decisions, paths  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api, jobs, kinds  # noqa: E402
from dispatch_fakes import DEFAULT_V2_TABLE, add_routing_table, add_snapshot  # noqa: E402

PASSWORD = "mango-tuesday-42"
PROMPT = "Read the ledger module and list every place a Decimal is compared to a float."
# The discovery snapshot's models: the routing table's own refs, with the family and the line the backend resolved.
DISCOVERY_MODELS: tuple[tuple[str, str, str], ...] = (
    ("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-hydrogen-medium", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-argon-medium", "gemini", "gemini-4-argon"),
    ("agy:gemini-4-argon-high", "gemini", "gemini-4-argon"),
    ("vibe:glm-5-3", "glm", "glm-5"),
)


# --- the environment -------------------------------------------------------------------------------------------------

class _Clock:
    """A clock a test moves by hand: the sessions, the lock and the preview tokens read it."""

    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: Any) -> None:
        self.now = self.now + timedelta(**kwargs)


class _Dispatcher:
    """The routed dispatch without a model: it records every call and answers the document the command answers."""

    def __init__(self, result: dict[str, Any] | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.result = result
        self.raises: Exception | None = None

    def __call__(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if self.raises is not None:
            raise self.raises
        if self.result is not None:
            return dict(self.result)
        return {
            "ok": True,
            "status": "OK",
            "blocked": False,
            "decision": {
                "selected_model": "gemini-4-hydrogen-high",
                "backend": "agy",
                "routing_status": "READY",
                "decision_reason": "Standard verification routes to the STANDARD tier.",
            },
            "dispatch_result": {
                "status": "OK",
                "requested_model": "agy:gemini-4-hydrogen-high",
                "observed_model": "agy:gemini-4-hydrogen-high",
                "observed_family": "gemini",
                "observed_line": "gemini-4-hydrogen",
                "attestation": "RUNTIME_ATTESTED",
                "conversation_id": "conv-1",
                "response_text": "Three comparisons compare a Decimal to a float.",
                "input_tokens": 120,
                "output_tokens": 30,
                "thinking_tokens": 0,
                "total_tokens": 150,
                "execution_duration": 2.5,
                "cost_usd": 0.02,
                "error_message": None,
            },
        }


def _seed(db_path: Path) -> Path:
    """One registered project, its repository, the routing table and the discovery snapshot."""
    repo = db_path.parent / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('alpha', 'Alpha', ?, 'p-1')""",
            (str(repo),),
        )
        conn.commit()
    add_snapshot(db_path, list(DISCOVERY_MODELS))
    add_routing_table(db_path, DEFAULT_V2_TABLE)
    return repo


def _rows(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A throw-away database, its seed, the fake discovery and dispatcher, and the real API server on it."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    repo = _seed(db_path)
    clock = _Clock()
    dispatcher = _Dispatcher()
    monkeypatch.setattr(cli, "dispatch_routed_task", dispatcher)
    # The configuration is this test's own: no `[budget]` from the developer's machine.
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: {})
    api.ensure_token(tmp_path)
    log: list[tuple[str, dict[str, Any]]] = []
    server = api.start_server(
        home=tmp_path, db_path=db_path, clock=clock, log=lambda event, **fields: log.append((event, fields))
    )
    environment = {
        "home": tmp_path,
        "db": db_path,
        "repo": repo,
        "server": server,
        "clock": clock,
        "cookie": _cookie(server),
        "log": log,
        "dispatcher": dispatcher,
        "token": api.read_token(tmp_path),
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
    token: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One request with `http.client`; the headers come back lower-cased."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": f"127.0.0.1:{server.port}"}
        if cookie is not None:
            sent["Cookie"] = cookie
        if token is not None:
            sent["Authorization"] = f"Bearer {token}"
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


def _get(
    server: api.EngineApi, path: str, *, cookie: str | None = None, token: str | None = None
) -> tuple[int, Any]:
    status, _, raw = _request(server, "GET", path, cookie=cookie, token=token)
    return status, _json(raw)


def _gui_post(
    server: api.EngineApi, path: str, payload: Any, *, cookie: str | None = None
) -> tuple[int, Any]:
    """One `/ui/api` POST with the same-origin `Origin` and the custom header."""
    status, _, raw = _request(
        server,
        "POST",
        path,
        cookie=cookie,
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps(payload).encode("utf-8"),
    )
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


def _preview(env: dict[str, Any], payload: Any, *, cookie: str | None = None) -> dict[str, Any]:
    status, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": "models.dispatch", "payload": payload},
        cookie=cookie or env["cookie"],
    )
    assert status == 200, body
    return body


def _preview_status(env: dict[str, Any], payload: Any) -> tuple[int, Any]:
    return _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": "models.dispatch", "payload": payload},
        cookie=env["cookie"],
    )


def _commit(
    env: dict[str, Any], payload: Any, token: Any, *, password: Any = None
) -> tuple[int, Any]:
    body: dict[str, Any] = {"family": "models.dispatch", "payload": payload, "preview_token": token}
    if password is not None:
        body["password"] = password
    return _gui_post(env["server"], "/ui/api/ops/commit", body, cookie=env["cookie"])


def _payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"task_type": "ROUTINE_VERIFICATION", "prompt": PROMPT}
    payload.update(overrides)
    return payload


def _items(body: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [item for item in body["items"] if item["kind"] == kind]


def _dispatch_jobs(env: dict[str, Any]) -> list[dict[str, Any]]:
    """The `model_dispatch` jobs of this database: the family's own, never the notification outbox's."""
    return _rows(env["db"], "SELECT job_id FROM engine_jobs WHERE kind='model_dispatch'")


def _job_row(db_path: Path, job_id: str) -> dict[str, Any]:
    row = jobs.get_job(db_path, job_id)
    assert row is not None
    return row


def _context(db_path: Path, home: Path, job: dict[str, Any]) -> kinds.JobContext:
    """The job context the Engine's child builds, without a child: the handler runs in this process."""
    return kinds.JobContext(
        job=dict(job), db_path=Path(db_path), app_home=Path(home), set_step=lambda step: None
    )


# --- 1. the read route ------------------------------------------------------------------------------------------------

def test_the_discovery_read_needs_a_gui_session(env: dict[str, Any]) -> None:
    """ADR 0019 §2.7: a `/ui/api` read needs the session, and the bearer token never reaches one."""
    status, _, body = _request(env["server"], "GET", "/ui/api/projects/discover")
    assert status == 401
    assert body

    assert _get(env["server"], "/ui/api/projects/discover", token=env["token"])[0] == 401
    assert _get(env["server"], "/ui/api/projects/discover", cookie=env["cookie"])[0] == 200


def test_the_discovery_read_is_the_terminal_list_marked_with_the_registered_projects(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The list `discover-projects` prints, each item marked against the registered projects by resolved path."""
    other = env["home"] / "elsewhere"
    other.mkdir()
    discovered = [
        {
            "project_id": "p-1",
            "name": "Alpha",
            "folders": [str(env["repo"])],
            "config_file": str(env["home"] / "config" / "projects" / "p-1.json"),
        },
        {
            "project_id": "p-2",
            "name": "Beta",
            "folders": [str(other)],
            "config_file": str(env["home"] / "config" / "projects" / "p-2.json"),
        },
    ]
    calls: list[int] = []

    def fake_discover() -> list[dict[str, Any]]:
        calls.append(1)
        return [dict(item) for item in discovered]

    monkeypatch.setattr(cli, "discover_antigravity_projects", fake_discover)

    status, body = _get(env["server"], "/ui/api/projects/discover", cookie=env["cookie"])

    assert status == 200
    assert calls == [1]
    assert body["count"] == 2
    assert [item["project_id"] for item in body["projects"]] == ["p-1", "p-2"]
    # The terminal's own fields travel unchanged, and the marking is the only thing added.
    for item, source in zip(body["projects"], discovered):
        assert item["name"] == source["name"]
        assert item["folders"] == source["folders"]
        assert item["config_file"] == source["config_file"]
    assert body["projects"][0]["registered"] is True
    assert body["projects"][0]["project_key"] == "alpha"
    assert body["projects"][1]["registered"] is False
    assert body["projects"][1]["project_key"] is None


def test_the_discovery_read_marks_a_project_registered_inside_a_discovered_folder(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The program's own relation (`recovery.detect_project_id_for_path`): a folder inside the item counts."""
    monkeypatch.setattr(
        cli,
        "discover_antigravity_projects",
        lambda: [
            {
                "project_id": "p-1",
                "name": "Alpha",
                "folders": [str(env["repo"].parent)],
                "config_file": "config.json",
            }
        ],
    )

    status, body = _get(env["server"], "/ui/api/projects/discover", cookie=env["cookie"])

    assert status == 200
    assert body["projects"][0]["registered"] is True
    assert body["projects"][0]["project_key"] == "alpha"


def test_the_discovery_read_decides_nothing(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """Discovery is a read: it writes no project row, no schedule and no event."""
    monkeypatch.setattr(
        cli,
        "discover_antigravity_projects",
        lambda: [
            {
                "project_id": "p-9",
                "name": "Gamma",
                "folders": [str(env["home"] / "gamma")],
                "config_file": "config.json",
            }
        ],
    )
    before = _rows(env["db"], "SELECT project_key FROM projects")
    events_before = _rows(env["db"], "SELECT event_id FROM audit_events")

    status, body = _get(env["server"], "/ui/api/projects/discover", cookie=env["cookie"])

    assert status == 200
    assert body["projects"][0]["registered"] is False
    assert _rows(env["db"], "SELECT project_key FROM projects") == before
    assert _rows(env["db"], "SELECT event_id FROM audit_events") == events_before


def test_the_discovery_read_is_not_under_api_v1(env: dict[str, Any]) -> None:
    """ADR 0019 §2.7: an unlisted `/api/v1` path stays `404`, with the token and with the session."""
    assert _get(env["server"], "/api/v1/projects/discover", token=env["token"])[0] == 404
    assert _get(env["server"], "/api/v1/projects/discover", cookie=env["cookie"])[0] == 404


# --- 2. the family's validation ---------------------------------------------------------------------------------------

def test_the_dispatch_family_refuses_a_key_it_does_not_take(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, _payload(cwd="/tmp"))

    assert status == 400
    assert body["error"] == "invalid"
    assert "cwd" in body["message"]


def test_the_dispatch_family_requires_a_prompt(env: dict[str, Any]) -> None:
    for payload in (
        {"task_type": "ROUTINE_VERIFICATION"},
        {"task_type": "ROUTINE_VERIFICATION", "prompt": ""},
        {"task_type": "ROUTINE_VERIFICATION", "prompt": "   "},
        {"task_type": "ROUTINE_VERIFICATION", "prompt": 42},
    ):
        status, body = _preview_status(env, payload)
        assert status == 400, payload
        assert "prompt" in body["message"], payload


def test_the_dispatch_family_bounds_the_prompt(env: dict[str, Any]) -> None:
    status, body = _preview_status(
        env, _payload(prompt="x" * (gui_decisions.MAX_DISPATCH_PROMPT_CHARS + 1))
    )

    assert status == 400
    assert "20000" in body["message"]


def test_the_dispatch_family_refuses_a_task_type_the_router_does_not_know(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, _payload(task_type="NOT_A_TASK"))

    assert status == 400
    assert "task_type" in body["message"]


def test_the_dispatch_family_refuses_a_severity_or_an_intent_outside_the_choices(
    env: dict[str, Any],
) -> None:
    status, body = _preview_status(env, _payload(severity="SEVERE"))
    assert status == 400
    assert "severity" in body["message"]

    status, body = _preview_status(env, _payload(intent="MAYBE"))
    assert status == 400
    assert "intent" in body["message"]


def test_the_dispatch_family_requires_the_escalation_reason(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, _payload(escalate=True))

    assert status == 400
    assert "escalate_reason" in body["message"]


def test_the_dispatch_family_refuses_a_reason_without_the_escalation(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, _payload(escalate_reason="because"))

    assert status == 400
    assert "escalate" in body["message"]


def test_the_dispatch_family_bounds_the_timeout(env: dict[str, Any]) -> None:
    for timeout in (9, 1801, "120", 12.5, True):
        status, body = _preview_status(env, _payload(timeout_seconds=timeout))
        assert status == 400, timeout
        assert "timeout_seconds" in body["message"], timeout


def test_the_dispatch_family_refuses_a_project_that_is_not_registered(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, _payload(project_key="nope"))

    assert status == 400
    assert "nope" in body["message"]


def test_the_dispatch_family_refuses_a_project_key_of_the_wrong_shape(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, _payload(project_key="a b"))

    assert status == 400
    assert "project_key" in body["message"]


# --- 3. the preview ---------------------------------------------------------------------------------------------------

def test_the_preview_names_the_routing_decision_without_calling_a_model(env: dict[str, Any]) -> None:
    """The router's own decision, the timeout, the project and the prompt's length — and no dispatch."""
    body = _preview(env, _payload(project_key="alpha", timeout_seconds=300))

    assert env["dispatcher"].calls == []
    assert body["family"] == "models.dispatch"
    assert body["class"] == gui_decisions.CLASS_CRITICAL
    assert body["critical"] is True
    assert body["title"] == "Dispatch a ROUTINE_VERIFICATION task to gemini-4-hydrogen-high"

    model = _items(body, "model")
    assert len(model) == 1
    assert model[0]["id"] == "gemini-4-hydrogen-high"
    assert "agy" in model[0]["detail"]
    assert "STANDARD" in model[0]["detail"]
    assert "Standard verification routes to the STANDARD tier" in model[0]["detail"]
    assert model[0]["after"] == "one read-only call"

    timeout = _items(body, "timeout")
    assert timeout[0]["label"] == "300 seconds"
    assert "300 seconds" in timeout[0]["after"]

    project = _items(body, "project")
    assert project[0]["id"] == "alpha"
    assert str(env["repo"]) in project[0]["detail"]

    prompt = _items(body, "prompt")
    assert prompt[0]["label"] == f"{len(PROMPT)} characters"
    assert PROMPT in prompt[0]["detail"]

    budget_item = _items(body, "budget")
    assert budget_item[0]["id"] == "agy"
    assert "the budget allows this dispatch" in budget_item[0]["detail"]


def test_the_preview_never_echoes_the_prompt_past_its_first_two_hundred_characters(
    env: dict[str, Any],
) -> None:
    """The owner sees the prompt's length and its first 200 characters, never the whole text."""
    tail = "THE-TAIL-OF-THE-PROMPT"
    prompt = "a" * gui_decisions.DISPATCH_PROMPT_EXCERPT_CHARS + tail
    body = _preview(env, _payload(prompt=prompt))

    rendered = json.dumps(body)
    assert tail not in rendered
    assert f"{len(prompt)} characters" in rendered
    assert "a" * gui_decisions.DISPATCH_PROMPT_EXCERPT_CHARS in rendered


def test_the_preview_of_a_dispatch_with_no_project_says_it_runs_in_no_repository(
    env: dict[str, Any],
) -> None:
    body = _preview(env, _payload())

    project = _items(body, "project")
    assert project[0]["id"] == "none"
    assert "no repository" in project[0]["detail"]


def test_the_preview_of_a_blocked_route_says_the_router_refuses_it(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A blocked decision is answered as the command answers it: a document, with the reason, and no call."""
    from agi_maestro.model_registry import RoutingTableError

    def blocked(*args: Any, **kwargs: Any) -> Any:
        raise RoutingTableError("no active routing table")

    monkeypatch.setattr("agi_maestro.model_policy.get_active_routing_table", blocked)

    body = _preview(env, _payload())

    model = _items(body, "model")
    assert model[0]["id"] == "none"
    assert model[0]["after"] == "no call: the router refuses it"
    assert any("The router refuses this dispatch" in warning for warning in body["warnings"])


def test_the_preview_names_the_budget_refusal_without_recording_it(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`budget.preview` writes nothing: a preview is not a dispatch, so no `BUDGET_EXHAUSTED` event is recorded."""
    monkeypatch.setattr(
        paths,
        "load_config",
        lambda *args, **kwargs: {"budget": {"cli": {"agy": {"max_requests": 5}}}},
    )
    # The scope already spent its five requests: the next one crosses the limit.
    monkeypatch.setattr(
        budget, "usage_for", lambda *args, **kwargs: budget.Usage(requests=5, tokens=0, cost_usd=0.0)
    )
    events_before = _rows(env["db"], "SELECT event_id FROM audit_events")

    body = _preview(env, _payload())

    budget_item = _items(body, "budget")
    assert "the budget would refuse it" in budget_item[0]["detail"]
    assert any("The budget refuses this dispatch" in warning for warning in body["warnings"])
    assert _rows(env["db"], "SELECT event_id FROM audit_events") == events_before


def test_the_preview_names_the_escalation_it_was_asked_for(env: dict[str, Any]) -> None:
    body = _preview(env, _payload(escalate=True, escalate_reason="the owner asked for it"))

    assert any("the owner asked for it" in warning for warning in body["warnings"])


# --- 4. the password --------------------------------------------------------------------------------------------------

def test_the_dispatch_commit_needs_the_password(env: dict[str, Any]) -> None:
    preview = _preview(env, _payload())

    status, body = _commit(env, _payload(), preview["preview_token"])

    assert status == 401
    assert body["error"] == "password_required"
    assert _dispatch_jobs(env) == []


def test_a_wrong_password_is_refused_and_counts_into_the_lock(env: dict[str, Any]) -> None:
    preview = _preview(env, _payload())

    status, body = _commit(env, _payload(), preview["preview_token"], password="not-the-password")

    assert status == 403
    assert body["error"] == "wrong_password"
    assert body["attempts_left"] < 5
    assert _dispatch_jobs(env) == []


def test_the_family_refuses_under_the_advisor_role(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The guard the terminal path applies is applied here too (ADR 0013 §1, ADR 0018 §3)."""
    preview = _preview(env, _payload())
    monkeypatch.setenv(gui_decisions.ROLE_ENV, gui_decisions.ROLE_ADVISOR)

    status, body = _commit(env, _payload(), preview["preview_token"], password=PASSWORD)

    assert status == 400
    assert "advisor" in body["message"]
    assert _dispatch_jobs(env) == []


# --- 5. the commit ----------------------------------------------------------------------------------------------------

def test_the_commit_enqueues_exactly_one_model_dispatch_job(env: dict[str, Any]) -> None:
    """The canonical payload, one job, and the answer's `job_id` — and the dispatcher is not called here."""
    payload = _payload(project_key="alpha", severity="HIGH", timeout_seconds=240)
    preview = _preview(env, payload)

    status, body = _commit(env, payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    result = body["result"]
    assert result["status"] == "STARTED"
    assert result["task_type"] == "ROUTINE_VERIFICATION"
    assert result["project_key"] == "alpha"
    assert result["job_id"]
    assert env["dispatcher"].calls == []

    rows = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='model_dispatch'")
    assert len(rows) == 1
    job = rows[0]
    assert job["job_id"] == result["job_id"]
    assert job["kind"] == "model_dispatch"
    assert job["project_key"] == "alpha"
    assert job["state"] == jobs.QUEUED
    stored = json.loads(job["payload_json"])
    assert stored == {
        "task_type": "ROUTINE_VERIFICATION",
        "prompt": PROMPT,
        "severity": "HIGH",
        "intent": "ROUTINE_VERIFICATION",
        "escalate": False,
        "escalate_reason": None,
        "timeout_seconds": 240,
        "project_key": "alpha",
        "cwd": str(env["repo"]),
        "trigger": "gui",
    }


def test_the_commit_of_a_dispatch_with_no_project_names_no_working_directory(
    env: dict[str, Any],
) -> None:
    payload = _payload()
    preview = _preview(env, payload)

    status, body = _commit(env, payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    stored = json.loads(
        _rows(env["db"], "SELECT payload_json FROM engine_jobs WHERE kind='model_dispatch'")[0][
            "payload_json"
        ]
    )
    assert stored["project_key"] is None
    assert stored["cwd"] is None


def test_the_commit_never_writes_the_prompt_to_an_event_or_an_audit_record(
    env: dict[str, Any],
) -> None:
    """The job's own payload carries the prompt; no event, notification or audit record does."""
    payload = _payload()
    preview = _preview(env, payload)

    status, body = _commit(env, payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    for table, column in (
        ("audit_events", "details"),
        ("notification_outbox", "payload"),
    ):
        rows = _rows(env["db"], f"SELECT {column} AS value FROM {table}")
        for row in rows:
            assert PROMPT not in str(row["value"] or ""), table
    # The answer carries the job, never the prompt.
    assert PROMPT not in json.dumps(body)


def test_the_state_changed_when_the_routing_decision_moved(env: dict[str, Any]) -> None:
    """A routing table that moved between the confirmation and the click is `409 state_changed`."""
    payload = _payload()
    preview = _preview(env, payload)
    add_routing_table(
        env["db"],
        {
            "ENTRY": ["agy:gemini-4-argon-medium"],
            "STANDARD": ["agy:gemini-4-argon-high"],
            "CRITICAL": ["vibe:glm-5-3"],
            "CATASTROPHIC": ["vibe:glm-5-3"],
        },
        version_id="RT-moved",
    )

    status, body = _commit(env, payload, preview["preview_token"], password=PASSWORD)

    assert status == 409
    assert body["error"] == "state_changed"
    assert _dispatch_jobs(env) == []


def test_the_family_is_proposable_as_an_advisor_card(env: dict[str, Any]) -> None:
    """`models.measure` is proposable today, so this quota-spending family is too (ADR 0018 §4)."""
    proposal = gui_decisions.create_proposal(
        env["db"],
        "models.dispatch",
        _payload(),
        "The owner asked for this dispatch.",
        clock=env["clock"],
    )

    assert proposal["proposal_id"]
    assert proposal["preview"]["family"] == "models.dispatch"
    assert proposal["preview"]["class"] == gui_decisions.CLASS_CRITICAL


# --- 6. the job handler -----------------------------------------------------------------------------------------------

def test_the_job_handler_calls_the_dispatcher_with_the_payload_and_records_the_result(
    env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    payload = _payload(project_key="alpha", severity="HIGH", timeout_seconds=240)
    preview = _preview(env, payload)
    status, body = _commit(env, payload, preview["preview_token"], password=PASSWORD)
    assert status == 200, body
    job = _job_row(env["db"], body["result"]["job_id"])

    result = kinds.get("model_dispatch").run(_context(env["db"], env["home"], job))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert env["dispatcher"].calls == [
        {
            "prompt": PROMPT,
            "task_type": "ROUTINE_VERIFICATION",
            "cwd": env["repo"],
            "severity": "HIGH",
            "execution_intent": "ROUTINE_VERIFICATION",
            "explicit_operator_escalation": False,
            "operator_escalation_reason": None,
            "db_path": env["db"],
            "timeout_seconds": 240,
            "project_key": "alpha",
        }
    ]
    document = result.result
    assert document["status"] == "OK"
    assert document["ok"] is True
    assert document["model"] == "agy:gemini-4-hydrogen-high"
    assert document["backend"] == "agy"
    assert document["answer"] == "Three comparisons compare a Decimal to a float."
    assert document["usage"] == {
        "input_tokens": 120,
        "output_tokens": 30,
        "thinking_tokens": 0,
        "total_tokens": 150,
        "cost_usd": 0.02,
        "duration_seconds": 2.5,
    }
    # The job's own log carries the progress lines and the answer.
    printed = capsys.readouterr().out
    assert "dispatching a ROUTINE_VERIFICATION task for alpha" in printed
    assert "Three comparisons compare a Decimal to a float." in printed


def test_the_job_handler_records_a_blocked_dispatch_as_a_failure(env: dict[str, Any]) -> None:
    """The command exits 5 when the router refuses; the job ends `FAILED` with the router's own reason."""
    env["dispatcher"].result = {
        "ok": False,
        "status": "BLOCKED_MODEL_UNAVAILABLE",
        "blocked": True,
        "blocked_reason": "ROUTING_TABLE_UNAVAILABLE: no active routing table",
        "decision": {"selected_model": None, "backend": "agy", "routing_status": "BLOCKED_MODEL_UNAVAILABLE"},
    }
    job = jobs.enqueue(
        env["db"],
        "model_dispatch",
        payload={
            "task_type": "ROUTINE_VERIFICATION",
            "prompt": PROMPT,
            "severity": "MEDIUM",
            "intent": "ROUTINE_VERIFICATION",
            "escalate": False,
            "escalate_reason": None,
            "timeout_seconds": 120,
            "project_key": None,
            "cwd": None,
            "trigger": "gui",
        },
    )

    result = kinds.get("model_dispatch").run(_context(env["db"], env["home"], job))

    assert result.outcome == kinds.OUTCOME_FAILED
    assert "ROUTING_TABLE_UNAVAILABLE" in result.error
    assert result.retry is False


def test_the_job_handler_parks_on_a_budget_refusal(env: dict[str, Any]) -> None:
    """The per-job budget's refusal is the queue's `NEEDS_ATTENTION`, exactly as the other kinds record it."""

    env["dispatcher"].raises = budget.BudgetExhausted(
        "the cli budget for pool 'agy' is exhausted",
        command="raise budget.cli.agy.max_requests in config.toml",
    )
    job = jobs.enqueue(
        env["db"],
        "model_dispatch",
        payload={
            "task_type": "ROUTINE_VERIFICATION",
            "prompt": PROMPT,
            "severity": "MEDIUM",
            "intent": "ROUTINE_VERIFICATION",
            "escalate": False,
            "escalate_reason": None,
            "timeout_seconds": 120,
            "project_key": None,
            "cwd": None,
            "trigger": "gui",
        },
    )

    result = kinds.get("model_dispatch").run(_context(env["db"], env["home"], job))

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "exhausted" in result.reason
    assert "max_requests" in result.command


def test_the_job_handler_refuses_a_payload_without_a_prompt(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "model_dispatch", payload={"task_type": "ROUTINE_VERIFICATION"})

    result = kinds.get("model_dispatch").run(_context(env["db"], env["home"], job))

    assert result.outcome == kinds.OUTCOME_FAILED
    assert "prompt" in result.error
    assert env["dispatcher"].calls == []


def test_the_job_handler_stops_when_the_job_was_cancelled(env: dict[str, Any]) -> None:
    """A cancelled job never calls a model: the handler raises `Cancelled` before the dispatch."""
    job = jobs.enqueue(
        env["db"],
        "model_dispatch",
        payload={"task_type": "ROUTINE_VERIFICATION", "prompt": PROMPT},
    )
    ctx = kinds.JobContext(
        job=dict(job),
        db_path=env["db"],
        app_home=env["home"],
        set_step=lambda step: None,
        is_cancel_requested=lambda: True,
    )

    with pytest.raises(kinds.Cancelled):
        kinds.get("model_dispatch").run(ctx)
    assert env["dispatcher"].calls == []


def test_the_kind_is_registered_and_cancellable_like_the_others(env: dict[str, Any]) -> None:
    """The kind is in the registry, so the runner claims it and a cancellation kills its child."""
    handler = kinds.get("model_dispatch")
    assert handler is not None
    assert handler.kind == "model_dispatch"
    assert handler.max_concurrent is None
    assert "model_dispatch" in kinds.kinds()
