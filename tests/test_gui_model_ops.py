"""ADR 0019 §2, part 5: the quota-spending model operations and the Engine's control.

Every test here is hermetic. The API tests start the real server in a thread on port 0 against a `tmp_path` home and
call it with `http.client`; the twin-database tests build a second database with the same seed and call the terminal
function on it, so "the GUI runs the terminal's own code path" is a comparison of calls and rows and not a claim. No
test starts a real Engine, an agent CLI, a browser, Docker or a download, and no test sleeps: the clock is a seam, the
Engine's two seams are fakes, `engine.json` names this process, and the catalogue, the discovery snapshot and the
routing table are seeded rows.

What is pinned:

- every family of this part is `critical`, and the preview answers `class` and `critical == (class != "routine")`;
- each preview lists exactly what the operation will spend — the models, the calls each one makes, the quota pool each
  one draws from and the budget scope — from the fake catalogue, discovery snapshot and routing table;
- each refuses at the preview what the command refuses: a CLI that is not installed, a catalogue with nothing to
  measure or probe, a run with nothing to replan, an approval that cannot start an execution;
- the commit enqueues exactly what the command's background path enqueues, or runs the function the command runs, on a
  twin database;
- `models.research`'s job researches exactly the lines the preview named, and every policy-allowed line when it named
  none;
- the `model_task` job takes the measurement lock only where the terminal does, and retries an ERROR document as
  `model_sync` does; the replan job writes to `paths.events_log`;
- `execution.start` never returns or logs the approval token;
- `engine.restart` starts its helper through an injectable launcher and `engine.stop` calls the runner's stop, and both
  previews read `engine.json`: a stop with no Engine running is `invalid`;
- the password is required for every family.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import sys
import types
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_setup import password_payload  # noqa: E402

from agi_maestro import (  # noqa: E402
    cli,
    discovery,
    executor,
    gui_auth,
    gui_decisions,
    model_ops,
    model_probes,
    model_research,
    osplatform,
    paths,
    remediation_replan,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api, kinds, model_task, replan, runner  # noqa: E402
from dispatch_fakes import DEFAULT_V2_TABLE, add_routing_table, add_snapshot  # noqa: E402

PASSWORD = "mango-tuesday-42"
APPROVAL_TOKEN = "agya_test_approval_token_0001"
GEMINI_POOL = "Gemini Models"

# The agy catalogue the fake `agy models` would list: two efforts of one line and one effort of another.
CATALOGUE: tuple[tuple[str, str], ...] = (
    ("gemini-4-hydrogen-high", "Gemini 4 Hydrogen High"),
    ("gemini-4-hydrogen-medium", "Gemini 4 Hydrogen Medium"),
    ("gemini-4-argon-high", "Gemini 4 Argon High"),
)
# The discovery snapshot's models: the routing table's five refs, with the family and the line the backend resolved.
DISCOVERY_MODELS: tuple[tuple[str, str, str], ...] = (
    ("agy:gemini-4-hydrogen-high", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-hydrogen-medium", "gemini", "gemini-4-hydrogen"),
    ("agy:gemini-4-argon-high", "gemini", "gemini-4-argon"),
    ("agy:gemini-4-argon-medium", "gemini", "gemini-4-argon"),
    ("vibe:glm-5-3", "glm", "glm-5"),
)
# The two models whose gate already passed: the measurement plan's candidates.
PROBED: tuple[str, ...] = ("gemini-4-hydrogen-high", "gemini-4-hydrogen-medium")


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


class _EngineControl:
    """The Engine's two seams: a restart and a stop that record their call and start or stop nothing."""

    def __init__(self) -> None:
        self.restarts: list[dict[str, Any]] = []
        self.stops: list[dict[str, Any]] = []

    def restart(self, home: Path, *, db_path: Path | None = None) -> dict[str, Any]:
        self.restarts.append({"home": Path(home), "db_path": Path(db_path) if db_path else None})
        return {
            "status": "RESTARTING",
            "stop": {"running": True, "stopped": False},
            "helper_pid": 4242,
            "log_path": str(Path(home) / "logs" / "engine" / "engine-restart.log"),
        }

    def stop(self, home: Path, *, wait: bool = True) -> dict[str, Any]:
        self.stops.append({"home": Path(home), "wait": bool(wait)})
        return {
            "stop_file": str(Path(home) / "engine.stop"),
            "running": True,
            "stopped": False,
            "waited_seconds": 0.0,
        }


class _Researcher:
    """A web-capable backend the research and evidence plans name, so no real CLI is ever asked."""

    name = "vibe"


def _catalogue(db_path: Path) -> None:
    """The stored `agy models` snapshot: the catalogue the plans select from."""
    models = [{"slug": slug, "display_name": name} for slug, name in CATALOGUE]
    sha = hashlib.sha256(json.dumps(models, sort_keys=True).encode("utf-8")).hexdigest()
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO model_catalog_snapshots(
                   snapshot_id, backend, catalog_sha256, model_count, models_json, diff_json, observed_at)
               VALUES('CAT-1', 'agy', ?, ?, ?, '{}', '2026-12-01T00:00:00.000000Z')""",
            (sha, len(models), json.dumps(models)),
        )
        conn.execute(
            """INSERT INTO model_catalog_state(
                   backend, last_checked_at, last_status, last_snapshot_id, last_error, consecutive_errors)
               VALUES('agy', '2026-12-01T00:00:00.000000Z', 'INITIAL', 'CAT-1', NULL, 0)"""
        )
        conn.commit()


def _probe(db_path: Path, slug: str) -> None:
    """One PASSED probe on the current suite: what makes a model eligible for the gate."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO model_probe_runs(
                   probe_run_id, backend, model_slug, suite_version, catalog_snapshot_id, status, score,
                   metrics_json, conversation_id, attestation_status, error, started_at, finished_at)
               VALUES(?, 'agy', ?, ?, 'CAT-1', 'PASSED', 1.0, ?, NULL, 'RUNTIME_ATTESTED', NULL, 't', 't')""",
            (
                f"PROBE-{slug}",
                slug,
                model_probes.SUITE_VERSION,
                json.dumps({"suite_sha256": model_probes.suite_sha256()}),
            ),
        )
        conn.commit()


def _seed(db_path: Path) -> None:
    """One project, one run, two findings, one approval, the catalogue, the snapshot, the table and a quota sample.

    `F-1` is a verified finding the approval covers; `F-2` is a verified finding whose fix the verifier rejected, so
    `remediations.replan` has something to replan. The catalogue has two efforts of one line (both in the routing
    table, so both are planned) and one model with no probe (so `models.probe` has a candidate). The quota sample is
    the reading the measurement plan gates on, so no `agy -p /usage` is ever run.
    """
    repo = db_path.parent / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    expires = (datetime.now(timezone.utc) + timedelta(hours=6)).isoformat()
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, approval_mode,
                   fix_mode)
               VALUES('alpha', 'Alpha', ?, 'p-1', 'strict', 'headless')""",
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
                   evidence_validation_status, last_seen_run_id, remediation_review)
               VALUES('F-2', 'alpha', 'RUN-1', 'fp-F-2', 'Unvalidated payload', 'V3', 'BUG-LOGIC', 'E2',
                      'HIGH', 'CONFIRMED', 'service.py', 30, 30, 'x', 'y', 'z', 'OPEN', 'VERIFIED', 0, 0,
                      'PASSED', 'RUN-1', 'the fix disables the check')"""
        )
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids, base_commit,
                   working_tree_hash, status, authorized_by, created_at, expires_at)
               VALUES('AP-1', 'alpha', 'RUN-1', ?, '["F-1"]', 'abc123', 'def456', 'AUTHORIZED', 'tester',
                      '2026-12-01T00:00:00+00:00', ?)""",
            (APPROVAL_TOKEN, expires),
        )
        conn.execute(
            """INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source)
               VALUES(?, '5h', 80.0, NULL, '2026-12-01T00:00:00+00:00', 'agy /usage')""",
            (GEMINI_POOL,),
        )
        conn.commit()
    _catalogue(db_path)
    for slug in PROBED:
        _probe(db_path, slug)
    add_snapshot(db_path, list(DISCOVERY_MODELS))
    add_routing_table(db_path, DEFAULT_V2_TABLE)


def _twin_db(env: dict[str, Any], name: str) -> Path:
    """A second database with the same seed: the terminal path runs on it, and the calls and rows are compared."""
    db_path = env["home"] / "database" / f"{name}.db"
    initialize(db_path)
    _seed(db_path)
    return db_path


def _rows(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _context(db_path: Path, home: Path, job: dict[str, Any]) -> kinds.JobContext:
    """The job context the Engine's child builds, without a child: the handler runs in this process."""
    return kinds.JobContext(
        job=dict(job), db_path=Path(db_path), app_home=Path(home), set_step=lambda step: None
    )


def _job_row(operation: str, params: dict[str, Any]) -> dict[str, Any]:
    """A job row as the queue stores it: the payload is the JSON column the context reads."""
    return {
        "job_id": f"JOB-{operation}",
        "kind": "model_task",
        "payload_json": json.dumps({"operation": operation, "params": params, "trigger": "gui"}),
        "wake_count": 0,
    }


def _engine_state(home: Path) -> None:
    """A live ``engine.json`` for this process, as the Engine writes it: the control previews read it."""
    target = paths.engine_state_path(home)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(
            {
                "pid": os.getpid(),
                "process_start": osplatform.process_start(os.getpid()),
                "version": "0.1.0.dev0",
                "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "api_port": None,
            }
        ),
        encoding="utf-8",
    )


def _record_lock(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Record every measurement lock the code under test takes, and take none."""
    from agi_maestro import model_lanes

    entered: list[Path] = []

    @contextmanager
    def lock(home: Path) -> Any:
        entered.append(Path(home))
        yield True

    monkeypatch.setattr(model_lanes, "measure_lock", lock)
    return entered


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A throw-away database, its seed, the fake catalogue CLI and the real API server on it."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _seed(db_path)
    clock = _Clock()
    engine = _EngineControl()
    # The catalogue CLI is a file this test owns: `catalogue_call` finds it and nothing is ever run.
    fake_agy = tmp_path / "bin" / "agy"
    fake_agy.parent.mkdir(parents=True, exist_ok=True)
    fake_agy.write_text("", encoding="utf-8")
    monkeypatch.setattr("agi_maestro.model_registry.agy_executable", lambda: fake_agy)
    # The researcher is a fake backend: no web-capable CLI is ever asked.
    monkeypatch.setattr(
        "agi_maestro.model_research.resolve_research_backend",
        lambda *args, **kwargs: (_Researcher(), "vibe:glm-5-3"),
    )
    # The configuration is this test's own: an advisor, and no `[budget]` or `[quota.reserve]` from the developer's
    # machine.
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: {"advisor": {"backend": "claude"}})
    # The Engine's control previews read `engine.json`: this process is the Engine they see, so no Engine is started.
    _engine_state(tmp_path)
    api.ensure_token(tmp_path)
    log: list[tuple[str, dict[str, Any]]] = []
    server = api.start_server(
        home=tmp_path,
        db_path=db_path,
        clock=clock,
        log=lambda event, **fields: log.append((event, fields)),
        engine_control={"restart": engine.restart, "stop": engine.stop},
    )
    environment = {
        "home": tmp_path,
        "db": db_path,
        "server": server,
        "clock": clock,
        "cookie": _cookie(server),
        "log": log,
        "engine": engine,
        "agy": fake_agy,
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
) -> tuple[int, Any]:
    body: dict[str, Any] = {"family": family, "payload": payload, "preview_token": token}
    if password is not None:
        body["password"] = password
    status, _, answer = _gui_post(env["server"], "/ui/api/ops/commit", body, cookie=cookie or env["cookie"])
    return status, answer


def _commit_ok(env: dict[str, Any], family: str, payload: Any) -> dict[str, Any]:
    """Preview and commit one family with the password, and answer the commit's result."""
    preview = _preview(env, family, payload)
    status, answer = _commit(env, family, payload, preview["preview_token"], password=PASSWORD)
    assert status == 200, answer
    return answer["result"]


def _items(body: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [item for item in body["items"] if item["kind"] == kind]


def _without_db(call: dict[str, Any]) -> dict[str, Any]:
    """One recorded call without the database it ran on: the twin comparison is about the arguments."""
    return {key: value for key, value in call.items() if key != "db"}


# --- the class of every family ---------------------------------------------------------------------------------------

PAYLOADS: dict[str, dict[str, Any]] = {
    "models.sync": {"probe": True, "measure": True},
    "models.measure": {"models": ["agy:gemini-4-hydrogen-high"]},
    "models.probe": {},
    "models.research": {"lines": ["gemini-4-hydrogen"]},
    "models.evidence": {},
    "models.setup": {},
    "models.propose": {},
    "models.review": {},
    "models.dispatch": {"task_type": "ROUTINE_VERIFICATION", "prompt": "Read the ledger module."},
    "remediations.replan": {"project_key": "alpha", "run_id": "RUN-1"},
    "execution.start": {"project_key": "alpha"},
    "engine.restart": {},
    "engine.stop": {},
}


def test_the_families_of_this_part_are_the_ones_adr_0019_gives_it() -> None:
    """The static table: ten model families and the Engine's two, every one of them `critical`."""
    assert set(gui_decisions.MODEL_FAMILIES) == {
        "models.sync",
        "models.measure",
        "models.probe",
        "models.research",
        "models.evidence",
        "models.setup",
        "models.propose",
        "models.review",
        "models.dispatch",
        "remediations.replan",
        "execution.start",
    }
    assert set(gui_decisions.ENGINE_FAMILIES) == {"engine.restart", "engine.stop"}
    assert set(PAYLOADS) == set(gui_decisions.MODEL_FAMILIES) | set(gui_decisions.ENGINE_FAMILIES)
    for family in PAYLOADS:
        assert family in gui_decisions.ALL_FAMILIES
        assert family not in gui_decisions.OPERATION_FAMILIES
        assert family not in gui_decisions.SETTINGS_FAMILIES
        assert family in gui_decisions.OPERATION_LABELS


def test_every_family_of_this_part_is_critical(env: dict[str, Any]) -> None:
    """ADR 0019 §2.1: a quota-spending operation and the Engine's control are `critical`, and the preview says so."""
    for family, payload in PAYLOADS.items():
        body = _preview(env, family, payload)
        assert body["family"] == family
        assert body["class"] == gui_decisions.CLASS_CRITICAL, (family, body)
        assert body["critical"] is True, (family, body)
        assert body["title"], family
        assert body["items"], family


# --- what each preview says it will spend ----------------------------------------------------------------------------

def test_the_measure_preview_lists_each_model_its_two_calls_and_its_pool(env: dict[str, Any]) -> None:
    """The plan's models, two calls each (FIND + VERIFY), the pool each spends and the budget scope."""
    body = _preview(env, "models.measure", {})

    models = _items(body, "model")
    assert [item["id"] for item in models] == [
        "gemini-4-hydrogen-high",
        "gemini-4-hydrogen-medium",
    ]
    for item in models:
        assert "2 call(s)" in item["detail"]
        assert "find:ledger" in item["detail"] and "verify:vault" in item["detail"]
        assert GEMINI_POOL in item["detail"]
        assert item["before"] == "not measured"
        assert item["after"] == "2 call(s)"
    budget = _items(body, "budget")
    assert [item["id"] for item in budget] == ["model_measure"]
    assert "400 requests" in budget[0]["detail"]
    assert "each job under its own scope" in budget[0]["detail"]
    assert body["title"] == "Measure 2 model(s) with the two-call gate (FIND + VERIFY)"


def test_the_measure_preview_of_a_named_model_is_that_model(env: dict[str, Any]) -> None:
    """A named model is gated with the whole gate suite, whatever the plan would have chosen."""
    body = _preview(env, "models.measure", {"models": ["agy:gemini-4-argon-high"]})

    assert [item["id"] for item in _items(body, "model")] == ["agy:gemini-4-argon-high"]
    assert "2 call(s)" in _items(body, "model")[0]["detail"]


def test_the_probe_preview_lists_the_models_and_the_fixture_count(env: dict[str, Any]) -> None:
    """The models and the fixture count per model: one probe call each, on the suite's own files."""
    body = _preview(env, "models.probe", {})

    models = _items(body, "model")
    # The preview names exactly the command's own selection (`probe_candidates`), in its order.
    expected = list(model_probes.probe_candidates(env["db"], models=None, only_unprobed=True)["candidates"])
    assert [item["id"] for item in models] == expected
    assert "gemini-4-argon-high" in expected
    assert "one probe call" in models[0]["detail"]
    assert f"({len(model_probes.load_suite()[0])} files)" in models[0]["detail"]
    assert model_probes.SUITE_VERSION in models[0]["detail"]
    assert [item["id"] for item in _items(body, "budget")] == ["model_measure"]


def test_the_sync_preview_lists_the_catalogue_call_and_the_steps_it_turns_on(env: dict[str, Any]) -> None:
    """`agy models`, then the probe candidates and the measurement plan's models, with their pools."""
    body = _preview(env, "models.sync", {"probe": True, "measure": True})

    calls = _items(body, "call")
    assert [item["id"] for item in calls] == ["agy models"]
    assert str(env["agy"]) in calls[0]["detail"]
    assert "spends no model quota" in calls[0]["detail"]
    models = _items(body, "model")
    # The probe candidates (the command's own selection), then the measurement plan's models.
    probed = list(model_probes.probe_candidates(env["db"], models=None, only_unprobed=True)["candidates"])
    assert [item["id"] for item in models] == probed + ["gemini-4-hydrogen-high", "gemini-4-hydrogen-medium"]
    assert "one probe call" in models[0]["detail"]
    measured = {item["id"]: item for item in models}["gemini-4-hydrogen-high"]
    assert GEMINI_POOL in measured["detail"]
    assert [item["id"] for item in _items(body, "budget")] == ["model_measure"]
    assert any("estimate" in warning for warning in body["warnings"])


def test_the_sync_preview_without_flags_is_the_catalogue_call_alone(env: dict[str, Any]) -> None:
    """`models sync` with no flag only runs `agy models`: no model is probed or measured."""
    body = _preview(env, "models.sync", {})

    assert [item["id"] for item in _items(body, "call")] == ["agy models"]
    assert _items(body, "model") == []
    assert _items(body, "budget") == []
    assert body["title"] == "Sync the model catalogue"


def test_the_research_preview_names_the_lines_and_the_researcher(env: dict[str, Any]) -> None:
    """The lines, the model doing the research, and that the results are untrusted evidence."""
    body = _preview(env, "models.research", {"lines": ["gemini-4-hydrogen"]})

    assert [item["id"] for item in _items(body, "line")] == ["gemini-4-hydrogen"]
    models = _items(body, "model")
    assert [item["id"] for item in models] == ["vibe:glm-5-3"]
    assert "one web research call" in models[0]["detail"]
    assert any("untrusted evidence" in warning for warning in body["warnings"])


def test_the_evidence_preview_names_the_sources_it_reads(env: dict[str, Any]) -> None:
    """The published benchmark sources, read through the program's own fetcher, and the researcher."""
    body = _preview(env, "models.evidence", {})

    sources = _items(body, "source")
    assert "Artificial Analysis Intelligence Index" in [item["id"] for item in sources]
    assert "SEC-bench Pro" in [item["id"] for item in sources]
    assert all("program's own fetcher" in item["detail"] for item in sources if item["id"] != "vendor hosts")
    hosts = [item for item in sources if item["id"] == "vendor hosts"]
    assert hosts and "blog.google" in hosts[0]["detail"]
    assert [item["id"] for item in _items(body, "model")] == ["vibe:glm-5-3"]


def test_a_review_without_an_advisor_is_refused_at_the_preview(env: dict[str, Any],
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import model_review

    monkeypatch.setattr(model_review, "advisor_backend", lambda config=None: None)

    with pytest.raises(gui_decisions.DecisionError, match="no advisor is set"):
        gui_decisions._models_review_preview(env["db"], {})


def test_the_setup_preview_names_its_steps_and_the_waiting_proposal(env: dict[str, Any]) -> None:
    """Index, review and propose, and what happens to the proposal under each automatic-approval setting."""
    from agi_maestro import model_routing_proposals

    model_routing_proposals.set_auto_approve(env["db"], True, decided_by="tester")
    automatic = _preview(env, "models.setup", {})
    assert any("Automatic approval is on" in warning for warning in automatic["warnings"])
    assert not any("routing.proposal.approve" in warning for warning in automatic["warnings"])

    model_routing_proposals.set_auto_approve(env["db"], False, decided_by="tester")
    body = _preview(env, "models.setup", {})

    assert [item["id"] for item in _items(body, "step")] == ["index", "review", "propose"]
    assert [item["id"] for item in _items(body, "call")] == ["agy models"]
    assert any("routing.proposal.approve" in warning for warning in body["warnings"])
    assert any("model_measure" in warning for warning in body["warnings"])


def test_the_propose_preview_says_the_proposal_waits_for_approval(env: dict[str, Any]) -> None:
    """A proposal is stored and waits for `routing.proposal.approve`; no model call is made."""
    body = _preview(env, "models.propose", {})

    proposals = _items(body, "proposal")
    assert [item["id"] for item in proposals] == ["routing"]
    assert "no model call" in proposals[0]["detail"]
    assert proposals[0]["before"] == "no proposal waits"
    assert any("routing.proposal.approve" in warning for warning in body["warnings"])


def test_the_replan_preview_names_the_rejected_fixes_and_the_models(env: dict[str, Any]) -> None:
    """The findings whose fix the verifier rejected, the planner and the reviewer on another line."""
    body = _preview(env, "remediations.replan", {"project_key": "alpha", "run_id": "RUN-1"})

    findings = _items(body, "finding")
    assert [item["id"] for item in findings] == ["F-2"]
    assert findings[0]["before"] == "the fix the verifier rejected"
    models = _items(body, "model")
    assert [item["id"] for item in models] == ["gemini-4-hydrogen-high", "glm-5-3"]
    assert "REPAIR_PLANNING" in models[0]["detail"]
    assert "CRITICAL_VERIFICATION" in models[1]["detail"]
    assert [item["id"] for item in _items(body, "budget")] == ["audit"]


def test_the_execution_start_preview_names_the_approval_its_findings_and_the_fix_mode(
    env: dict[str, Any],
) -> None:
    """The approval, its findings, the fix mode, and that an Engine job will run it."""
    body = _preview(env, "execution.start", {"project_key": "alpha"})

    findings = _items(body, "finding")
    assert [item["id"] for item in findings] == ["F-1"]
    assert findings[0]["after"] == "fixed in an isolated worktree"
    approvals = _items(body, "approval")
    assert [item["id"] for item in approvals] == ["AP-1"]
    assert "AUTHORIZED" in approvals[0]["detail"]
    assert "tester" in approvals[0]["detail"]
    assert [item["id"] for item in _items(body, "job")] == ["execution"]
    assert any("headless" in warning for warning in body["warnings"])
    assert any("token is never shown" in warning for warning in body["warnings"])
    assert body["title"] == "Start the approved execution of run RUN-1 in project alpha"


def test_the_engine_restart_preview_says_the_jobs_keep_their_leases_and_every_session_ends(
    env: dict[str, Any],
) -> None:
    """Running jobs keep their leases and resume; every session ends, because sessions live in memory."""
    body = _preview(env, "engine.restart", {})

    assert [item["id"] for item in _items(body, "job")] == ["leases"]
    assert [item["id"] for item in _items(body, "session")] == ["sessions"]
    assert "sign in again" in _items(body, "session")[0]["detail"]
    assert [item["id"] for item in _items(body, "engine")] == ["restart"]
    assert "engine start" in _items(body, "engine")[0]["detail"]  # how the Engine comes back


def test_the_engine_stop_preview_says_the_gui_comes_back_only_from_the_terminal(
    env: dict[str, Any],
) -> None:
    """The GUI stops with the Engine and comes back only from the desktop shortcut or the terminal."""
    body = _preview(env, "engine.stop", {})

    assert [item["id"] for item in _items(body, "engine")] == ["stop"]
    # The preview read the Engine's own state: this process is the Engine `engine.json` names.
    assert _items(body, "engine")[0]["before"] == "running"
    assert [item["id"] for item in _items(body, "gui")] == ["gui"]
    assert any("desktop shortcut" in warning for warning in body["warnings"])
    assert any("terminal" in warning for warning in body["warnings"])


def test_a_sync_without_agy_still_reads_the_index_the_table_and_the_proposal(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A computer without `agy` gets a skipped catalogue, never an aborted sync (ADR 0024 §1).

    `_models_sync` used to run `agy models` unconditionally, so a user with `claude`, `vibe`, `codex` or `ollama` and no
    `agy` got `CatalogError("agy executable not found.")`, `status = "ERROR"`, and every later step — the published
    index, the eligibility refresh, the advisor's review, the proposal and the notices — was skipped with it. The
    catalogue step is now a skip, and the rest of the sync runs for the CLIs the machine does have.
    """
    monkeypatch.setattr("agi_maestro.model_registry.agy_executable", lambda: None)
    # The catalogue step's own filesystem lookup, and the process it would start: neither may run.
    monkeypatch.setattr("agi_maestro.model_catalog.agy_executable", lambda: None)

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("`agy models` ran on a computer without agy")

    monkeypatch.setattr("agi_maestro.model_catalog.run_agy_models", refuse)

    result = model_ops.sync_document(env["db"], propose=True, review=None, evidence=False)

    assert (result["backend"], result["status"], result["reason"]) == ("agy", "SKIPPED", "NOT_INSTALLED")
    assert "not installed" in result["detail"]
    # Every later step ran: the eligibility table was recomputed from the snapshot, the proposal was made and the
    # notices were stored. On the old code none of the three keys exists: the ERROR status skipped them all.
    assert result["eligibility"]["snapshot_taken_at"]
    assert result["proposal"]["status"] != "NO_SNAPSHOT"
    assert "notices" in result


# --- what each preview refuses ---------------------------------------------------------------------------------------

def test_the_sync_preview_names_the_skipped_catalogue_when_agy_is_not_installed(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A computer without `agy` is not refused: the catalogue step is skipped and every other step runs.

    `agy models` is agy's own catalogue (ADR 0024 §1). Without it the sync still reads the other backends' models, the
    published index, the eligibility table and the advisor's review, so the preview says the step does not run instead
    of refusing the whole operation for a catalogue nobody asked about.
    """
    monkeypatch.setattr("agi_maestro.model_registry.agy_executable", lambda: None)

    for family in ("models.sync", "models.setup"):
        body = _preview(env, family, {})
        call = _items(body, "call")[0]
        assert call["id"] == "agy models"
        assert call["detail"] == "not run: `agy` is not installed, so its catalogue is skipped"
        assert body["class"] == "critical"


def test_the_measure_preview_refuses_a_catalogue_with_nothing_to_measure(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No model has a PASSED probe: the preview refuses instead of asking for the password for nothing."""
    monkeypatch.setattr(
        "agi_maestro.model_benchmarks.measurement_plan",
        lambda *args, **kwargs: {"todo": [], "deferred": [], "eligible": [], "quota": None},
    )

    status, body = _preview_status(env, "models.measure", {})
    assert status == 400
    assert "Nothing to measure" in body["message"]
    assert 'press "Test models" on the Models screen' in body["message"]
    assert "agimaestro models probe" not in body["message"]


def test_the_measure_preview_refuses_a_model_the_policy_denies(env: dict[str, Any]) -> None:
    """The check `run_suite` makes before its first call: a family the backend may not run is refused."""
    status, body = _preview_status(env, "models.measure", {"models": ["agy:deepseek-v3-high"]})

    assert status == 400
    assert "may not be measured" in body["message"]
    assert "deepseek" in body["message"]


def test_the_probe_preview_refuses_a_catalogue_with_nothing_to_probe(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command's own detail when there is no catalogue snapshot to select from."""
    monkeypatch.setattr(
        "agi_maestro.model_probes.probe_candidates",
        lambda *args, **kwargs: {
            "candidates": [],
            "skipped": [],
            "detail": "No catalogue snapshot; run `agimaestro models sync` first.",
        },
    )

    status, body = _preview_status(env, "models.probe", {})
    assert status == 400
    assert body["message"] == "No catalogue snapshot; run `agimaestro models sync` first."


def test_the_research_and_evidence_previews_refuse_a_catalogue_with_no_policy_allowed_model(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command's own ValueError when the catalogue offers nothing to research."""
    monkeypatch.setattr("agi_maestro.model_research.research_targets", lambda *args, **kwargs: {})

    for family in ("models.research", "models.evidence"):
        status, body = _preview_status(env, family, {})
        assert status == 400, family
        assert body["message"] == (
            "No policy-allowed models in the catalogue; run `agimaestro models sync` first."
        )


def test_the_research_preview_refuses_a_line_the_catalogue_does_not_offer(env: dict[str, Any]) -> None:
    """A line the command would not research is refused with the lines the catalogue does offer."""
    status, body = _preview_status(env, "models.research", {"lines": ["not-a-line"]})

    assert status == 400
    assert "not-a-line" in body["message"]
    assert "gemini-4-hydrogen" in body["message"]


def test_the_propose_preview_refuses_without_a_discovery_snapshot(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing to build a proposal from: the refusal names the GUI's way to a first discovery."""
    monkeypatch.setattr("agi_maestro.discovery.latest_snapshot", lambda *args, **kwargs: None)

    status, body = _preview_status(env, "models.propose", {})
    assert status == 400
    assert body["message"].startswith("Cannot propose a routing table: ")
    assert 'press "Run now" on the "Model list update" schedule' in body["message"]


def test_a_different_model_operation_is_refused_while_one_is_queued(env: dict[str, Any]) -> None:
    """The queue keys a model task by its operation alone: a second request's models would be dropped silently."""
    first = {"models": ["agy:gemini-4-argon-high"]}
    queued = _commit_ok(env, "models.measure", first)
    other = {"models": ["agy:gemini-4-hydrogen-high"]}
    preview = _preview(env, "models.measure", other)

    status, body = _commit(env, "models.measure", other, preview["preview_token"], password=PASSWORD)

    assert status == 400, body
    assert f"already queued as {queued['job_id']}" in body["message"]
    repeated = _commit_ok(env, "models.measure", first)
    assert repeated["deduplicated"] is True and repeated["job_id"] == queued["job_id"]


def test_the_measure_preview_shows_the_limit_of_the_pool_it_spends(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A limit written for a pool is the one that pool's calls are held to, not the wildcard."""
    config = {"advisor": {"backend": "claude"}, "budget": {"model_measure": {GEMINI_POOL: {"max_requests": 20}}}}
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: config)

    budget = _items(_preview(env, "models.measure", {}), "budget")

    assert f"{GEMINI_POOL}: 20 requests" in budget[0]["detail"]


def test_the_replan_preview_refuses_a_run_with_nothing_to_replan(env: dict[str, Any]) -> None:
    """A run whose verified findings all have a fix the verifier accepted has nothing to replan."""
    with connect(env["db"]) as conn:
        conn.execute("UPDATE findings SET remediation_safe=1 WHERE finding_id='F-2'")
        conn.commit()

    status, body = _preview_status(env, "remediations.replan", {"project_key": "alpha", "run_id": "RUN-1"})
    assert status == 400
    assert "Nothing to replan" in body["message"]


def test_the_replan_preview_refuses_a_run_of_another_project(env: dict[str, Any]) -> None:
    """The command's own check: a run that belongs to another project is never acted on."""
    status, body = _preview_status(env, "remediations.replan", {"project_key": "beta", "run_id": "RUN-1"})

    assert status == 400
    assert "belongs to project 'alpha'" in body["message"]


def test_the_replan_preview_refuses_without_a_routing_table(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dispatcher's own preflight: without an active table the command refuses, so the preview does too."""
    from agi_maestro.model_registry import RoutingTableError

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise RoutingTableError("No ACTIVE routing table; run `agimaestro models setup`.")

    monkeypatch.setattr("agi_maestro.model_registry.get_active_routing_table", refuse)

    status, body = _preview_status(env, "remediations.replan", {"project_key": "alpha", "run_id": "RUN-1"})
    assert status == 400
    assert "No ACTIVE routing table" in body["message"]


def test_the_execution_start_preview_refuses_without_an_approval(env: dict[str, Any]) -> None:
    """No approval to start: the terminal's own refusal, before the password is asked."""
    with connect(env["db"]) as conn:
        conn.execute("UPDATE execution_approvals SET status='CONSUMED' WHERE approval_id='AP-1'")
        conn.commit()

    status, body = _preview_status(env, "execution.start", {"project_key": "alpha"})
    assert status == 400
    assert "No approval for project 'alpha'" in body["message"]


def test_the_execution_start_preview_refuses_an_expired_approval(env: dict[str, Any]) -> None:
    """An approval past its window cannot start an execution, and the preview says so."""
    with connect(env["db"]) as conn:
        conn.execute(
            "UPDATE execution_approvals SET expires_at='2020-01-01T00:00:00+00:00' WHERE approval_id='AP-1'"
        )
        conn.commit()

    status, body = _preview_status(env, "execution.start", {"project_key": "alpha"})
    assert status == 400
    assert "No approval for project 'alpha'" in body["message"]


# --- the commit runs the command's own path --------------------------------------------------------------------------

def test_the_sync_commit_enqueues_the_job_that_runs_the_command(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job's payload is the operation and the flags, and the handler runs `models sync` with them."""
    calls: list[tuple[argparse.Namespace, dict[str, Any]]] = []
    monkeypatch.setattr(
        cli,
        "_models_sync",
        lambda args, **kwargs: calls.append((args, kwargs)) or {"status": "UNCHANGED"},
    )
    payload = {"probe": True, "measure": False}

    result = _commit_ok(env, "models.sync", payload)

    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='model_task'")[0]
    assert json.loads(job["payload_json"]) == {
        "operation": "sync",
        "params": {"probe": True, "measure": False},
        "trigger": "gui",
    }
    assert job["dedupe_key"] == "model_task:sync"
    assert result["job_id"] == job["job_id"]
    assert result["operation"] == "sync"
    assert result["status"] == "STARTED"

    outcome = model_task.model_task_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome
    args, kwargs = calls[0]
    assert (args.models_command, args.probe, args.measure) == ("sync", True, False)
    assert kwargs["db_path"] == env["db"]


def test_the_measure_commit_runs_the_function_the_command_runs(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job's handler calls `model_ops.measure_document` with exactly the arguments the terminal's branch does."""
    recorded: list[dict[str, Any]] = []

    def record(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        recorded.append({"db": Path(db_path), **{k: v for k, v in kwargs.items() if k != "progress"}})
        return {"measured": {}}

    monkeypatch.setattr(model_ops, "measure_document", record)
    payload = {"models": ["agy:gemini-4-hydrogen-high"]}

    _commit_ok(env, "models.measure", payload)
    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='model_task'")[0]
    outcome = model_task.model_task_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome

    # The terminal's own branch, on a twin database: the same call.
    twin = _twin_db(env, "twin-measure")
    monkeypatch.setattr(cli, "DB_PATH", twin)
    monkeypatch.setattr(cli, "_print_json", lambda document: None)
    cli._models_command(
        argparse.Namespace(models_command="measure", model=["agy:gemini-4-hydrogen-high"], max=3, reps=1)
    )

    assert recorded[0]["db"] == env["db"] and recorded[1]["db"] == twin
    assert _without_db(recorded[0]) == _without_db(recorded[1])
    assert recorded[0]["models"] == ["agy:gemini-4-hydrogen-high"]
    assert recorded[0]["max_models"] == 3 and recorded[0]["reps"] == 1


def test_the_probe_commit_runs_the_function_the_command_runs(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job's handler calls `model_ops.probe_document` with exactly the arguments the terminal's branch does."""
    recorded: list[dict[str, Any]] = []

    def record(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        recorded.append({"db": Path(db_path), **{k: v for k, v in kwargs.items() if k != "progress"}})
        return {"results": [], "skipped": []}

    monkeypatch.setattr(model_ops, "probe_document", record)

    _commit_ok(env, "models.probe", {})
    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='model_task'")[0]
    outcome = model_task.model_task_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome

    twin = _twin_db(env, "twin-probe")
    monkeypatch.setattr(cli, "DB_PATH", twin)
    monkeypatch.setattr(cli, "_print_json", lambda document: None)
    cli._models_command(
        argparse.Namespace(models_command="probe", model=None, reprobe=False, max=4, timeout=300)
    )

    assert recorded[0]["db"] == env["db"] and recorded[1]["db"] == twin
    assert _without_db(recorded[0]) == _without_db(recorded[1])
    assert recorded[0]["reprobe"] is False
    assert recorded[0]["max_probes"] == 4 and recorded[0]["timeout"] == 300


def test_the_research_and_evidence_commits_run_the_functions_the_commands_run(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each job's handler calls the same document function, with the command's own timeout.

    The research job also names the lines it researches (the preview's lines); the terminal command names none, so
    it researches every policy-allowed line.
    """
    recorded: list[tuple[str, dict[str, Any]]] = []

    def record(name: str) -> Any:
        def _record(db_path: Path, **kwargs: Any) -> dict[str, Any]:
            recorded.append((name, {"db": Path(db_path), **kwargs}))
            return {"status": "COMPLETED"}

        return _record

    monkeypatch.setattr(model_ops, "research_document", record("research"))
    monkeypatch.setattr(model_ops, "evidence_document", record("evidence"))

    _commit_ok(env, "models.research", {})
    _commit_ok(env, "models.evidence", {})
    jobs = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='model_task' ORDER BY rowid")
    assert [json.loads(job["payload_json"])["operation"] for job in jobs] == ["research", "evidence"]
    for job in jobs:
        outcome = model_task.model_task_handler(_context(env["db"], env["home"], job))
        assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome

    twin = _twin_db(env, "twin-research")
    monkeypatch.setattr(cli, "DB_PATH", twin)
    monkeypatch.setattr(cli, "_print_json", lambda document: None)
    cli._models_command(argparse.Namespace(models_command="research", timeout=600))
    cli._models_command(argparse.Namespace(models_command="evidence", show=False, timeout=900))

    every_line = sorted(model_research.research_targets(env["db"]))
    assert recorded[0] == ("research", {"db": env["db"], "timeout": 600, "lines": every_line})
    assert recorded[1] == ("evidence", {"db": env["db"], "timeout": 900})
    assert recorded[2] == ("research", {"db": twin, "timeout": 600})
    assert recorded[3] == ("evidence", {"db": twin, "timeout": 900})


def test_the_research_commit_names_the_lines_the_preview_named(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A confirmation of one line enqueues that line, and the job researches exactly it."""
    recorded: list[dict[str, Any]] = []

    def record(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        recorded.append({"db": Path(db_path), **{key: value for key, value in kwargs.items() if key != "progress"}})
        return {"status": "COMPLETED", "report": {"lines": []}}

    monkeypatch.setattr(model_ops, "research_document", record)
    targets = sorted(model_research.research_targets(env["db"]))
    assert len(targets) > 1
    payload = {"lines": [targets[0]]}

    preview = _preview(env, "models.research", payload)
    preview_lines = [item["id"] for item in _items(preview, "line")]
    assert preview_lines == [targets[0]]

    _commit_ok(env, "models.research", payload)

    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='model_task'")[0]
    assert json.loads(job["payload_json"])["params"] == {"lines": preview_lines}
    outcome = model_task.model_task_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome
    assert recorded[0]["lines"] == preview_lines


def test_the_research_commit_without_lines_names_every_policy_allowed_line(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No line named: the preview names every policy-allowed line, and the job's payload names the same ones."""
    recorded: list[dict[str, Any]] = []

    def record(db_path: Path, **kwargs: Any) -> dict[str, Any]:
        recorded.append({"db": Path(db_path), **{key: value for key, value in kwargs.items() if key != "progress"}})
        return {"status": "COMPLETED", "report": {"lines": []}}

    monkeypatch.setattr(model_ops, "research_document", record)
    every_line = sorted(model_research.research_targets(env["db"]))

    preview = _preview(env, "models.research", {})
    preview_lines = [item["id"] for item in _items(preview, "line")]
    assert preview_lines == every_line

    _commit_ok(env, "models.research", {})

    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='model_task'")[0]
    assert json.loads(job["payload_json"])["params"] == {"lines": every_line}
    outcome = model_task.model_task_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome
    assert recorded[0]["lines"] == every_line


def test_the_research_document_hands_the_lines_to_the_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`model_ops.research_document` passes the lines through; the terminal's call names none, so it passes `None`."""
    recorded: list[dict[str, Any]] = []
    monkeypatch.setattr(
        model_research,
        "run_research",
        lambda db_path, **kwargs: recorded.append({"db": Path(db_path), **kwargs}) or {"status": "COMPLETED"},
    )

    model_ops.research_document(tmp_path / "db.sqlite", timeout=600, lines=["gemini-4-hydrogen"])
    model_ops.research_document(tmp_path / "db.sqlite", timeout=600)

    assert recorded[0]["lines"] == ["gemini-4-hydrogen"]
    assert recorded[1]["lines"] is None
    assert recorded[0]["timeout_seconds"] == recorded[1]["timeout_seconds"] == 600


def test_the_propose_commit_runs_the_function_the_command_runs(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job's handler calls `model_ops.propose_document` on the job's own database."""
    recorded: list[Path] = []
    monkeypatch.setattr(
        model_ops, "propose_document", lambda db_path: recorded.append(Path(db_path)) or {"status": "PROPOSAL"}
    )

    _commit_ok(env, "models.propose", {})
    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='model_task'")[0]
    outcome = model_task.model_task_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome

    twin = _twin_db(env, "twin-propose")
    monkeypatch.setattr(cli, "DB_PATH", twin)
    monkeypatch.setattr(cli, "_print_json", lambda document: None)
    cli._models_command(argparse.Namespace(models_command="propose"))

    assert recorded == [env["db"], twin]


def test_the_setup_commit_enqueues_the_job_the_command_enqueues(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`models setup`'s own background path: the `model_measure` job, with the trigger `gui`."""
    twin = _twin_db(env, "twin-setup")
    monkeypatch.setattr(cli, "DB_PATH", twin)
    monkeypatch.setattr(cli, "APP_HOME", env["home"])
    expected = cli._launch_models_setup(ensure=lambda *args, **kwargs: None)

    result = _commit_ok(env, "models.setup", {})

    columns = "kind, project_key, state, dedupe_key, max_attempts"
    assert _rows(env["db"], f"SELECT {columns} FROM engine_jobs WHERE kind='model_measure'") == _rows(
        twin, f"SELECT {columns} FROM engine_jobs WHERE kind='model_measure'"
    )
    assert result["status"] == expected["status"] == "STARTED"
    assert result["deduplicated"] is expected["deduplicated"] is False
    payload = json.loads(
        _rows(env["db"], "SELECT payload_json FROM engine_jobs WHERE kind='model_measure'")[0]["payload_json"]
    )
    assert payload == {"trigger": "gui"}


def test_the_replan_commit_enqueues_the_job_that_runs_the_command(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job carries the project and the run the command resolves, and the handler runs the command's function."""
    recorded: list[dict[str, Any]] = []
    monkeypatch.setattr(
        remediation_replan,
        "replan_unsafe_remediations",
        lambda db_path, **kwargs: recorded.append({"db": Path(db_path), **kwargs})
        or {"status": "ACCEPTED", "candidates": ["F-2"], "accepted": ["F-2"], "rejected": []},
    )

    result = _commit_ok(env, "remediations.replan", {"project_key": "alpha", "run_id": "RUN-1"})

    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='remediation_replan'")[0]
    assert json.loads(job["payload_json"]) == {
        "project_key": "alpha",
        "run_id": "RUN-1",
        "trigger": "gui",
    }
    assert job["project_key"] == "alpha"
    assert result["job_id"] == job["job_id"]

    outcome = replan.remediation_replan_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome
    assert outcome.result["accepted"] == 1
    assert recorded[0]["project_key"] == "alpha" and recorded[0]["run_id"] == "RUN-1"

    # The terminal's own resolution, on a twin database: the same run and the same finding.
    twin = _twin_db(env, "twin-replan")
    target = remediation_replan.replan_target(twin, "alpha", "RUN-1")
    assert target["run_id"] == "RUN-1"
    assert [finding["finding_id"] for finding in target["findings"]] == ["F-2"]


def test_the_execution_start_commit_enqueues_the_job_the_terminal_enqueues(env: dict[str, Any]) -> None:
    """`execute-approved --background`'s own function, on a twin database: the same job and the same approval."""
    twin = _twin_db(env, "twin-start")

    result = _commit_ok(env, "execution.start", {"project_key": "alpha"})

    expected = executor.start_approved_execution(
        twin, env["home"], "alpha", trigger="cli", ensure=lambda *args, **kwargs: None
    )
    columns = "kind, project_key, state, dedupe_key, max_attempts"
    assert _rows(env["db"], f"SELECT {columns} FROM engine_jobs WHERE kind='execution'") == _rows(
        twin, f"SELECT {columns} FROM engine_jobs WHERE kind='execution'"
    )
    assert result["status"] == expected["status"] == "STARTED"
    assert result["approval_id"] == expected["approval_id"] == "AP-1"
    assert result["run_id"] == expected["run_id"] == "RUN-1"
    assert result["approval"]["mode"] == expected["approval"]["mode"] == "human_terminal"


def test_the_execution_start_commit_never_returns_or_logs_the_approval_token(env: dict[str, Any]) -> None:
    """The token is the user's authorization: the answer, the job row and the event carry the id, never the token."""
    result = _commit_ok(env, "execution.start", {"project_key": "alpha"})

    assert APPROVAL_TOKEN not in json.dumps(result)
    job = _rows(env["db"], "SELECT payload_json, result_json FROM engine_jobs WHERE kind='execution'")[0]
    assert APPROVAL_TOKEN not in json.dumps(job)
    events = _rows(env["db"], "SELECT details FROM audit_events WHERE event_type='EXECUTION_JOB_ENQUEUED'")
    assert events and APPROVAL_TOKEN not in json.dumps(events)
    assert "AP-1" in json.dumps(events)


def test_the_engine_restart_commit_starts_the_helper_through_the_launcher(env: dict[str, Any]) -> None:
    """The API's own seam: the restart is the injected launcher, and no process is started."""
    result = _commit_ok(env, "engine.restart", {})

    assert env["engine"].restarts == [{"home": env["home"], "db_path": env["db"]}]
    assert result["status"] == "RESTARTING"
    assert result["helper_pid"] == 4242


def test_the_engine_stop_commit_calls_the_runners_stop(env: dict[str, Any]) -> None:
    """The API's own seam: the stop is the runner's, without waiting, so the answer reaches the browser."""
    result = _commit_ok(env, "engine.stop", {})

    assert env["engine"].stops == [{"home": env["home"], "wait": False}]
    assert result["running"] is True and result["stopped"] is False


def test_the_engine_families_default_to_the_runners_own_functions(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a seam the commit is the runner's own restart and stop: the API only injects a test's."""
    restarts: list[tuple[Path, dict[str, Any]]] = []
    stops: list[tuple[Path, dict[str, Any]]] = []
    monkeypatch.setattr(
        runner,
        "restart_engine",
        lambda home, **kwargs: restarts.append((Path(home), kwargs)) or {"status": "RESTARTING"},
    )
    monkeypatch.setattr(
        runner,
        "stop_engine",
        lambda home, **kwargs: stops.append((Path(home), kwargs)) or {"running": True, "stopped": False},
    )

    gui_decisions.commit(env["db"], "engine.restart", {}, app_home=env["home"])
    gui_decisions.commit(env["db"], "engine.stop", {}, app_home=env["home"])

    assert restarts == [(env["home"], {"db_path": env["db"]})]
    assert stops == [(env["home"], {"wait": False})]


def test_the_restart_engine_starts_its_helper_through_the_launcher(tmp_path: Path) -> None:
    """`runner.restart_engine` writes the restart request and spawns `agimaestro _restart`, through the launcher.

    The request is `engine.restart` and not `engine.stop`: a stop exits 0, which a service manager leaves stopped.
    """
    spawned: list[dict[str, Any]] = []

    def spawn(command: list[str], *, env: dict[str, str], log_path: Path, home: Path) -> Any:
        spawned.append({"command": list(command), "env": dict(env), "log_path": Path(log_path), "home": Path(home)})
        return types.SimpleNamespace(pid=4242)

    result = runner.restart_engine(tmp_path, db_path=tmp_path / "database" / "agi-maestro.db", spawn=spawn)

    assert result["status"] == "RESTARTING"
    assert result["helper_pid"] == 4242
    assert result["request"]["running"] is False  # no engine.json: nothing to restart
    assert not (tmp_path / "engine.restart").exists()  # and no file the next Engine would die on
    assert spawned[0]["command"][1:4] == ["-P", "-m", "agi_maestro"]
    assert spawned[0]["command"][-1] == "_restart"
    assert spawned[0]["env"]["AGI_MAESTRO_HOME"] == str(tmp_path)
    assert spawned[0]["home"] == tmp_path


def test_the_restart_helper_waits_for_the_engine_and_starts_it(tmp_path: Path) -> None:
    """`runner.restart_helper` runs `engine start` once the Engine is gone, through the injected launcher."""
    started: list[list[str]] = []

    def run(command: list[str], **kwargs: Any) -> Any:
        started.append(list(command))
        return types.SimpleNamespace(returncode=0, stdout="Engine started: pid 1")

    result = runner.restart_helper(tmp_path, run=run, sleep=lambda seconds: None)

    assert result["status"] == "STARTED" and result["started"] is True
    assert started[0][1:4] == ["-P", "-m", "agi_maestro"]
    assert started[0][-2:] == ["engine", "start"]


# --- the measurement lock, the retry and the event log ---------------------------------------------------------------

def test_the_model_task_takes_the_measurement_lock_only_where_the_terminal_does(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job's lock is the terminal's: measure, evidence (collect) and sync with a spending step, and nothing else.

    `models probe` and `models research` spend quota but the terminal runs them without the lock, so a GUI job of
    either never parks a foreground measurement as BUSY.
    """
    entered = _record_lock(monkeypatch)
    monkeypatch.setattr(cli, "_models_command", lambda args: None)
    monkeypatch.setattr(cli, "_running_measure_job", lambda: None)
    monkeypatch.setattr(cli, "APP_HOME", env["home"])
    monkeypatch.setattr(model_ops, "run_operation", lambda *args, **kwargs: {"status": "COMPLETED"})

    cases = (
        ("sync", {}),
        ("sync", {"probe": True}),
        ("sync", {"measure": True}),
        ("sync", {"evidence": True}),
        ("measure", {}),
        ("probe", {}),
        ("research", {}),
        ("evidence", {}),
        ("propose", {}),
    )
    for operation, params in cases:
        entered.clear()
        outcome = model_task.model_task_handler(
            _context(env["db"], env["home"], _job_row(operation, dict(params)))
        )
        assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, (operation, params, outcome)
        job_locked = bool(entered)
        if job_locked:
            assert entered == [env["home"]], (operation, params)

        entered.clear()
        cli._run_models_command(
            argparse.Namespace(
                models_command=operation,
                probe=bool(params.get("probe")),
                measure=bool(params.get("measure")),
                evidence=bool(params.get("evidence")),
                show=False,
                timeout=600,
                model=None,
                reprobe=False,
                max=4,
                reps=1,
            )
        )
        terminal_locked = bool(entered)

        assert job_locked is terminal_locked, (operation, params)
        assert job_locked is model_ops.takes_measurement_lock(operation, params), (operation, params)


def test_the_model_task_retries_an_error_document_like_the_model_sync_job(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ERROR document is a retry, exactly as `model_sync` treats the same condition."""
    from agi_maestro.engine import model_sync

    monkeypatch.setattr(
        model_ops, "run_operation", lambda *args, **kwargs: {"status": "ERROR", "error": "the provider refused"}
    )
    outcome = model_task.model_task_handler(_context(env["db"], env["home"], _job_row("propose", {})))
    assert outcome.outcome == kinds.OUTCOME_FAILED
    assert outcome.retry is True
    assert outcome.error == "the provider refused"

    # The job that already retried this condition: `model_sync`'s own ERROR document.
    _record_lock(monkeypatch)
    monkeypatch.setattr(cli, "DB_PATH", env["db"])
    monkeypatch.setattr(cli, "run_models_sync", lambda **kwargs: {"status": "ERROR", "error": "the provider refused"})
    monkeypatch.setattr(discovery, "collect", lambda **kwargs: types.SimpleNamespace(discoveries=[], models=[]))
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: None)
    sync_outcome = model_sync.model_sync_handler(
        _context(env["db"], env["home"], {"job_id": "JOB-sync", "payload_json": "{}", "wake_count": 0})
    )
    assert sync_outcome.outcome == kinds.OUTCOME_FAILED
    assert sync_outcome.retry is True


def test_the_replan_job_writes_to_the_programs_events_log(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job's event log is `paths.events_log`, not a path of its own: the layout convention lives in one place."""
    sentinel = env["home"] / "elsewhere" / "events.jsonl"
    recorded: list[dict[str, Any]] = []
    monkeypatch.setattr(paths, "events_log", lambda home: sentinel)
    monkeypatch.setattr(
        remediation_replan,
        "replan_unsafe_remediations",
        lambda db_path, **kwargs: recorded.append({"db": Path(db_path), **kwargs})
        or {"status": "ACCEPTED", "candidates": [], "accepted": [], "rejected": []},
    )

    outcome = replan.remediation_replan_handler(
        _context(
            env["db"],
            env["home"],
            {
                "job_id": "JOB-replan",
                "payload_json": json.dumps({"project_key": "alpha", "run_id": "RUN-1", "trigger": "gui"}),
                "wake_count": 0,
            },
        )
    )

    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome
    assert recorded[0]["jsonl_path"] == sentinel


# --- the Engine's state in its control previews ----------------------------------------------------------------------

def test_the_engine_stop_preview_refuses_when_no_engine_runs(env: dict[str, Any]) -> None:
    """No `engine.json`: there is nothing to stop, so the preview is `400 invalid` instead of claiming a stop."""
    paths.engine_state_path(env["home"]).unlink()

    status, body = _preview_status(env, "engine.stop", {})
    assert status == 400
    assert body["error"] == "invalid"
    assert "not running" in body["message"]


def test_the_engine_stop_commit_refuses_when_the_engine_went_away(env: dict[str, Any]) -> None:
    """A stop confirmed while the Engine ran is refused when it is gone: the commit recomputes the preview."""
    preview = _preview(env, "engine.stop", {})
    paths.engine_state_path(env["home"]).unlink()

    status, answer = _commit(env, "engine.stop", {}, preview["preview_token"], password=PASSWORD)

    assert status == 400
    assert answer["error"] == "invalid"
    assert env["engine"].stops == []


def test_the_engine_restart_preview_says_when_no_engine_runs(env: dict[str, Any]) -> None:
    """A restart with no Engine running says so: the helper starts it, and no running job is claimed."""
    paths.engine_state_path(env["home"]).unlink()

    body = _preview(env, "engine.restart", {})

    engine = _items(body, "engine")
    assert [item["id"] for item in engine] == ["restart"]
    assert engine[0]["before"] == "not running"
    assert "at once" in engine[0]["detail"]
    assert _items(body, "job")[0]["before"] == "no Engine running"
    assert any("not running" in warning for warning in body["warnings"])


# --- the password ----------------------------------------------------------------------------------------------------

def test_the_password_is_required_for_every_family(env: dict[str, Any]) -> None:
    """ADR 0019 §2.1: a `critical` family asks for the GUI password, and a missing one is `401`."""
    previews = {family: _preview(env, family, payload) for family, payload in PAYLOADS.items()}
    for family, payload in PAYLOADS.items():
        status, answer = _commit(env, family, payload, previews[family]["preview_token"])
        assert status == 401, (family, answer)
        assert answer["error"] == "password_required", family
    # Nothing was done by any of them.
    assert _rows(env["db"], "SELECT job_id, kind FROM engine_jobs WHERE kind != 'notify'") == []
    assert env["engine"].restarts == [] and env["engine"].stops == []

    for family, payload in PAYLOADS.items():
        status, answer = _commit(env, family, payload, previews[family]["preview_token"], password=PASSWORD)
        assert status == 200, (family, answer)


def test_a_wrong_password_is_refused_and_counted(env: dict[str, Any]) -> None:
    """A wrong password is the sign-in's own refusal, and it counts toward the same persisted lock."""
    payload = {"project_key": "alpha"}
    preview = _preview(env, "execution.start", payload)

    status, answer = _commit(env, "execution.start", payload, preview["preview_token"], password="wrong-password")

    assert status == 403
    assert answer["error"] == "wrong_password"
    assert gui_auth.attempts_left(env["home"]) == gui_auth.MAX_ATTEMPTS - 1
    assert _rows(env["db"], "SELECT job_id FROM engine_jobs WHERE kind='execution'") == []


def test_the_bearer_token_alone_reaches_no_family_of_this_part(env: dict[str, Any]) -> None:
    """The bearer token never reaches an operation route: a session is what a family needs."""
    token = api.read_token(env["home"])
    assert token

    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": "models.measure", "payload": {}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert status == 401
    assert body["error"] == "A GUI session is required."
