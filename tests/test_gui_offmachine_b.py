"""ADR 0019 §2.1 and §2.2, part 6b: the repository's code and runtime from the GUI.

Every test here is hermetic. The API tests start the real server in a thread on port 0 against a `tmp_path` home and
call it with `http.client`; the twin tests run the terminal command on a second database and data directory with the
same seed, so "the GUI runs the terminal's own code path" is a comparison of calls and rows and not a claim. No test
starts a real Engine, an agent CLI, a browser, Docker, a container, a download or a network call: the image pins, the
sandbox, the benchmark measurement, the measurement lock, the runtime log sources and the Engine's start are all
module-level seams.

What is pinned:

- the seven families of this part are `offmachine` and the four Routine ones are `routine`, and the preview answers
  `class` and `critical == (class != "routine")`;
- each preview names exactly what the confirmation must name: the project and every field of a declaration before ->
  after with the environment's names and never a value; the declaration removed and what stops running; the sandbox
  image with its pin, the argv, the network, the limits, the timeout and the job; the source kind and its target, with
  a `command:` source's exact argv flagged `runs_on_host`; the source removed; the exposure before -> after and the
  backends that would receive scrubbed templates; each benchmark with its command, the image, the limits, the time and
  the job; and, for the Routine ones, the sources a pull reads, every enabled schedule, every step of the recovery
  pass and the backup a verification names;
- each commit equals the terminal path's effect through the seams, on a twin database and data directory;
- an unknown project, an unknown source id and a backup outside the data directory's backups folder are refused at
  preview;
- the password is required for every `offmachine` family of this part and a Routine one commits with the session
  alone;
- no environment value appears in any answer;
- the terminal's human-only gate is unchanged: no TTY and the advisor role still refuse every one of these commands.
"""

from __future__ import annotations

import argparse
import builtins
import http.client
import json
import sys
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_setup import password_payload  # noqa: E402

from agi_maestro import (  # noqa: E402
    audit_scope,
    benchmarks,
    cli,
    cli_exit,
    gui_auth,
    gui_decisions,
    paths,
    recovery,
    runtime_context,
    runtime_signals,
)
from agi_maestro.benchmarks import lock  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api, kinds, repository, runner  # noqa: E402

PASSWORD = "mango-tuesday-42"
IMAGE = "ghcr.io/example/app:1.0@sha256:" + "a" * 64
IMAGE_DIGEST = IMAGE.split("@", 1)[1]
IMAGE_ID = "sha256:" + "b" * 64
# The environment pair the declaration carries: its name is named, its value never is.
ENV_NAME = "APP_ENV"
ENV_VALUE = "super-secret-value-42"
# The benchmark the tests declare, and the argv the measurement appends its export flag to.
BENCH_NAME = "startup"
BENCH_ARGV = ["python", "-m", "pytest", "--benchmark-only"]
BENCH_TIMEOUT = 120
# The compose file the compose-mode tests declare: the service to start, its dependency, and each one's environment.
COMPOSE_FILE = "docker-compose.yml"
COMPOSE_SERVICE = "web"
COMPOSE_WEB_IMAGE = "ghcr.io/example/web:2.0"
COMPOSE_DB_IMAGE = "postgres:16"
COMPOSE_WEB_ENV = "WEB_MODE"
COMPOSE_DB_ENV = "POSTGRES_DB"
# A tagged reference with no `@sha256:`: its structured digest is the declaration's pinned local image ID.
TAGGED_IMAGE = "ghcr.io/example/app:1.0"


@pytest.fixture(autouse=True)
def _cli_process_state() -> Any:
    """`cli.main()` pins process state: never let this file's terminal run reach the next test."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- the environment -------------------------------------------------------------------------------------------------

class _Clock:
    """A clock a test moves by hand: the sessions, the lock and the preview tokens read it."""

    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: Any) -> None:
        self.now = self.now + timedelta(**kwargs)


class _EngineControl:
    """The Engine's two seams and its start: they record their call and start or stop nothing."""

    def __init__(self) -> None:
        self.restarts: list[dict[str, Any]] = []
        self.stops: list[dict[str, Any]] = []
        self.ensures: list[dict[str, Any]] = []

    def restart(self, home: Path, *, db_path: Path | None = None, **kwargs: Any) -> dict[str, Any]:
        self.restarts.append({"home": Path(home), "db_path": Path(db_path) if db_path else None})
        return {"status": "RESTARTING", "stop": {"running": True, "stopped": False}, "helper_pid": 4242}

    def stop(self, home: Path, *, wait: bool = True) -> dict[str, Any]:
        self.stops.append({"home": Path(home), "wait": bool(wait)})
        return {"stop_file": str(Path(home) / "engine.stop"), "running": True, "stopped": False,
                "waited_seconds": 0.0}

    def ensure(self, home: Path, *, db_path: Path | None = None) -> dict[str, Any]:
        self.ensures.append({"home": Path(home), "db_path": Path(db_path) if db_path else None})
        return {"pid": 4321, "started": True}


class _Images:
    """The image seam: every reference answers the pinned ID, and nothing is inspected or pulled."""

    def __init__(self, ids: dict[str, str] | None = None) -> None:
        self.ids = dict(ids or {})
        self.asked: list[str] = []

    def resolve(self, reference: str, *, inspect: Any = None, runtime: Any = None) -> str | None:
        self.asked.append(str(reference))
        return self.ids.get(str(reference), IMAGE_ID)


class _Sandbox:
    """The sandbox seam: it records the start and answers a ready document, and starts nothing."""

    starts: list[dict[str, Any]] = []

    def __init__(self, context: Any, repo_path: Any, commit: str, *, owner: Any, home: Any,
                 run_id: Any = None, **kwargs: Any) -> None:
        self.context = dict(context)
        self.repo_path = Path(repo_path)
        self.commit = str(commit)
        self.owner = dict(owner)
        self.home = Path(home)
        self.run_id = run_id
        self.context_id = "ctx-1"
        self.ready = True
        self.seconds_to_ready = 1.5
        _Sandbox.starts.append(
            {"project": self.context.get("project_key"), "commit": self.commit, "owner": self.owner,
             "home": self.home, "run_id": self.run_id}
        )

    def __enter__(self) -> "_Sandbox":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def logs(self) -> list[Any]:
        return [types.SimpleNamespace(template="GET /health failed: connection refused")]

    def teardown(self) -> dict[str, Any]:
        return {"containers": ["c1"], "network": True, "volumes": [], "snapshot": True, "errors": []}


class _Measurements:
    """The measurement seam: it records each benchmark it was asked to measure and measures nothing."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def measure(self, db: Any, *, project_key: str, context: Any, repo_path: Any, head_commit: str,
                base_commit: Any, benchmark: Any, owner: Any, home: Any, run_id: Any = None,
                exclusive: bool, **kwargs: Any) -> dict[str, Any]:
        record = dict(benchmark) if isinstance(benchmark, dict) else benchmark.as_record()
        self.calls.append(
            {"project": str(project_key), "name": str(record.get("name")), "head": str(head_commit),
             "base": base_commit, "exclusive": bool(exclusive), "owner": dict(owner)}
        )
        return {"measurement_id": f"M-{len(self.calls)}", "status": "PASS", "reason": None,
                "severity": None, "base_median": 1.0, "head_median": 1.0, "ratio_median": 1.0}


def _install_image_fakes(monkeypatch: pytest.MonkeyPatch, images: _Images) -> None:
    """Point both image-pin seams at ``images``: no image is inspected, and nothing is pulled."""
    monkeypatch.setattr(runtime_context.declaration, "resolve_image_id", images.resolve)
    monkeypatch.setattr(runtime_context.store, "resolve_image_id", images.resolve)


def _install_sandbox_fakes(monkeypatch: pytest.MonkeyPatch, commit: str = "c" * 40) -> None:
    """Point the sandbox and the commit seam at recorders: no container is ever started."""
    _Sandbox.starts = []
    monkeypatch.setattr(runtime_context, "Sandbox", _Sandbox)
    monkeypatch.setattr(runtime_context, "head_commit", lambda repo_root, **kwargs: commit)


def _install_benchmark_fakes(monkeypatch: pytest.MonkeyPatch, measurements: _Measurements) -> None:
    """Point the measurement, the base, the branch and the lock at recorders: nothing is measured."""
    monkeypatch.setattr(benchmarks.runner, "measure", measurements.measure)
    chosen = lambda repo_path, **kwargs: {  # noqa: E731 - one seam, two names
        "base": "d" * 40,
        "head": "e" * 40,
        "reason": "the test's own base",
    }
    monkeypatch.setattr(benchmarks.runner, "select_base", chosen)
    # `bench run` selects the base through the package's own re-export, so both names are the test's: no git runs.
    monkeypatch.setattr(benchmarks, "select_base", chosen)
    monkeypatch.setattr(audit_scope, "default_branch", lambda repo_path, **kwargs: "main")
    monkeypatch.setattr(lock, "acquire_exclusive", lambda db, **kwargs: lock.ACQUIRED)


def _bench_config() -> dict[str, Any]:
    """The owner's `[[benchmarks]]` entry the tests declare, and nothing else."""
    return {
        "benchmarks": [
            {
                "name": BENCH_NAME,
                "argv": list(BENCH_ARGV),
                "parser": "pytest-benchmark",
                "metric": "startup",
                "unit": "s",
                "project": "alpha",
                "timeout": BENCH_TIMEOUT,
            }
        ]
    }


def _seed_source(db_path: Path, *, key: str = "alpha", spec: str = "docker:other") -> dict[str, Any]:
    """One configured runtime log source, so a `runtime.remove` payload names a row that exists."""
    return runtime_signals.add_source(db_path, project_key=key, raw_spec=spec)


def _seed_project(db_path: Path, tmp_path: Path, *, key: str = "alpha", context: bool = True,
                  image: str = IMAGE) -> Path:
    """One registered project with a repository, and its declared runtime context unless asked otherwise."""
    repo = tmp_path / f"repo-{key}"
    repo.mkdir(parents=True, exist_ok=True)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, test_image)
               VALUES(?, ?, ?, ?, ?)""",
            (key, key.title(), str(repo), f"p-{key}", image),
        )
        conn.commit()
    if context:
        decl = runtime_context.build_declaration(
            project_key=key,
            mode="image",
            image=image,
            argv=["python", "-m", "app"],
            port=8000,
            environment=[f"{ENV_NAME}={ENV_VALUE}"],
            ready_path="/health",
            start_timeout_seconds=90,
            repo_root=repo,
        )
        with connect(db_path) as conn:
            runtime_context.save_context(conn, decl, "tester")
            conn.commit()
    return repo


def _write_compose(repo: Path) -> Path:
    """One compose file in the repository: the declared service, its dependency, and each one's environment."""
    path = repo / COMPOSE_FILE
    path.write_bytes(
        b"services:\n"
        b"  web:\n"
        b"    image: " + COMPOSE_WEB_IMAGE.encode("utf-8") + b"\n"
        b"    depends_on: [db]\n"
        b"    environment:\n"
        b"      " + COMPOSE_WEB_ENV.encode("utf-8") + b": " + ENV_VALUE.encode("utf-8") + b"\n"
        b"    expose: [\"8080\"]\n"
        b"  db:\n"
        b"    image: " + COMPOSE_DB_IMAGE.encode("utf-8") + b"\n"
        b"    environment:\n"
        b"      " + COMPOSE_DB_ENV.encode("utf-8") + b": app\n"
    )
    return path


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A throw-away database, the fake seams, and the real API server on it."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    clock = _Clock()
    engine = _EngineControl()
    images = _Images()
    _install_image_fakes(monkeypatch, images)
    _install_sandbox_fakes(monkeypatch)
    measurements = _Measurements()
    _install_benchmark_fakes(monkeypatch, measurements)
    # The Engine's start is the fixture's own recorder, so neither path ever starts a real Engine.
    monkeypatch.setattr(runner, "ensure_engine", engine.ensure)
    # The recovery pass looks for moved repositories in Antigravity's own configuration: this test's own answer is
    # "none", so it never reads the developer's home.
    monkeypatch.setattr(recovery, "discover_antigravity_projects", lambda config_root=None: [])
    # The configuration is this test's own: no `[budget]` and no `[quota.reserve]` from the developer's machine.
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: {})
    api.ensure_token(tmp_path)
    log: list[tuple[str, dict[str, Any]]] = []
    server = api.start_server(
        home=tmp_path,
        db_path=db_path,
        clock=clock,
        log=lambda event, **fields: log.append((event, fields)),
        ensure=engine.ensure,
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
        "images": images,
        "measurements": measurements,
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


def _commit_ok(env: dict[str, Any], family: str, payload: Any, *, password: Any = PASSWORD) -> dict[str, Any]:
    """Preview and commit one family, and answer the commit's result."""
    preview = _preview(env, family, payload)
    status, answer = _commit(env, family, payload, preview["preview_token"], password=password)
    assert status == 200, answer
    return answer["result"]


def _items(body: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [item for item in body["items"] if item["kind"] == kind]


def _rows(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _runtime_events(db_path: Path) -> list[dict[str, Any]]:
    """The events these families write, in order: the runtime context's and the runtime signals' own."""
    return _rows(
        db_path,
        """SELECT event_type, project_key FROM audit_events
            WHERE event_type LIKE 'RUNTIME_%'
            ORDER BY event_id""",
    )


def _context(db_path: Path, home: Path, job: dict[str, Any]) -> kinds.JobContext:
    """The job context the Engine's child builds, without a child: the handler runs in this process."""
    return kinds.JobContext(
        job=dict(job), db_path=Path(db_path), app_home=Path(home), set_step=lambda step: None
    )


def _tty(monkeypatch: pytest.MonkeyPatch, *, typed: str = "y") -> None:
    """A simulated interactive terminal, answering every prompt with ``typed``."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda prompt="": typed)


def _no_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)


def _cli_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the terminal command at a throw-away database and data directory, and answer its database path."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    return db


def _twin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str = "twin") -> Path:
    """A second database and data directory, seeded with the same project, for the terminal's own run."""
    twin = tmp_path / name
    twin.mkdir()
    db = _cli_paths(twin, monkeypatch)
    _seed_project(db, twin)
    return db


# --- the class of every family ---------------------------------------------------------------------------------------

OFFMACHINE_PAYLOADS: dict[str, dict[str, Any]] = {
    "context.set": {
        "project": "alpha",
        "context": {"image": IMAGE, "argv": ["python", "-m", "app"], "port": 8000, "ready_path": "/health"},
    },
    "context.remove": {"project": "alpha"},
    "context.check": {"project": "alpha"},
    "runtime.add": {"project": "alpha", "source": "docker:app"},
    "runtime.remove": {"project": "alpha", "id": 1},
    "runtime.exposure": {"project": "alpha", "exposure": "all"},
    "bench.run": {"project": "alpha"},
}

ROUTINE_PAYLOADS: dict[str, dict[str, Any]] = {
    "runtime.pull": {"project": "alpha"},
    "schedule.run_all": {},
    "maintenance.recover": {},
    "maintenance.verify_backup": {},
}


def test_the_families_of_this_part_are_the_ones_adr_0019_gives_it() -> None:
    """The static table: the seven Off-machine families of part 6b and the four Routine ones."""
    assert set(gui_decisions.REPOSITORY_FAMILIES) == {
        "context.set",
        "context.remove",
        "context.check",
        "runtime.add",
        "runtime.remove",
        "runtime.exposure",
        "bench.run",
    }
    assert set(OFFMACHINE_PAYLOADS) == set(gui_decisions.REPOSITORY_FAMILIES)
    routine = {"runtime.pull", "schedule.run_all", "maintenance.recover", "maintenance.verify_backup"}
    assert routine <= set(gui_decisions.OPERATION_FAMILIES)
    assert set(ROUTINE_PAYLOADS) == routine
    for family in (*OFFMACHINE_PAYLOADS, *ROUTINE_PAYLOADS):
        assert family in gui_decisions.ALL_FAMILIES
        assert family not in gui_decisions.FAMILIES
        assert family not in gui_decisions.SETTINGS_FAMILIES
        assert family not in gui_decisions.MODEL_FAMILIES
        assert family not in gui_decisions.ENGINE_FAMILIES
        assert family in gui_decisions.OPERATION_LABELS
    for family in OFFMACHINE_PAYLOADS:
        assert family not in gui_decisions.OFFMACHINE_FAMILIES
        assert family not in gui_decisions.OPERATION_FAMILIES


def test_every_offmachine_family_of_this_part_is_offmachine(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0019 §2.1: a family that starts the repository's code is `offmachine`, and the preview says so."""
    _seed_project(env["db"], env["home"])
    _seed_source(env["db"])
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())
    for family, payload in OFFMACHINE_PAYLOADS.items():
        body = _preview(env, family, payload)
        assert body["family"] == family
        assert body["class"] == gui_decisions.CLASS_OFFMACHINE, (family, body)
        assert body["critical"] is True, (family, body)
        assert body["title"], family
        assert body["items"], family


def test_every_routine_family_of_this_part_is_routine(env: dict[str, Any]) -> None:
    """ADR 0019 §2.2: a pull, every schedule, the recovery pass and a verification need the session alone."""
    _seed_project(env["db"], env["home"])
    _write_backup(env["home"])
    for family, payload in ROUTINE_PAYLOADS.items():
        body = _preview(env, family, payload)
        assert body["family"] == family
        assert body["class"] == gui_decisions.CLASS_ROUTINE, (family, body)
        assert body["critical"] is False, (family, body)
        assert body["title"], family
        assert body["items"], family


# --- context.set: what the confirmation names ------------------------------------------------------------------------

def test_the_context_set_preview_names_the_project_and_every_field_before_and_after(env: dict[str, Any]) -> None:
    """The project, the mode, the image with its pin, the argv, the working dir, the port, the probe and the caps."""
    _seed_project(env["db"], env["home"])

    body = _preview(
        env,
        "context.set",
        {
            "project": "alpha",
            "context": {
                "image": IMAGE,
                "argv": ["python", "-m", "app", "--serve"],
                "port": 9000,
                "ready_path": "/ready",
                "start_timeout": 45,
                "env": [f"{ENV_NAME}={ENV_VALUE}"],
            },
        },
    )

    assert [item["id"] for item in _items(body, "project")] == ["alpha"]
    assert [item["id"] for item in _items(body, "mode")] == ["image"]
    image = _items(body, "image")[0]
    assert image["id"] == IMAGE
    assert IMAGE_ID in image["detail"]
    assert IMAGE_DIGEST in image["detail"]
    argv = _items(body, "argv")[0]
    assert "python -m app --serve" in argv["after"]
    assert "python -m app" in argv["before"]  # the stored declaration's own argv
    assert _items(body, "working_dir")[0]["after"] == "(the image's own)"
    port = _items(body, "port")[0]
    assert port["before"] == "8000"
    assert port["after"] == "9000"
    readiness = _items(body, "readiness")[0]
    assert "GET /ready" in readiness["after"]
    assert "start timeout 45 s" in readiness["after"]
    assert "GET /health" in readiness["before"]
    environment = _items(body, "environment")[0]
    assert environment["after"] == ENV_NAME
    assert ENV_VALUE not in json.dumps(body)
    caps = _items(body, "caps")[0]
    assert "CPUs" in caps["after"] and "MB" in caps["after"]
    sandbox = _items(body, "sandbox")[0]
    assert "context check" in sandbox["detail"]
    assert "UI flows" in sandbox["detail"]
    assert any("run inside the container sandbox" in warning for warning in body["warnings"])


def test_the_context_set_preview_refuses_an_image_the_machine_does_not_have(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command's own refusal, before the password is asked: nothing is pulled."""
    _seed_project(env["db"], env["home"])
    monkeypatch.setattr(
        runtime_context.declaration, "resolve_image_id", lambda reference, **kwargs: None
    )

    status, body = _preview_status(
        env, "context.set", {"project": "alpha", "context": {"image": IMAGE, "argv": ["app"], "port": 80}}
    )

    assert status == 400
    assert "is not present locally" in body["message"]
    assert "nothing is pulled" in body["message"]


def test_the_context_set_preview_refuses_the_compose_fields_in_image_mode(env: dict[str, Any]) -> None:
    """`--service` is only used with `--compose`, exactly as the command refuses it."""
    _seed_project(env["db"], env["home"])

    status, body = _preview_status(
        env,
        "context.set",
        {"project": "alpha", "context": {"image": IMAGE, "argv": ["app"], "port": 80, "service": "web"}},
    )

    assert status == 400
    assert "context.service is only used with context.compose" in body["message"]


def test_the_context_set_preview_of_a_compose_file_names_every_image_and_each_service_environment(
    env: dict[str, Any],
) -> None:
    """Compose mode names every image of the started set with its pin, and each service's variable names."""
    repo = _seed_project(env["db"], env["home"])
    _write_compose(repo)

    body = _preview(
        env,
        "context.set",
        {"project": "alpha", "context": {"compose": COMPOSE_FILE, "service": COMPOSE_SERVICE}},
    )

    assert [item["id"] for item in _items(body, "mode")] == ["compose"]
    compose = _items(body, "compose")[0]
    assert COMPOSE_FILE in compose["detail"]
    assert f"service {COMPOSE_SERVICE}" in compose["detail"]
    # The compose file names the images, so every one of them is named with its pin, in the order it starts.
    images = _items(body, "image")
    assert [item["id"] for item in images] == [COMPOSE_DB_IMAGE, COMPOSE_WEB_IMAGE]
    for item in images:
        assert item["download"] is False
        assert IMAGE_ID in item["detail"]
        # The reference carries no `@sha256:`, so the structured digest is the declaration's pinned local ID.
        assert item["digest"] == IMAGE_ID
    assert "service db" in images[0]["detail"]
    assert f"service {COMPOSE_SERVICE}" in images[1]["detail"]
    # The environment is named by each service's variable names, never by a value.
    environment = _items(body, "environment")[0]
    assert environment["before"] == ENV_NAME  # the stored image declaration's own variable
    assert f"{COMPOSE_SERVICE}: {COMPOSE_WEB_ENV}" in environment["after"]
    assert f"db: {COMPOSE_DB_ENV}" in environment["after"]
    assert ENV_VALUE not in json.dumps(body)


def test_the_context_set_preview_of_a_stored_compose_declaration_names_what_it_replaces(
    env: dict[str, Any],
) -> None:
    """A second compose declaration states the stored one's images and service names as the before."""
    repo = _seed_project(env["db"], env["home"])
    _write_compose(repo)
    payload = {"project": "alpha", "context": {"compose": COMPOSE_FILE, "service": COMPOSE_SERVICE}}
    _commit_ok(env, "context.set", payload)

    body = _preview(env, "context.set", payload)

    assert [item["before"] for item in _items(body, "image")] == [COMPOSE_DB_IMAGE, COMPOSE_WEB_IMAGE]
    environment = _items(body, "environment")[0]
    assert environment["before"] == environment["after"]
    assert COMPOSE_WEB_ENV in environment["before"]
    assert ENV_VALUE not in json.dumps(body)


def test_the_context_set_preview_pins_a_tagged_image_to_its_local_id_as_the_digest(
    env: dict[str, Any],
) -> None:
    """A reference with no `@sha256:` still carries the declaration's pinned local ID as its digest."""
    _seed_project(env["db"], env["home"], context=False)

    body = _preview(
        env,
        "context.set",
        {"project": "alpha", "context": {"image": TAGGED_IMAGE, "argv": ["app"], "port": 80}},
    )

    image = _items(body, "image")[0]
    assert image["id"] == TAGGED_IMAGE
    assert image["digest"] == IMAGE_ID


def test_the_context_set_preview_refuses_an_unknown_project(env: dict[str, Any]) -> None:
    """An unknown project is refused at preview, with the command's own message."""
    status, body = _preview_status(
        env, "context.set", {"project": "nobody", "context": {"image": IMAGE, "argv": ["app"], "port": 80}}
    )

    assert status == 400
    assert "Project 'nobody' is not registered" in body["message"]


def test_the_context_set_commit_stores_what_the_terminal_stores(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro context set` write the same row, with the same pins."""
    _seed_project(env["db"], env["home"], context=False)

    result = _commit_ok(
        env,
        "context.set",
        {
            "project": "alpha",
            "context": {
                "image": IMAGE,
                "argv": ["python", "-m", "app"],
                "port": 8000,
                "ready_path": "/health",
                "start_timeout": 90,
                "env": [f"{ENV_NAME}={ENV_VALUE}"],
            },
        },
    )

    assert result["contexts"][0]["state"] == "ready"
    gui_rows = _rows(
        env["db"],
        "SELECT project_key, mode, spec_json, image_ids_json, approved_by FROM runtime_contexts",
    )

    twin = tmp_path / "twin"
    twin.mkdir()
    twin_db = _cli_paths(twin, monkeypatch)
    _seed_project(twin_db, twin, context=False)
    _tty(monkeypatch, typed="context set alpha")
    cli.context_command(
        argparse.Namespace(
            context_command="set",
            project="alpha",
            compose=None,
            service=None,
            image=IMAGE,
            port=8000,
            ready_path="/health",
            start_timeout=90,
            env=[f"{ENV_NAME}={ENV_VALUE}"],
            argv=["python", "-m", "app"],
        )
    )

    assert _rows(
        twin_db, "SELECT project_key, mode, spec_json, image_ids_json, approved_by FROM runtime_contexts"
    ) == gui_rows
    assert gui_rows[0]["approved_by"] == gui_decisions.os_user()


# --- context.remove: what the confirmation names ---------------------------------------------------------------------

def test_the_context_remove_preview_names_the_project_and_what_stops_running(env: dict[str, Any]) -> None:
    """The project, the declaration removed, and that the UI flows and the runtime checks stop running."""
    _seed_project(env["db"], env["home"])

    body = _preview(env, "context.remove", {"project": "alpha"})

    assert [item["id"] for item in _items(body, "project")] == ["alpha"]
    context = _items(body, "context")[0]
    assert context["before"] == "stored"
    assert context["after"] == "removed"
    assert IMAGE in context["detail"]
    effect = _items(body, "effect")[0]
    assert "UI flows" in effect["detail"]
    assert "context check" in effect["detail"]


def test_the_context_remove_preview_refuses_a_project_without_a_context(env: dict[str, Any]) -> None:
    """There is no declaration to remove, so the confirmation would claim one: `400 invalid`."""
    _seed_project(env["db"], env["home"], context=False)

    status, body = _preview_status(env, "context.remove", {"project": "alpha"})

    assert status == 400
    assert "has no runtime context" in body["message"]


def test_the_context_remove_commit_removes_what_the_terminal_removes(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro context remove` leave the same rows and the same event."""
    _seed_project(env["db"], env["home"])

    result = _commit_ok(env, "context.remove", {"project": "alpha"})

    assert result == {"removed": True, "project_key": "alpha"}
    assert _rows(env["db"], "SELECT project_key FROM runtime_contexts") == []
    gui_events = _runtime_events(env["db"])

    twin_db = _twin(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="context remove alpha")
    cli.context_command(argparse.Namespace(context_command="remove", project="alpha"))

    assert _rows(twin_db, "SELECT project_key FROM runtime_contexts") == []
    assert _runtime_events(twin_db) == gui_events


# --- context.check: what the confirmation names ----------------------------------------------------------------------

def test_the_context_check_preview_names_the_image_the_argv_the_network_the_limits_the_timeout_and_the_job(
    env: dict[str, Any],
) -> None:
    """The repository's own code runs: the image with its pin, the argv, the network, the caps, the timeout, the job."""
    _seed_project(env["db"], env["home"])

    body = _preview(env, "context.check", {"project": "alpha"})

    image = _items(body, "image")[0]
    assert image["id"] == IMAGE
    assert IMAGE_ID in image["detail"]
    assert IMAGE_DIGEST in image["detail"]
    # The download-style fields say plainly that nothing is pulled: the image must already be present.
    assert image["download"] is False
    assert image["source"] == "ghcr.io"
    assert image["digest"] == IMAGE_DIGEST
    assert "python -m app" in _items(body, "argv")[0]["detail"]
    network = _items(body, "network")[0]
    assert "--internal" in network["detail"]
    assert "isolated" in network["detail"]
    assert "no published port" in network["detail"]
    assert "CPUs" in _items(body, "limits")[0]["detail"]
    timeout = _items(body, "timeout")[0]
    assert "start timeout 90 s" in timeout["detail"]
    job = _items(body, "job")[0]
    assert job["id"] == "context_check"
    assert "Engine job" in job["detail"]
    assert any("run inside the container sandbox" in warning for warning in body["warnings"])


def test_the_context_check_preview_of_a_compose_file_names_every_image_with_its_pin(
    env: dict[str, Any],
) -> None:
    """The check names every image of the started set, each pinned to its local ID."""
    repo = _seed_project(env["db"], env["home"])
    _write_compose(repo)
    _commit_ok(
        env,
        "context.set",
        {"project": "alpha", "context": {"compose": COMPOSE_FILE, "service": COMPOSE_SERVICE}},
    )

    body = _preview(env, "context.check", {"project": "alpha"})

    images = _items(body, "image")
    assert [item["id"] for item in images] == [COMPOSE_DB_IMAGE, COMPOSE_WEB_IMAGE]
    for item in images:
        assert item["download"] is False
        assert IMAGE_ID in item["detail"]
        assert item["digest"] == IMAGE_ID


def test_the_context_check_preview_pins_a_tagged_image_to_its_local_id_as_the_digest(
    env: dict[str, Any],
) -> None:
    """A reference with no `@sha256:` still carries the declaration's pinned local ID as its digest."""
    _seed_project(env["db"], env["home"], image=TAGGED_IMAGE)

    body = _preview(env, "context.check", {"project": "alpha"})

    image = _items(body, "image")[0]
    assert image["id"] == TAGGED_IMAGE
    assert image["digest"] == IMAGE_ID


def test_the_context_check_preview_refuses_a_project_without_a_context(env: dict[str, Any]) -> None:
    """The command's own refusal: there is nothing to start."""
    _seed_project(env["db"], env["home"], context=False)

    status, body = _preview_status(env, "context.check", {"project": "alpha"})

    assert status == 400
    assert "has no runtime context" in body["message"]
    assert _names_the_tab_before_the_command(body["message"])


def test_the_context_check_commit_enqueues_the_job_the_terminal_check_runs(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job's payload is the project, and its handler starts the same sandbox the terminal starts."""
    _seed_project(env["db"], env["home"])

    result = _commit_ok(env, "context.check", {"project": "alpha"})

    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='context_check'")[0]
    assert json.loads(job["payload_json"]) == {"project": "alpha", "trigger": "gui"}
    assert job["dedupe_key"] == "context_check:alpha"
    assert result["job_id"] == job["job_id"]
    assert result["status"] == "STARTED"
    assert result["log_path"].endswith(f"job-{job['job_id']}.log")
    assert env["engine"].ensures and env["engine"].ensures[0]["home"] == env["home"]

    outcome = repository.context_check_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome
    assert outcome.result["ready"] is True
    assert outcome.result["log_templates"] == ["GET /health failed: connection refused"]
    # The data directory differs between the two homes by construction; everything else must match.
    gui_starts = [dict(start, owner=None, home=None) for start in _Sandbox.starts]

    twin_db = _twin(tmp_path, monkeypatch)
    _Sandbox.starts = []
    _tty(monkeypatch, typed="context check alpha")
    cli.context_command(argparse.Namespace(context_command="check", project="alpha"))

    assert [dict(start, owner=None, home=None) for start in _Sandbox.starts] == gui_starts
    assert gui_starts[0]["project"] == "alpha"
    assert gui_starts[0]["run_id"] is None


def test_the_context_check_job_refuses_a_project_without_a_context(env: dict[str, Any]) -> None:
    """The command's own refusal is the job's error, and nothing is started."""
    _seed_project(env["db"], env["home"], context=False)

    outcome = repository.context_check_handler(
        _context(env["db"], env["home"], {"job_id": "JOB-check", "payload_json": json.dumps({"project": "alpha"})})
    )

    assert outcome.outcome == kinds.OUTCOME_FAILED
    assert "has no runtime context" in outcome.error
    assert _Sandbox.starts == []


# --- runtime.add: what the confirmation names ------------------------------------------------------------------------

def test_the_runtime_add_preview_names_the_source_kind_and_its_target(env: dict[str, Any]) -> None:
    """A `docker:` source names the container it reads."""
    _seed_project(env["db"], env["home"])

    body = _preview(env, "runtime.add", {"project": "alpha", "source": "docker:app"})

    source = _items(body, "source")[0]
    assert source["id"] == "docker"
    assert "docker:app" in source["detail"]
    assert "the container app" in source["detail"]
    assert _items(body, "command") == []
    assert not any(item.get("runs_on_host") for item in body["items"])


def test_the_runtime_add_preview_names_the_exact_argv_of_a_command_source_and_flags_it_on_the_host(
    env: dict[str, Any],
) -> None:
    """A `command:` source is a command run on THIS computer at every pull, named with its exact argv."""
    _seed_project(env["db"], env["home"])

    body = _preview(env, "runtime.add", {"project": "alpha", "source": 'command:tail -n 100 "app.log"'})

    source = _items(body, "source")[0]
    assert source["id"] == "command"
    assert "command:" in source["detail"]
    command = _items(body, "command")[0]
    assert command["runs_on_host"] is True
    assert command["argv"] == ["tail", "-n", "100", "app.log"]
    assert "tail -n 100 app.log" in command["detail"]
    assert "THIS computer" in command["detail"]
    assert any("not sandboxed" in warning for warning in body["warnings"])


def test_the_runtime_add_preview_states_how_many_sources_the_project_has(env: dict[str, Any]) -> None:
    """A project that already has a source shows one source before and two after."""
    _seed_project(env["db"], env["home"])
    runtime_signals.add_source(env["db"], project_key="alpha", raw_spec="docker:app")

    body = _preview(env, "runtime.add", {"project": "alpha", "source": "docker:other"})

    project = _items(body, "project")[0]
    assert project["before"] == "1 source"
    assert project["after"] == "2 sources"


def test_the_runtime_add_preview_refuses_an_unknown_project(env: dict[str, Any]) -> None:
    """An unknown project is refused at preview, before the password is asked."""
    status, body = _preview_status(env, "runtime.add", {"project": "nobody", "source": "docker:app"})

    assert status == 400
    assert "Project 'nobody' is not registered" in body["message"]


def test_the_runtime_add_preview_refuses_a_source_the_project_already_has(env: dict[str, Any]) -> None:
    """The command's own refusal: the same source twice is one row, and the confirmation would claim two."""
    _seed_project(env["db"], env["home"])
    runtime_signals.add_source(env["db"], project_key="alpha", raw_spec="docker:app")

    status, body = _preview_status(env, "runtime.add", {"project": "alpha", "source": "docker:app"})

    assert status == 400
    assert "already configured" in body["message"]


def test_the_runtime_add_preview_refuses_a_shell(env: dict[str, Any]) -> None:
    """The command's own parser refuses a shell, so the GUI never confirms one."""
    _seed_project(env["db"], env["home"])

    status, body = _preview_status(env, "runtime.add", {"project": "alpha", "source": "command:bash -c 'cat app.log'"})

    assert status == 400
    assert "bash" in body["message"]


def test_the_runtime_add_commit_adds_what_the_terminal_adds(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro runtime add` write the same row and the same event."""
    _seed_project(env["db"], env["home"])

    result = _commit_ok(env, "runtime.add", {"project": "alpha", "source": "docker:app"})

    assert result["kind"] == "docker"
    assert result["display_spec"] == "docker:app"
    gui_rows = _rows(env["db"], "SELECT project_key, kind, spec_json, display_spec FROM runtime_sources")
    gui_events = _runtime_events(env["db"])

    twin_db = _twin(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="add runtime source for alpha")
    cli.runtime_command(argparse.Namespace(runtime_command="add", project="alpha", source="docker:app"))

    assert _rows(twin_db, "SELECT project_key, kind, spec_json, display_spec FROM runtime_sources") == gui_rows
    assert _runtime_events(twin_db) == gui_events


# --- runtime.remove: what the confirmation names ---------------------------------------------------------------------

def test_the_runtime_remove_preview_names_the_source_removed(env: dict[str, Any]) -> None:
    """The source's id, its kind and what it read."""
    _seed_project(env["db"], env["home"])
    added = runtime_signals.add_source(env["db"], project_key="alpha", raw_spec="docker:app")

    body = _preview(env, "runtime.remove", {"project": "alpha", "id": added["source_id"]})

    source = _items(body, "source")[0]
    assert source["id"] == str(added["source_id"])
    assert "docker:app" in source["detail"]
    assert source["after"] == "removed"


def test_the_runtime_remove_preview_refuses_an_unknown_source_id(env: dict[str, Any]) -> None:
    """An id the project does not have is refused at preview."""
    _seed_project(env["db"], env["home"])

    status, body = _preview_status(env, "runtime.remove", {"project": "alpha", "id": 99})

    assert status == 400
    assert "Runtime source 99 was not found" in body["message"]


def test_the_runtime_remove_commit_removes_what_the_terminal_removes(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro runtime remove` leave the same rows and the same event."""
    _seed_project(env["db"], env["home"])
    added = runtime_signals.add_source(env["db"], project_key="alpha", raw_spec="docker:app")

    result = _commit_ok(env, "runtime.remove", {"project": "alpha", "id": added["source_id"]})

    assert result["removed"] is True
    assert _rows(env["db"], "SELECT source_id FROM runtime_sources") == []
    gui_events = _runtime_events(env["db"])

    twin_db = _twin(tmp_path, monkeypatch)
    twin_added = runtime_signals.add_source(twin_db, project_key="alpha", raw_spec="docker:app")
    _tty(monkeypatch, typed=f"remove runtime source {twin_added['source_id']} from alpha")
    cli.runtime_command(
        argparse.Namespace(runtime_command="remove", project="alpha", id=twin_added["source_id"])
    )

    assert _rows(twin_db, "SELECT source_id FROM runtime_sources") == []
    assert _runtime_events(twin_db) == gui_events


# --- runtime.exposure: what the confirmation names -------------------------------------------------------------------

def test_the_runtime_exposure_preview_names_before_after_and_the_backends(env: dict[str, Any]) -> None:
    """The exposure before -> after, and which backends would receive scrubbed templates."""
    _seed_project(env["db"], env["home"])

    body = _preview(env, "runtime.exposure", {"project": "alpha", "exposure": "all"})

    exposure = _items(body, "exposure")[0]
    assert exposure["before"] == "none"
    assert exposure["after"] == "all"
    backends = _items(body, "backends")[0]
    assert "every candidate, including a remote provider" in backends["detail"]
    assert "agy" in backends["detail"]


def test_the_runtime_exposure_preview_of_none_names_no_backend(env: dict[str, Any]) -> None:
    """`none` never sends a template, and the confirmation says so."""
    _seed_project(env["db"], env["home"])

    body = _preview(env, "runtime.exposure", {"project": "alpha", "exposure": "none"})

    assert "no backend receives a scrubbed template" in _items(body, "backends")[0]["detail"]


def test_the_runtime_exposure_preview_states_the_backends_before_and_after(env: dict[str, Any]) -> None:
    """Changing `all` to `none` names the backends that receive templates now, and that none will."""
    _seed_project(env["db"], env["home"])
    runtime_signals.set_exposure(env["db"], project_key="alpha", exposure="all")

    body = _preview(env, "runtime.exposure", {"project": "alpha", "exposure": "none"})

    backends = _items(body, "backends")[0]
    assert "agy" in backends["before"]
    assert backends["after"] == "no backend receives a scrubbed template"
    assert backends["detail"] == "no backend receives a scrubbed template"


def test_the_runtime_exposure_preview_refuses_an_unknown_level(env: dict[str, Any]) -> None:
    """The command's own list of levels, before the password is asked."""
    _seed_project(env["db"], env["home"])

    status, body = _preview_status(env, "runtime.exposure", {"project": "alpha", "exposure": "everything"})

    assert status == 400
    assert "exposure must be one of none, local, all" in body["message"]


def test_the_runtime_exposure_commit_sets_what_the_terminal_sets(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro runtime exposure` store the same column and the same event."""
    _seed_project(env["db"], env["home"])

    result = _commit_ok(env, "runtime.exposure", {"project": "alpha", "exposure": "local"})

    assert result["runtime_exposure"] == "local"
    gui_rows = _rows(env["db"], "SELECT project_key, runtime_exposure FROM projects")
    gui_events = _runtime_events(env["db"])

    twin_db = _twin(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="set runtime exposure local for alpha")
    cli.runtime_command(argparse.Namespace(runtime_command="exposure", project="alpha", level="local"))

    assert _rows(twin_db, "SELECT project_key, runtime_exposure FROM projects") == gui_rows
    assert _runtime_events(twin_db) == gui_events


# --- bench.run: what the confirmation names --------------------------------------------------------------------------

def test_the_bench_run_preview_names_each_benchmark_its_command_the_image_the_limits_the_time_and_the_job(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each benchmark with the argv the measurement runs, the image, the caps, the time it may take and the job."""
    _seed_project(env["db"], env["home"])
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())

    body = _preview(env, "bench.run", {"project": "alpha"})

    benchmark = _items(body, "benchmark")[0]
    assert benchmark["id"] == BENCH_NAME
    assert "python -m pytest --benchmark-only --benchmark-json" in benchmark["detail"]
    assert f"at most {BENCH_TIMEOUT} s" in benchmark["detail"]
    image = _items(body, "image")[0]
    assert image["id"] == IMAGE
    assert IMAGE_ID in image["detail"]
    assert image["download"] is False
    assert image["digest"] == IMAGE_DIGEST
    assert "CPUs" in _items(body, "limits")[0]["detail"]
    time_item = _items(body, "time")[0]
    assert f"at most {BENCH_TIMEOUT} s" in time_item["detail"]
    job = _items(body, "job")[0]
    assert job["id"] == "bench_run"
    assert "Engine job" in job["detail"]
    assert any("run inside the container sandbox" in warning for warning in body["warnings"])


def test_the_bench_run_preview_refuses_an_unknown_benchmark_name(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command's own refusal: the project declares no benchmark of that name."""
    _seed_project(env["db"], env["home"])
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())

    status, body = _preview_status(env, "bench.run", {"project": "alpha", "benchmarks": ["nope"]})

    assert status == 400
    assert "declares no benchmark named 'nope'" in body["message"]


def test_the_bench_run_preview_refuses_a_project_without_a_runtime_context(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`bench run` refuses a missing context with exit 2 before anything runs; the preview is `400 invalid`."""
    _seed_project(env["db"], env["home"], context=False)
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())

    status, body = _preview_status(env, "bench.run", {"project": "alpha"})

    assert status == 400
    assert "has no runtime context" in body["message"]
    assert _names_the_tab_before_the_command(body["message"])


def _names_the_tab_before_the_command(message: str) -> bool:
    """The GUI's own control comes first in a GUI refusal; the terminal command is the other way."""
    control = 'add one with "Edit" on the project\'s "Running the app" tab'
    return control in message and message.index(control) < message.index("agimaestro context set --project alpha")


def test_a_bench_run_of_other_benchmarks_is_refused_while_one_is_queued(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """One run is one queued job per project: the second request's names were echoed and never measured."""
    _seed_project(env["db"], env["home"])
    config = _bench_config()
    config["benchmarks"].append({**config["benchmarks"][0], "name": "parse"})
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: config)
    first = {"project": "alpha", "benchmarks": [BENCH_NAME]}
    queued = _commit_ok(env, "bench.run", first)
    other = {"project": "alpha", "benchmarks": ["parse"]}
    preview = _preview(env, "bench.run", other)

    status, body = _commit(env, "bench.run", other, preview["preview_token"], password=PASSWORD)

    assert status == 400, body
    assert f"already queued as {queued['job_id']}" in body["message"]
    repeated = _commit_ok(env, "bench.run", first)
    assert repeated["deduplicated"] is True and repeated["job_id"] == queued["job_id"]


def test_the_bench_run_commit_enqueues_the_job_the_terminal_run_measures(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The job's payload is the project and the names, and its handler measures what the terminal measures."""
    _seed_project(env["db"], env["home"])
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())

    result = _commit_ok(env, "bench.run", {"project": "alpha", "benchmarks": [BENCH_NAME]})

    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='bench_run'")[0]
    assert json.loads(job["payload_json"]) == {
        "project": "alpha",
        "benchmarks": [BENCH_NAME],
        "trigger": "gui",
    }
    assert job["dedupe_key"] == "bench_run:alpha"
    assert result["job_id"] == job["job_id"]
    assert result["benchmarks"] == [BENCH_NAME]

    outcome = repository.bench_run_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome
    assert [entry["name"] for entry in outcome.result["benchmarks"]] == [BENCH_NAME]
    gui_calls = [dict(call, owner=None) for call in env["measurements"].calls]
    env["measurements"].calls.clear()

    twin_db = _twin(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="bench run alpha")
    cli.bench_run_command(argparse.Namespace(project="alpha", name=[]))

    assert [dict(call, owner=None) for call in env["measurements"].calls] == gui_calls
    assert gui_calls[0]["name"] == BENCH_NAME
    assert gui_calls[0]["project"] == "alpha"
    assert twin_db.is_file()


def test_the_bench_run_job_parks_when_another_measurement_holds_the_lock(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A busy lock parks the job instead of measuring the same project twice at once."""
    _seed_project(env["db"], env["home"])
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())
    monkeypatch.setattr(lock, "acquire_exclusive", lambda db, **kwargs: lock.BUSY)

    outcome = repository.bench_run_handler(
        _context(env["db"], env["home"], {"job_id": "JOB-bench", "payload_json": json.dumps({"project": "alpha"})})
    )

    assert outcome.outcome == kinds.OUTCOME_WAITING
    assert outcome.reason == lock.LOCK_WAIT_REASON
    assert env["measurements"].calls == []


def _raise_declaration_error(*args: Any, **kwargs: Any) -> Any:
    """The declaration reader's own refusal: the repository's file cannot be read."""
    raise benchmarks.BenchmarkDeclarationError("the repository's .agimaestro.toml cannot be read")


def test_the_bench_run_job_fails_terminally_on_a_declaration_it_cannot_read(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A declaration error is deterministic: the job fails instead of being retried."""
    _seed_project(env["db"], env["home"])
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())
    monkeypatch.setattr(
        benchmarks.runner.declarations, "resolve_benchmarks_ordered", _raise_declaration_error
    )

    outcome = repository.bench_run_handler(
        _context(
            env["db"],
            env["home"],
            {"job_id": "JOB-bench", "payload_json": json.dumps({"project": "alpha"})},
        )
    )

    assert outcome.outcome == kinds.OUTCOME_FAILED
    assert outcome.retry is False
    assert "cannot be read" in outcome.error
    assert env["measurements"].calls == []


def test_the_bench_run_job_fails_terminally_on_a_configuration_it_cannot_read(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A `[benchmark]` setting that is not a whole number is the owner's configuration: no retry."""
    _seed_project(env["db"], env["home"])
    monkeypatch.setattr(
        paths, "load_config", lambda *args, **kwargs: {"benchmark": {"lock_wait_seconds": "soon"}}
    )

    outcome = repository.bench_run_handler(
        _context(
            env["db"],
            env["home"],
            {"job_id": "JOB-bench", "payload_json": json.dumps({"project": "alpha"})},
        )
    )

    assert outcome.outcome == kinds.OUTCOME_FAILED
    assert outcome.retry is False
    assert "lock_wait_seconds" in outcome.error
    assert env["measurements"].calls == []


def test_the_bench_run_terminal_path_selects_the_base_through_the_patched_seam(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`bench run` selects the base through `benchmarks.select_base`, which the seam replaces: no git runs."""
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())
    asked: list[dict[str, Any]] = []

    def _select(repo_path: Any, **kwargs: Any) -> dict[str, Any]:
        asked.append({"repo": Path(repo_path), **kwargs})
        return {"base": "d" * 40, "head": "e" * 40, "reason": "the test's own base"}

    monkeypatch.setattr(benchmarks, "select_base", _select)
    twin_db = _twin(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="bench run alpha")

    cli.bench_run_command(argparse.Namespace(project="alpha", name=[]))

    assert twin_db.is_file()
    assert asked and asked[0]["default_branch"] == "main"
    assert asked[0]["repo"] == tmp_path / "twin" / "repo-alpha"


def test_the_bench_run_preview_pins_a_tagged_image_to_its_local_id_as_the_digest(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`bench run` names the same pin: the declaration's local image ID when the reference carries no digest."""
    _seed_project(env["db"], env["home"], image=TAGGED_IMAGE)
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())

    body = _preview(env, "bench.run", {"project": "alpha"})

    image = _items(body, "image")[0]
    assert image["id"] == TAGGED_IMAGE
    assert image["digest"] == IMAGE_ID


# --- runtime.pull (Routine) ------------------------------------------------------------------------------------------

def test_the_runtime_pull_preview_names_the_sources_and_what_it_stores(env: dict[str, Any]) -> None:
    """The project, the sources a pull reads and that only scrubbed signatures are stored."""
    _seed_project(env["db"], env["home"])
    runtime_signals.add_source(env["db"], project_key="alpha", raw_spec="docker:app")

    body = _preview(env, "runtime.pull", {"project": "alpha"})

    assert [item["id"] for item in _items(body, "project")] == ["alpha"]
    sources = _items(body, "sources")[0]
    assert "docker:app" in sources["detail"]
    assert "runtime_signatures" in _items(body, "signatures")[0]["detail"]


def test_the_runtime_pull_commit_pulls_what_the_terminal_pulls(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro runtime pull` upsert the same signatures."""
    _seed_project(env["db"], env["home"])
    runtime_signals.add_source(env["db"], project_key="alpha", raw_spec="docker:app")
    monkeypatch.setattr(
        runtime_signals,
        "fetch_source",
        lambda kind, spec, **kwargs: [
            "2026-12-15T10:00:00Z ERROR app.handlers GET /orders failed: KeyError 'id'"
        ],
    )

    result = _commit_ok(env, "runtime.pull", {"project": "alpha"})

    assert result["sources_checked"] == 1
    gui_rows = _rows(env["db"], "SELECT project_key, template, level FROM runtime_signatures")

    twin_db = _twin(tmp_path, monkeypatch)
    runtime_signals.add_source(twin_db, project_key="alpha", raw_spec="docker:app")
    cli.runtime_command(argparse.Namespace(runtime_command="pull", project="alpha"))

    assert _rows(twin_db, "SELECT project_key, template, level FROM runtime_signatures") == gui_rows


# --- schedule.run_all (Routine) --------------------------------------------------------------------------------------

def test_the_schedule_run_all_preview_names_every_enabled_schedule(env: dict[str, Any]) -> None:
    """Every enabled schedule, its cron and the job it enqueues now."""
    _seed_project(env["db"], env["home"])
    from agi_maestro.engine import schedules

    schedules.sync_schedules(env["db"])

    body = _preview(env, "schedule.run_all", {})

    ids = [item["id"] for item in _items(body, "schedule")]
    assert "audit:alpha" in ids
    assert "model_sync" in ids
    assert any("next run is not moved" in warning for warning in body["warnings"])


def test_the_schedule_run_all_commit_enqueues_what_the_terminal_weekly_enqueues(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro weekly` enqueue the same jobs."""
    _seed_project(env["db"], env["home"])

    result = _commit_ok(env, "schedule.run_all", {}, password=None)

    assert result["status"] == "STARTED"
    assert result["count"] >= 1
    # The session's sign-in enqueues a notify job of its own; the comparison is of what `weekly` enqueues.
    gui_jobs = _rows(
        env["db"],
        "SELECT kind, project_key, dedupe_key FROM engine_jobs WHERE kind != 'notify' ORDER BY kind, project_key",
    )

    twin_db = _twin(tmp_path, monkeypatch)
    cli.weekly_command(argparse.Namespace(foreground=False))

    assert _rows(
        twin_db,
        "SELECT kind, project_key, dedupe_key FROM engine_jobs WHERE kind != 'notify' ORDER BY kind, project_key",
    ) == gui_jobs


# --- maintenance.recover (Routine) -----------------------------------------------------------------------------------

def test_the_maintenance_recover_preview_names_every_step(env: dict[str, Any]) -> None:
    """The disk, the integrity, the backup, the stale runs, the deliveries and the moved repositories."""
    _seed_project(env["db"], env["home"])

    body = _preview(env, "maintenance.recover", {})

    assert [item["id"] for item in _items(body, "step")] == [
        "disk",
        "integrity",
        "backup",
        "stale",
        "deliveries",
        "repositories",
    ]
    assert any("creates one verified backup" in warning for warning in body["warnings"])


def test_the_maintenance_recover_commit_runs_what_the_terminal_recover_runs(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro recover` answer the same document and write one backup each."""
    _seed_project(env["db"], env["home"])

    result = _commit_ok(env, "maintenance.recover", {}, password=None)

    assert sorted(result) == sorted(
        ["disk", "integrity", "backup", "stale_recovery", "delivery_recovery", "repositories"]
    )
    assert result["integrity"]["ok"] is True
    assert result["backup"]["verified"] is True
    gui_backups = len(list((env["home"] / "backups" / "database").glob("*.db")))

    twin = tmp_path / "twin"
    twin.mkdir()
    twin_db = _cli_paths(twin, monkeypatch)
    _seed_project(twin_db, twin)
    terminal = cli.run_recovery(twin_db, jsonl_path=twin / "logs" / "audit-events.jsonl", app_home=twin)
    # The data directory is named: it is the twin's, not this process's AGI_MAESTRO_HOME.

    assert sorted(terminal) == sorted(result)
    assert terminal["integrity"]["ok"] is True
    assert len(list((twin / "backups" / "database").glob("*.db"))) == gui_backups


# --- maintenance.verify_backup (Routine) -----------------------------------------------------------------------------

def _write_backup(home: Path) -> Path:
    """One backup in the data directory's backups folder, with the live database's own content."""
    from agi_maestro import db as database

    # The folder is named: the data directory here is the test's own, not this process's AGI_MAESTRO_HOME.
    return database.backup_database(home / "database" / "agi-maestro.db",
                                    backup_dir=home / "backups" / "database")


def test_the_maintenance_verify_backup_preview_names_the_newest_backup(env: dict[str, Any]) -> None:
    """With no name, the newest backup in the data directory's backups folder is the one verified."""
    _seed_project(env["db"], env["home"])
    written = _write_backup(env["home"])

    body = _preview(env, "maintenance.verify_backup", {})

    backup = _items(body, "backup")[0]
    assert backup["id"] == written.name
    assert str(written) in backup["detail"]
    assert "byte(s)" in backup["detail"]
    assert "temporary file" in _items(body, "step")[0]["detail"]


def test_the_maintenance_verify_backup_preview_names_the_backup_it_is_given(env: dict[str, Any]) -> None:
    """A named backup is the one verified, and only inside the data directory's backups folder."""
    _seed_project(env["db"], env["home"])
    written = _write_backup(env["home"])

    body = _preview(env, "maintenance.verify_backup", {"backup": written.name})

    assert _items(body, "backup")[0]["id"] == written.name


def test_the_maintenance_verify_backup_preview_refuses_a_name_outside_the_backups_folder(
    env: dict[str, Any],
) -> None:
    """A name that is not in the data directory's backups folder is refused at preview."""
    _seed_project(env["db"], env["home"])
    _write_backup(env["home"])

    status, body = _preview_status(env, "maintenance.verify_backup", {"backup": "../../agi-maestro.db"})

    assert status == 400
    assert "is not a backup name" in body["message"]


def test_the_maintenance_verify_backup_preview_refuses_a_name_that_is_not_there(env: dict[str, Any]) -> None:
    """A name the folder does not hold is refused at preview, with the folder it looked in."""
    _seed_project(env["db"], env["home"])
    _write_backup(env["home"])

    status, body = _preview_status(env, "maintenance.verify_backup", {"backup": "nope.db"})

    assert status == 400
    assert "No backup named 'nope.db'" in body["message"]


def test_the_maintenance_verify_backup_preview_refuses_a_symlink_in_the_backups_folder(
    env: dict[str, Any],
) -> None:
    """A link planted in the backups folder is never a backup, even when it points at one."""
    _seed_project(env["db"], env["home"])
    written = _write_backup(env["home"])
    link = env["home"] / "backups" / "link.db"
    try:
        link.symlink_to(written)
    except (OSError, NotImplementedError):
        pytest.skip("creating a symlink needs a privilege this machine does not grant")

    status, body = _preview_status(env, "maintenance.verify_backup", {"backup": "link.db"})

    assert status == 400
    assert "symlink" in body["message"]


def test_the_maintenance_verify_backup_preview_never_answers_a_symlink_as_the_newest_backup(
    env: dict[str, Any], tmp_path: Path
) -> None:
    """A link that resolves outside the backups folder is no candidate, so the newest real backup is named."""
    _seed_project(env["db"], env["home"])
    written = _write_backup(env["home"])
    outside = tmp_path / "outside.db"
    outside.write_bytes(written.read_bytes())
    link = written.parent / "newest.db"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("creating a symlink needs a privilege this machine does not grant")

    body = _preview(env, "maintenance.verify_backup", {})

    assert _items(body, "backup")[0]["id"] == written.name


def test_the_maintenance_verify_backup_commit_refuses_a_corrupt_backup_as_invalid(
    env: dict[str, Any],
) -> None:
    """A file that is not a SQLite database is `400 invalid` naming it, not a 500."""
    _seed_project(env["db"], env["home"])
    written = _write_backup(env["home"])
    corrupt = written.parent / "corrupt.db"
    corrupt.write_bytes(b"this is not a SQLite database\n")

    preview = _preview(env, "maintenance.verify_backup", {"backup": corrupt.name})
    status, answer = _commit(
        env, "maintenance.verify_backup", {"backup": corrupt.name}, preview["preview_token"]
    )

    assert status == 400
    assert answer["error"] == "invalid"
    assert corrupt.name in answer["message"]
    assert "not a readable SQLite database" in answer["message"]


def test_the_maintenance_verify_backup_commit_verifies_what_the_terminal_verifies(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro verify-backup` answer the same document for the same file."""
    _seed_project(env["db"], env["home"])
    written = _write_backup(env["home"])

    result = _commit_ok(env, "maintenance.verify_backup", {"backup": written.name}, password=None)

    assert result["verified"] is True
    assert result["backup_path"] == str(written)
    assert result["restored_to"] is None

    twin = tmp_path / "twin"
    twin.mkdir()
    twin_db = _cli_paths(twin, monkeypatch)
    _seed_project(twin_db, twin)
    twin_backup = _write_backup(twin)
    terminal = cli.verify_backup_document(twin, file=twin_backup)

    assert terminal["verified"] is True
    assert sorted(terminal["table_counts"]) == sorted(result["table_counts"])


# --- the password, and the session alone -----------------------------------------------------------------------------

def test_the_password_is_required_for_every_offmachine_family_of_this_part(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0019 §2.1: an `offmachine` family asks for the GUI password, and a missing one is `401`."""
    _seed_project(env["db"], env["home"])
    _seed_source(env["db"])
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _bench_config())
    previews = {family: _preview(env, family, payload) for family, payload in OFFMACHINE_PAYLOADS.items()}
    for family, payload in OFFMACHINE_PAYLOADS.items():
        status, answer = _commit(env, family, payload, previews[family]["preview_token"])
        assert status == 401, (family, answer)
        assert answer["error"] == "password_required", family
    # Nothing was done by any of them (the session's own sign-in notify job is not theirs).
    assert _rows(env["db"], "SELECT job_id FROM engine_jobs WHERE kind != 'notify'") == []
    assert len(_rows(env["db"], "SELECT source_id FROM runtime_sources")) == 1
    assert len(_rows(env["db"], "SELECT project_key FROM runtime_contexts")) == 1

    # A correct password commits each one; the destructive families come last, so each preview is the state it
    # names.
    for family in (
        "context.set",
        "context.check",
        "runtime.add",
        "runtime.remove",
        "runtime.exposure",
        "bench.run",
        "context.remove",
    ):
        payload = OFFMACHINE_PAYLOADS[family]
        preview = _preview(env, family, payload)
        status, answer = _commit(env, family, payload, preview["preview_token"], password=PASSWORD)
        assert status == 200, (family, answer)


def test_a_routine_family_of_this_part_commits_with_the_session_alone(env: dict[str, Any]) -> None:
    """ADR 0019 §2.2: a Routine family needs the session and a confirmation, never the password."""
    _seed_project(env["db"], env["home"])

    for family, payload in ROUTINE_PAYLOADS.items():
        preview = _preview(env, family, payload)
        status, answer = _commit(env, family, payload, preview["preview_token"])
        assert status == 200, (family, answer)


def test_a_wrong_password_is_refused_and_counted(env: dict[str, Any]) -> None:
    """A wrong password is the sign-in's own refusal, and it counts toward the same persisted lock."""
    _seed_project(env["db"], env["home"])
    preview = _preview(env, "context.remove", {"project": "alpha"})

    status, answer = _commit(env, "context.remove", {"project": "alpha"}, preview["preview_token"],
                             password="wrong-password")

    assert status == 403
    assert answer["error"] == "wrong_password"
    assert gui_auth.attempts_left(env["home"]) == gui_auth.MAX_ATTEMPTS - 1
    assert _rows(env["db"], "SELECT project_key FROM runtime_contexts") != []


def test_the_bearer_token_alone_reaches_no_family_of_this_part(env: dict[str, Any]) -> None:
    """The bearer token never reaches an operation route: a session is what a family needs."""
    token = api.read_token(env["home"])
    assert token

    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": "context.check", "payload": {"project": "alpha"}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert status == 401
    assert body["error"] == "A GUI session is required."


# --- no secret anywhere ----------------------------------------------------------------------------------------------

def test_no_answer_of_this_part_carries_an_environment_value(env: dict[str, Any]) -> None:
    """The environment's names are named; its values never appear in a preview or a commit answer."""
    _seed_project(env["db"], env["home"])

    answers: list[Any] = []
    for family, payload in (
        ("context.set", {"project": "alpha", "context": {"image": IMAGE, "argv": ["app"], "port": 80,
                                                         "env": [f"{ENV_NAME}={ENV_VALUE}"]}}),
        ("context.check", {"project": "alpha"}),
        ("context.remove", {"project": "alpha"}),
    ):
        preview = _preview(env, family, payload)
        answers.append(preview)
        status, answer = _commit(env, family, payload, preview["preview_token"], password=PASSWORD)
        assert status == 200, (family, answer)
        answers.append(answer)

    text = json.dumps(answers, default=str)
    assert ENV_NAME in text
    assert ENV_VALUE not in text


# --- the terminal's human-only gate is unchanged ---------------------------------------------------------------------

TERMINAL_COMMANDS: tuple[tuple[str, list[str]], ...] = (
    ("context set", ["context", "set", "--project", "alpha", "--image", IMAGE, "--port", "8000",
                     "--argv", "python", "-m", "app"]),
    ("context remove", ["context", "remove", "--project", "alpha"]),
    ("context check", ["context", "check", "--project", "alpha"]),
    ("runtime add", ["runtime", "add", "--project", "alpha", "--source", "docker:app"]),
    ("runtime remove", ["runtime", "remove", "--project", "alpha", "--id", "1"]),
    ("runtime exposure", ["runtime", "exposure", "--project", "alpha", "all"]),
    ("bench run", ["bench", "run", "--project", "alpha"]),
)


@pytest.mark.parametrize("label,argv", TERMINAL_COMMANDS)
def test_the_terminal_keeps_its_human_only_gate(
    label: str, argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No TTY is exit 3 and nothing happens, exactly as before the GUI had a route for the same command."""
    _cli_paths(tmp_path, monkeypatch)
    _no_tty(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    monkeypatch.setattr(
        runtime_context, "Sandbox",
        lambda *args, **kwargs: pytest.fail("nothing may be started without a terminal"),
    )
    monkeypatch.setattr(
        runtime_signals, "add_source",
        lambda *args, **kwargs: pytest.fail("no source may be added without a terminal"),
    )
    monkeypatch.setattr(
        benchmarks.runner, "measure",
        lambda *args, **kwargs: pytest.fail("nothing may be measured without a terminal"),
    )

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3, label


@pytest.mark.parametrize("label,argv", TERMINAL_COMMANDS)
def test_the_terminal_keeps_its_advisor_refusal(
    label: str, argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The advisor role is refused before anything else, exactly as before."""
    _cli_paths(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="y")
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(
        runtime_context, "Sandbox",
        lambda *args, **kwargs: pytest.fail("the advisor must never start the application"),
    )
    monkeypatch.setattr(
        runtime_signals, "add_source",
        lambda *args, **kwargs: pytest.fail("the advisor must never add a source"),
    )
    monkeypatch.setattr(
        benchmarks.runner, "measure",
        lambda *args, **kwargs: pytest.fail("the advisor must never measure a benchmark"),
    )

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3, label


def test_the_runtime_sources_read_names_each_source_by_its_masked_form(env: dict[str, Any]) -> None:
    """`GET /api/v1/runtime/sources` is `runtime list --json` without the raw spec; an unknown project is a 404."""
    from agi_maestro.engine.api import ApiError, EngineApi

    _seed_project(env["db"], env["home"])
    added = _seed_source(env["db"], spec="command:tail -n 50 /var/log/app.log")
    api = EngineApi(home=env["home"], db_path=env["db"])

    document = api.runtime_sources_document("alpha")

    assert document["count"] == 1
    source = document["sources"][0]
    assert source["source_id"] == added["source_id"]
    assert source["kind"] == "command"
    assert "spec" not in source
    assert source["display_spec"]
    assert document["runtime_exposure"] == runtime_signals.exposure_of(env["db"], "alpha")
    with pytest.raises(ApiError) as missing:
        api.runtime_sources_document("nope")
    assert missing.value.status == 404
