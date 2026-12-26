"""ADR 0017 §1, part B: the sandboxed start, the snapshot export, the reaper and the sandbox's own logs.

Hermetic: a fake ``DockerRunner`` records every argv and answers from a scripted table, a fake clock and sleep never
wait, and the snapshot export uses a throw-away local git repository. No test starts a container, creates a network,
reaches the network or sleeps.
"""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import threading
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import ci_check, cli, maintenance, runtime_signals, tool_runner  # noqa: E402
from agi_maestro.cli_exit import NeedsHuman  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.runtime_context import (  # noqa: E402
    Sandbox,
    SandboxUnavailable,
    export_snapshot,
    reap_orphans,
    store_sandbox_signatures,
)
from agi_maestro.runtime_context import sandbox as sandbox_module  # noqa: E402
from agi_maestro.runtime_context import snapshot as snapshot_module  # noqa: E402
from agi_maestro.runtime_signals.pipeline import ExtractedSignature  # noqa: E402
from test_tool_runner import use_tools  # noqa: E402,F401 (a fixture)

IMAGE_ID = "sha256:" + "a" * 64
OTHER_ID = "sha256:" + "b" * 64
PROBE_ID = "sha256:" + "c" * 64
COMMIT = "d" * 40
PROBE_IMAGE = (
    "curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"
)
NOW = "2026-12-09 12:00:00"
# Context ids are 12 lowercase hex digits: a label that is not one is unreadable and never names a directory.
DEAD_ID = "dead00000001"
LIVE_ID = "beef00000001"
DEAD_ID_2 = "dead00000002"
LIVE_ID_2 = "beef00000002"
ORPHAN_ID = "0a0a00000001"
HOLDER_ID = "dead00000003"
GONE_ID = "600d00000001"

COMPOSE = """\
services:
  web:
    image: "python:3.12-slim"
    command: ["python", "app.py"]
    working_dir: /app
    ports:
      - "8080:80"
    volumes:
      - data:/data:ro
    depends_on:
      db:
        condition: service_healthy
  db:
    image: postgres:16
    expose:
      - 5432
volumes:
  data: {}
"""


# --- helpers ---------------------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def _completed(args: list[str], returncode: int = 0, stdout: str = "", stderr: str = "") -> Any:
    return subprocess.CompletedProcess(args=list(args), returncode=returncode, stdout=stdout, stderr=stderr)


class FakeDocker:
    """A scripted Docker CLI: records every argv and answers from the configured state.

    A created network and a created volume are recorded with their labels, the way Docker lists them, so a teardown
    that finds its resources by ``--filter label=agimaestro.context=<id>`` sees what the start created.
    """

    def __init__(
        self,
        *,
        image_ids: dict[str, str] | None = None,
        users: dict[str, str] | None = None,
        states: Any = None,
        probe_statuses: list[str | None] | None = None,
        logs: dict[str, str] | None = None,
        log_stderrs: dict[str, str] | None = None,
        log_failures: dict[str, str] | None = None,
        containers: list[dict[str, Any]] | None = None,
        networks: list[dict[str, Any]] | None = None,
        volumes: list[dict[str, Any]] | None = None,
        failures: dict[str, str] | None = None,
        listing_failures: dict[str, str] | None = None,
    ) -> None:
        self.image_ids = dict(image_ids or {})
        self.users = dict(users or {})
        self.states = states
        self.probe_statuses = list(probe_statuses or ["200"])
        self.logs = dict(logs or {})
        self.log_stderrs = dict(log_stderrs or {})
        self.log_failures = dict(log_failures or {})
        self.containers = list(containers or [])
        self.networks = list(networks or [])
        self.volumes = list(volumes or [])
        self.failures = dict(failures or {})
        self.listing_failures = dict(listing_failures or {})
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []
        self.probes = 0
        self.inspections: dict[str, int] = {}

    def __call__(self, args: list[str], timeout: float) -> Any:
        self.calls.append(list(args))
        self.timeouts.append(float(timeout))
        return self._answer(list(args))

    def runs(self) -> list[list[str]]:
        return [call for call in self.calls if call[:1] == ["run"]]

    def _answer(self, args: list[str]) -> Any:
        if args[:2] == ["image", "inspect"]:
            fmt = args[args.index("--format") + 1]
            reference = args[-1]
            if fmt == "{{.Id}}":
                if reference not in self.image_ids:
                    return _completed(args, 1, stderr=f"Error: No such image: {reference}")
                return _completed(args, 0, stdout=self.image_ids[reference] + "\n")
            return _completed(args, 0, stdout=self.users.get(reference, "") + "\n")
        if args[:2] == ["network", "create"]:
            failure = self.listing_failures.get("network create")
            if failure is not None:
                return _completed(args, 1, stderr=failure)
            self.networks.append({"Name": args[-1], "Labels": _labels_text(args)})
            return _completed(args, 0, stdout="network-id\n")
        if args[:2] == ["network", "ls"]:
            failure = self.listing_failures.get("network ls")
            if failure is not None:
                return _completed(args, 1, stderr=failure)
            return _completed(args, 0, stdout=_json_lines(self.networks))
        if args[:2] == ["network", "rm"]:
            self.networks = [row for row in self.networks if row.get("Name") != args[-1]]
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["volume", "create"]:
            failure = self.listing_failures.get("volume create")
            if failure is not None:
                return _completed(args, 1, stderr=failure)
            self.volumes.append({"Name": args[-1], "Labels": _labels_text(args)})
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["volume", "rm"]:
            self.volumes = [row for row in self.volumes if row.get("Name") != args[-1]]
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["volume", "ls"]:
            failure = self.listing_failures.get("volume ls")
            if failure is not None:
                return _completed(args, 1, stderr=failure)
            return _completed(args, 0, stdout=_json_lines(self.volumes))
        if args[:2] == ["ps", "-a"]:
            failure = self.listing_failures.get("ps")
            if failure is not None:
                return _completed(args, 1, stderr=failure)
            return _completed(args, 0, stdout=_json_lines(self.containers))
        if args[:1] == ["rm"]:
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:1] == ["inspect"]:
            name = args[-1]
            state = self._state(name)
            if state is None:
                return _completed(args, 1, stderr=f"Error: No such object: {name}")
            return _completed(args, 0, stdout=json.dumps(state) + "\n")
        if args[:1] == ["logs"]:
            name = args[-1]
            if name in self.log_failures:
                return _completed(args, 1, stderr=self.log_failures[name])
            return _completed(
                args, 0, stdout=self.logs.get(name, ""), stderr=self.log_stderrs.get(name, "")
            )
        if args[:1] == ["run"]:
            if "--rm" in args:
                index = min(self.probes, len(self.probe_statuses) - 1)
                status = self.probe_statuses[index]
                self.probes += 1
                if status is None:
                    return _completed(args, 28, stdout="", stderr="curl: (28) timed out")
                return _completed(args, 0, stdout=status)
            name = args[args.index("--name") + 1]
            if name in self.failures:
                return _completed(args, 125, stderr=self.failures[name])
            return _completed(args, 0, stdout="container-id\n")
        return _completed(args, 1, stderr=f"unexpected call: {args}")

    def _state(self, name: str) -> dict[str, Any] | None:
        index = self.inspections.get(name, 0)
        self.inspections[name] = index + 1
        if callable(self.states):
            return self.states(name, index)
        if isinstance(self.states, dict):
            return self.states.get(name)
        return {"Running": True, "Status": "running", "ExitCode": 0}


def _labels_text(call: list[str]) -> str:
    """The ``--label`` pairs of one call as Docker's comma-separated ``Labels`` string."""
    return ",".join(_labels_of(call))


def _json_lines(rows: list[dict[str, Any]]) -> str:
    return "".join(json.dumps(row) + "\n" for row in rows)


class FakeClock:
    """A monotonic clock that only moves when the sandbox sleeps."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = float(start)
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(float(seconds))
        self.now += float(seconds)


def _runtime(monkeypatch: pytest.MonkeyPatch) -> ci_check.DockerRuntime:
    """Patch the Docker detection so the sandbox's own ``resolve_image_id`` sees a runtime."""
    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="29.0")
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: runtime)
    return runtime


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _project(db: Path, repo: Path, *, key: str = "svc", enabled: int = 1) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, enabled) "
            "VALUES(?, ?, ?, '', ?)",
            (key, key.upper(), str(repo), enabled),
        )
        conn.commit()


def _job(db: Path, job_id: str, state: str) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO engine_jobs(job_id, kind, state) VALUES(?, 'audit', ?)", (job_id, state)
        )
        conn.commit()


def _run_row(db: Path, run_id: str, *, project_key: str = "svc") -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES(?, ?, 'COMPLETED')",
            (run_id, project_key),
        )
        conn.commit()


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", check=True
    )
    return completed.stdout


def _git_repo(tmp_path: Path, files: dict[str, str]) -> tuple[Path, str]:
    """A throw-away repository with one commit; real ``git``, local only."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "owner@example.invalid")
    _git(repo, "config", "user.name", "owner")
    _git(repo, "config", "commit.gpgsign", "false")
    for name, text in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    _git(repo, "add", "-A", "-f")
    _git(repo, "commit", "-q", "-m", "baseline")
    return repo, _git(repo, "rev-parse", "HEAD").strip()


def _context(
    *,
    mode: str = "image",
    port: int = 8000,
    cpus: float = 4.0,
    memory_mb: int = 4096,
    start_timeout: int = 120,
    ready_path: str = "/",
    image: str = "python:3.12-slim",
    argv: tuple[str, ...] = ("python", "app.py"),
    compose_path: str | None = None,
    compose_service: str | None = None,
    compose_sha256: str | None = None,
    image_ids: dict[str, str] | None = None,
) -> dict[str, Any]:
    """A stored context, shaped exactly as ``store.load_context`` returns one."""
    spec: dict[str, Any] = {
        "mode": mode,
        "port": port,
        "environment": {"DEBUG": "false"},
        "readiness": {
            "path": ready_path,
            "interval_seconds": 2,
            "timeout_seconds": 5,
            "start_timeout_seconds": start_timeout,
        },
        "caps": {"cpus": cpus, "memory_mb": memory_mb},
    }
    if mode == "image":
        spec["image"] = image
        spec["argv"] = list(argv)
    else:
        spec["compose"] = {"path": compose_path, "service": compose_service, "sha256": compose_sha256}
    return {
        "project_key": "svc",
        "mode": mode,
        "spec": spec,
        "compose_path": compose_path,
        "compose_sha256": compose_sha256,
        "image_ids": dict(image_ids or {}),
        "approved_by": "owner",
        "approved_at": NOW,
        "updated_at": NOW,
    }


def _sandbox(
    tmp_path: Path,
    repo: Path,
    context: dict[str, Any],
    *,
    commit: str = COMMIT,
    runner: Any = None,
    runtime: Any = None,
    clock: FakeClock | None = None,
    owner: dict[str, Any] | None = None,
    extra_containers: int = 0,
    run_id: str | None = "RUN-1",
) -> Sandbox:
    fake_clock = clock or FakeClock()
    return Sandbox(
        context,
        repo,
        commit,
        owner=owner or {"job_id": "JOB-1"},
        home=tmp_path / "home",
        run_id=run_id,
        extra_containers=extra_containers,
        runner=runner,
        runtime=runtime,
        clock=fake_clock,
        sleep=fake_clock.sleep,
    )


def _labels_of(call: list[str]) -> list[str]:
    return [call[index + 1] for index, part in enumerate(call) if part == "--label"]


def _mounts_of(call: list[str]) -> list[str]:
    return [call[index + 1] for index, part in enumerate(call) if part == "--mount"]


def _image_mode_fake(**kwargs: Any) -> FakeDocker:
    return FakeDocker(image_ids={"python:3.12-slim": IMAGE_ID, PROBE_IMAGE: PROBE_ID}, **kwargs)


# --- the hardening of every container ---------------------------------------------------------------------------------

def test_every_run_is_hardened_labelled_and_never_publishes_a_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)

    sandbox.start()

    runs = fake.runs()
    assert len(runs) == 2  # the application and one readiness probe
    for call in runs:
        assert "--cap-drop=ALL" in call
        assert call[call.index("--security-opt") + 1] == "no-new-privileges:true"
        assert "--read-only" in call
        assert call[call.index("--pids-limit") + 1] == "512"
        assert call[call.index("--log-opt") + 1] == "max-size=10m"
        assert "max-file=2" in call
        assert "--cpus" in call and "--memory" in call and "--memory-swap" in call
        assert call[call.index("--network") + 1] == sandbox.network
        assert call[call.index("--pull") + 1] == "never"
        assert IMAGE_ID in call or PROBE_ID in call
        assert "python:3.12-slim" not in call
        assert "-p" not in call and "--publish" not in call
        assert "--privileged" not in call
        assert not any("docker.sock" in part for part in call)
        assert "host" not in [call[index + 1] for index, part in enumerate(call) if part == "--network"]
        labels = _labels_of(call)
        assert f"agimaestro.context={sandbox.context_id}" in labels
        assert "agimaestro.run_id=RUN-1" in labels
        assert "agimaestro.job_id=JOB-1" in labels
        assert "agimaestro.project=svc" in labels

    # The snapshot is mounted read-only, and only into the declared service.
    app = runs[0]
    binds = [mount for mount in _mounts_of(app) if mount.startswith("type=bind")]
    assert len(binds) == 1
    assert binds[0].endswith(",readonly")
    assert "dst=/work" in binds[0]
    assert app[app.index("-w") + 1] == "/work"
    assert [mount for mount in _mounts_of(runs[1]) if mount.startswith("type=bind")] == []

    # The caps never add up to more than the context's cap.
    cpus = [float(call[call.index("--cpus") + 1]) for call in runs]
    memory = [int(call[call.index("--memory") + 1].rstrip("m")) for call in runs]
    assert sum(cpus) <= 4.0
    assert sum(memory) <= 4096


def test_the_start_records_its_own_process_in_the_context_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)

    sandbox.start()

    owner_file = tmp_path / "home" / "runtime-contexts" / str(sandbox.context_id) / sandbox_module.OWNER_FILE_NAME
    owner = json.loads(owner_file.read_text(encoding="utf-8"))
    # The file names this process, so the reaper's age sweep can tell this start from an orphan of a dead one.
    assert owner["pid"] == os.getpid()
    assert "process_start" in owner


def test_a_slow_export_does_not_eat_the_readiness_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    clock = FakeClock()
    fake = _image_mode_fake(probe_statuses=["000", "200"])

    def slow_export(repo_path: Path, revision: str, dest: Path) -> dict[str, Any]:
        # The export alone outlasts the start timeout: the readiness budget must start after it, not before.
        clock.now += 500
        dest.mkdir(parents=True, exist_ok=True)
        return {"commit": revision, "dest": str(dest), "files": 0, "bytes": 0}

    monkeypatch.setattr(sandbox_module, "export_snapshot", slow_export)
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}, start_timeout=4),
        commit=commit,
        runner=fake,
        clock=clock,
    )

    sandbox.start()

    # The first probe answers nothing and the second one is ready: one probe is not the whole budget.
    assert fake.probes == 2
    assert sandbox.ready is True
    assert sandbox.seconds_to_ready == 2.0


def test_the_network_is_internal_and_the_volumes_carry_the_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": COMPOSE, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)

    def states(name: str, index: int) -> dict[str, Any]:
        # The compose file waits for `db` to be healthy, so the fake reports the health Docker would report.
        if name.endswith("-db"):
            return {"Running": True, "Status": "running", "ExitCode": 0, "Health": {"Status": "healthy"}}
        return {"Running": True, "Status": "running", "ExitCode": 0}

    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID},
        states=states,
    )
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(COMPOSE.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID},
    )
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    sandbox.start()

    created = [call for call in fake.calls if call[:2] == ["network", "create"]]
    assert len(created) == 1
    assert "--internal" in created[0]
    assert f"agimaestro.context={sandbox.context_id}" in _labels_of(created[0])
    assert created[0][-1] == f"agimaestro-ctx-{sandbox.context_id}"

    volumes = [call for call in fake.calls if call[:2] == ["volume", "create"]]
    assert len(volumes) == 1
    assert volumes[0][-1] == f"agimaestro-ctx-{sandbox.context_id}-data"
    assert f"agimaestro.context={sandbox.context_id}" in _labels_of(volumes[0])

    # The snapshot goes only into the declared service, at its working_dir.
    web = [call for call in fake.runs() if f"agimaestro-ctx-{sandbox.context_id}-web" in call]
    db = [call for call in fake.runs() if f"agimaestro-ctx-{sandbox.context_id}-db" in call]
    assert len(web) == 1 and len(db) == 1
    web_binds = [mount for mount in _mounts_of(web[0]) if mount.startswith("type=bind")]
    assert len(web_binds) == 1 and web_binds[0].endswith(",readonly")
    assert "dst=/app" in web_binds[0]
    assert [mount for mount in _mounts_of(db[0]) if mount.startswith("type=bind")] == []
    # The named volume is mounted read-only, as the compose file declares it.
    assert "type=volume,src=agimaestro-ctx-" + str(sandbox.context_id) + "-data,dst=/data,readonly" in _mounts_of(web[0])


@pytest.mark.parametrize(
    ("configured", "expected"),
    [
        ("node", "node"),
        ("1000:1000", "1000:1000"),
        ("1000:0", "1000:0"),
        ("root", "1000:1000"),
        ("0", "1000:1000"),
        ("00", "1000:1000"),
        ("0:1000", "1000:1000"),
        ("root:app", "1000:1000"),
        ("", "1000:1000"),
    ],
)
def test_the_user_is_the_images_configured_one_unless_it_is_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, configured: str, expected: str
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake(users={IMAGE_ID: configured})
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)

    sandbox.start()

    app = fake.runs()[0]
    assert app[app.index("--user") + 1] == expected


def test_the_caps_are_divided_over_the_started_containers_the_probe_and_the_reserved_slots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}, cpus=0.3, memory_mb=1024),
        commit=commit,
        runner=fake,
        extra_containers=1,
    )

    sandbox.start()

    runs = fake.runs()
    assert len(runs) == 2
    for call in runs:
        assert call[call.index("--cpus") + 1] == "0.1"
        assert call[call.index("--memory") + 1] == "341m"


# --- the dependency order and the three conditions ---------------------------------------------------------------------

def _compose_context() -> dict[str, Any]:
    return _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(COMPOSE.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID},
    )


def test_a_service_waits_for_service_healthy_before_it_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": COMPOSE, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)

    def states(name: str, index: int) -> dict[str, Any]:
        if name.endswith("-db"):
            health = "starting" if index < 2 else "healthy"
            return {"Running": True, "Status": "running", "ExitCode": 0, "Health": {"Status": health}}
        return {"Running": True, "Status": "running", "ExitCode": 0}

    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID},
        states=states,
    )
    clock = FakeClock()
    sandbox = _sandbox(tmp_path, repo, _compose_context(), commit=commit, runner=fake, clock=clock)

    sandbox.start()

    started = [call[call.index("--name") + 1] for call in fake.runs() if "--rm" not in call]
    assert started == [f"agimaestro-ctx-{sandbox.context_id}-db", f"agimaestro-ctx-{sandbox.context_id}-web"]
    assert clock.sleeps == [2, 2]


def test_a_service_waits_for_service_started(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: python:3.12-slim\n"
        "    ports: [\"80\"]\n"
        "    depends_on:\n"
        "      db:\n"
        "        condition: service_started\n"
        "  db:\n"
        "    image: postgres:16\n"
    )
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": compose, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID}
    )
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(compose.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID},
    )
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    sandbox.start()

    started = [call[call.index("--name") + 1] for call in fake.runs() if "--rm" not in call]
    assert started[0].endswith("-db") and started[1].endswith("-web")


def test_a_service_waits_for_service_completed_successfully(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: python:3.12-slim\n"
        "    ports: [\"80\"]\n"
        "    depends_on:\n"
        "      migrate:\n"
        "        condition: service_completed_successfully\n"
        "  migrate:\n"
        "    image: python:3.12-slim\n"
    )
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": compose, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)

    def states(name: str, index: int) -> dict[str, Any]:
        if name.endswith("-migrate"):
            return {"Running": False, "Status": "exited", "ExitCode": 0}
        return {"Running": True, "Status": "running", "ExitCode": 0}

    fake = FakeDocker(image_ids={"python:3.12-slim": IMAGE_ID, PROBE_IMAGE: PROBE_ID}, states=states)
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(compose.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID},
    )
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    sandbox.start()

    started = [call[call.index("--name") + 1] for call in fake.runs() if "--rm" not in call]
    assert started[0].endswith("-migrate") and started[1].endswith("-web")


def test_a_dependency_that_exits_non_zero_ends_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: python:3.12-slim\n"
        "    ports: [\"80\"]\n"
        "    depends_on:\n"
        "      migrate:\n"
        "        condition: service_completed_successfully\n"
        "  migrate:\n"
        "    image: python:3.12-slim\n"
    )
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": compose, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)

    def states(name: str, index: int) -> dict[str, Any]:
        if name.endswith("-migrate"):
            return {"Running": False, "Status": "exited", "ExitCode": 3}
        return {"Running": True, "Status": "running", "ExitCode": 0}

    fake = FakeDocker(image_ids={"python:3.12-slim": IMAGE_ID, PROBE_IMAGE: PROBE_ID}, states=states)
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(compose.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID},
    )
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    with pytest.raises(SandboxUnavailable, match="exited with code 3"):
        sandbox.start()


# --- readiness ---------------------------------------------------------------------------------------------------------

def test_the_probe_never_follows_a_redirect_and_only_a_2xx_is_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake(probe_statuses=["200"])
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}, ready_path="/health"),
        commit=commit,
        runner=fake,
    )

    sandbox.start()

    probe = fake.runs()[1]
    assert "-L" not in probe
    assert probe[probe.index("--proto") + 1] == "=http"
    assert probe[-1] == "http://app:8000/health"
    assert probe[probe.index("--max-time") + 1] == "5"
    assert sandbox.ready is True
    assert sandbox.seconds_to_ready == 0.0


@pytest.mark.parametrize("status", ["000", "301", "302", "404", "500"])
def test_a_non_2xx_answer_is_never_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake(probe_statuses=[status])
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}, start_timeout=4),
        commit=commit,
        runner=fake,
    )

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert f"last probe: {status}" in raised.value.reason
    assert "did not become ready within 4 s" in raised.value.reason


def test_a_probe_that_times_out_ends_with_the_last_status_in_the_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake(probe_statuses=[None])
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}, start_timeout=4),
        commit=commit,
        runner=fake,
    )

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "last probe: curl exited 28" in raised.value.reason


def test_an_application_that_exits_ends_the_wait_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)

    def states(name: str, index: int) -> dict[str, Any]:
        return {"Running": False, "Status": "exited", "ExitCode": 7}

    fake = _image_mode_fake(states=states)
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}, start_timeout=600),
        commit=commit,
        runner=fake,
    )

    with pytest.raises(SandboxUnavailable, match="exited with code 7"):
        sandbox.start()

    assert fake.probes == 0


# --- the healthcheck, the entrypoint and the logs ----------------------------------------------------------------------

def test_the_healthcheck_and_the_entrypoint_are_passed_as_docker_takes_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: python:3.12-slim\n"
        "    ports: [\"80\"]\n"
        "    entrypoint: [\"/bin/sh\", \"-c\"]\n"
        "    command: [\"python\", \"app.py\"]\n"
        "    healthcheck:\n"
        "      test: [\"CMD-SHELL\", \"curl -f http://localhost/ || exit 1\"]\n"
        "      interval: 10s\n"
        "      timeout: 3s\n"
        "      retries: 5\n"
        "      start_period: 1m30s\n"
    )
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": compose, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(image_ids={"python:3.12-slim": IMAGE_ID, PROBE_IMAGE: PROBE_ID})
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(compose.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID},
    )
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    sandbox.start()

    app = fake.runs()[0]
    assert app[app.index("--health-cmd") + 1] == "curl -f http://localhost/ || exit 1"
    assert app[app.index("--health-interval") + 1] == "10s"
    assert app[app.index("--health-timeout") + 1] == "3s"
    assert app[app.index("--health-retries") + 1] == "5"
    assert app[app.index("--health-start-period") + 1] == "90s"
    # `--entrypoint` takes the first token; the rest is prepended to the declared command.
    assert app[app.index("--entrypoint") + 1] == "/bin/sh"
    assert app[-3:] == ["-c", "python", "app.py"]


def test_the_logs_are_scrubbed_in_memory_and_never_written_to_disk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)
    sandbox.start()
    fake.logs[sandbox.document()["containers"][0]] = "ERROR boom 42\n"

    signatures = sandbox.logs()

    assert len(signatures) == 1
    assert "boom" in signatures[0].template
    assert "42" not in signatures[0].template
    for path in (tmp_path / "home").rglob("*"):
        if path.is_file():
            assert "boom 42" not in path.read_text(encoding="utf-8", errors="replace")


# --- the reasons, before any run ---------------------------------------------------------------------------------------

def test_a_stale_declaration_is_a_reason_before_any_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": COMPOSE, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID}
    )
    context = _compose_context()
    context["compose_sha256"] = "0" * 64
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "context approval stale; run agimaestro context set --project svc" in raised.value.reason
    assert fake.runs() == []


def test_a_missing_image_is_a_reason_before_any_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(image_ids={PROBE_IMAGE: PROBE_ID})
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "is not present locally" in raised.value.reason
    assert fake.runs() == []


def test_a_missing_probe_image_is_a_reason_before_any_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(image_ids={"python:3.12-slim": IMAGE_ID})
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert raised.value.reason == sandbox_module.REASON_PROBE_IMAGE_MISSING
    assert "agimaestro tools pull --tool http-probe" in raised.value.reason
    assert fake.runs() == []


def test_docker_unreachable_is_a_reason_before_any_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: None)
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit)

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert raised.value.reason == sandbox_module.REASON_DOCKER_UNREACHABLE


# --- teardown ----------------------------------------------------------------------------------------------------------

def test_teardown_removes_by_label_filter_and_is_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)
    sandbox.start()
    context_id = sandbox.context_id
    fake.containers = [
        {"ID": "c1", "Labels": f"agimaestro.context={context_id}"},
        {"ID": "c2", "Labels": f"agimaestro.context={context_id},agimaestro.keep=true"},
    ]
    fake.volumes = [{"Name": f"agimaestro-ctx-{context_id}-data", "Labels": f"agimaestro.context={context_id}"}]
    snapshot_dir = tmp_path / "home" / "runtime-contexts" / str(context_id)
    assert snapshot_dir.is_dir()

    result = sandbox.teardown()

    assert result["containers"] == ["c1"]
    assert result["network"] == f"agimaestro-ctx-{context_id}"
    assert result["volumes"] == [f"agimaestro-ctx-{context_id}-data"]
    assert result["snapshot"] is True
    assert not snapshot_dir.exists()
    # The holder container is never touched.
    assert ["rm", "-f", "c2"] not in fake.calls
    filters = [call[call.index("--filter") + 1] for call in fake.calls if "--filter" in call]
    assert filters and all(one == f"label=agimaestro.context={context_id}" for one in filters)

    calls_before = len(fake.calls)
    again = sandbox.teardown()
    assert again == result
    assert len(fake.calls) == calls_before


def test_teardown_runs_after_an_exception_inside_the_with_block(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)

    with pytest.raises(RuntimeError, match="boom"):
        with sandbox:
            raise RuntimeError("boom")

    assert sandbox.teardown()["snapshot"] is True
    assert [call for call in fake.calls if call[:2] == ["network", "rm"]]


def test_a_start_that_fails_half_way_still_tears_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake(probe_statuses=["500"])
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}, start_timeout=2),
        commit=commit,
        runner=fake,
    )

    with pytest.raises(SandboxUnavailable):
        with sandbox:
            pass

    assert [call for call in fake.calls if call[:2] == ["network", "rm"]]
    assert not (tmp_path / "home" / "runtime-contexts").exists() or not any(
        (tmp_path / "home" / "runtime-contexts").iterdir()
    )


# --- the snapshot export -----------------------------------------------------------------------------------------------

def test_the_export_never_reads_the_live_working_tree_and_removes_secrets_and_databases(
    tmp_path: Path,
) -> None:
    repo, commit = _git_repo(
        tmp_path,
        {"app.py": "print('hi')\n", ".env": "SECRET=1\n", "app.sqlite": "sqlite\n", "src/mod.py": "x = 1\n"},
    )
    (repo / "uncommitted.txt").write_text("not committed\n", encoding="utf-8")

    result = export_snapshot(repo, commit, tmp_path / "snapshot")

    dest = tmp_path / "snapshot"
    assert (dest / "app.py").is_file()
    assert (dest / "src" / "mod.py").is_file()
    assert not (dest / "uncommitted.txt").exists()
    assert not (dest / ".env").exists()
    assert not (dest / "app.sqlite").exists()
    # Four files were exported; the sanitizer then took the secret and the database away.
    assert result["files"] == 4
    assert sorted(result["removed_forbidden_files"]) == [".env", "app.sqlite"]
    assert result["removed_links"] == []
    assert result["skipped"] == []


def test_the_export_refuses_a_destination_that_is_not_empty(tmp_path: Path) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    dest = tmp_path / "snapshot"
    dest.mkdir()
    (dest / "leftover.txt").write_text("x", encoding="utf-8")

    with pytest.raises(snapshot_module.SnapshotError, match="not empty"):
        export_snapshot(repo, commit, dest)


def test_the_export_refuses_a_commit_that_is_not_a_hex_id(tmp_path: Path) -> None:
    repo, _commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})

    with pytest.raises(snapshot_module.SnapshotError, match="not a commit id"):
        export_snapshot(repo, "--upload-pack=touch /tmp/x", tmp_path / "snapshot")


def _tar_bytes(members: list[tuple[str, bytes, str | None]]) -> bytes:
    """A tar stream of ``(name, payload, kind)`` members.

    ``kind`` is ``None``, ``symlink``, ``device`` or ``unknown`` (a member type that is neither a file nor a
    directory).
    """
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                info.size = 0
                archive.addfile(info)
                continue
            if kind == "device":
                info.type = tarfile.CHRTYPE
                info.devmajor = 1
                info.devminor = 3
                info.size = 0
                archive.addfile(info)
                continue
            if kind == "unknown":
                info.type = b"Z"
                info.size = 0
                archive.addfile(info)
                continue
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def test_the_export_skips_links_devices_and_escaping_members(tmp_path: Path) -> None:
    dest = tmp_path / "snapshot"
    dest.mkdir()
    data = _tar_bytes(
        [
            ("app.py", b"print('hi')\n", None),
            ("link", b"", "symlink"),
            ("dev", b"", "device"),
            ("../escape.txt", b"x", None),
            ("/abs.txt", b"x", None),
        ]
    )

    files, total, skipped = snapshot_module._extract(data, dest)

    assert files == 1
    assert total == len(b"print('hi')\n")
    assert (dest / "app.py").read_bytes() == b"print('hi')\n"
    assert not (dest / "link").exists()
    assert not (dest / "dev").exists()
    assert not (tmp_path / "escape.txt").exists()
    reasons = {item["name"]: item["reason"] for item in skipped}
    assert reasons["link"] == "a link"
    assert reasons["dev"] == "a device"
    assert reasons["../escape.txt"] == "a path that leaves the destination"
    assert reasons["/abs.txt"] == "an absolute path"


# --- the reaper --------------------------------------------------------------------------------------------------------

def _reaper_fake(**kwargs: Any) -> FakeDocker:
    return FakeDocker(**kwargs)


def test_the_reaper_removes_a_dead_jobs_context_and_keeps_a_running_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _job(db, "JOB-DEAD", "SUCCEEDED")
    _job(db, "JOB-LIVE", "RUNNING")
    _runtime(monkeypatch)
    fake = _reaper_fake(
        containers=[
            {"ID": "c-dead", "Labels": f"agimaestro.context={DEAD_ID},agimaestro.job_id=JOB-DEAD"},
            {"ID": "c-live", "Labels": f"agimaestro.context={LIVE_ID},agimaestro.job_id=JOB-LIVE"},
        ],
        volumes=[
            {"Name": "v-dead", "Labels": f"agimaestro.context={DEAD_ID},agimaestro.job_id=JOB-DEAD"},
            {"Name": "v-live", "Labels": f"agimaestro.context={LIVE_ID},agimaestro.job_id=JOB-LIVE"},
        ],
    )

    result = reap_orphans(db, runner=fake, is_alive=lambda pid, start: True, home=tmp_path / "home")

    assert result["removed"]["containers"] == ["c-dead"]
    assert result["removed"]["volumes"] == ["v-dead"]
    assert [item["context"] for item in result["kept"]] == [LIVE_ID]
    assert ["rm", "-f", "c-live"] not in fake.calls
    assert ["volume", "rm", "-f", "v-live"] not in fake.calls


def test_the_reaper_keeps_a_parked_job_and_removes_a_finished_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    # A parked job still owns its context: only a job that ended lets the reaper remove it.
    for job_id, state in (
        ("JOB-QUEUED", "QUEUED"),
        ("JOB-WAITING", "WAITING"),
        ("JOB-ATTENTION", "NEEDS_ATTENTION"),
        ("JOB-FAILED", "FAILED"),
    ):
        _job(db, job_id, state)
    _runtime(monkeypatch)
    fake = _reaper_fake(
        containers=[
            {"ID": "c-queued", "Labels": f"agimaestro.context={DEAD_ID},agimaestro.job_id=JOB-QUEUED"},
            {"ID": "c-waiting", "Labels": f"agimaestro.context={LIVE_ID},agimaestro.job_id=JOB-WAITING"},
            {"ID": "c-attention", "Labels": f"agimaestro.context={DEAD_ID_2},agimaestro.job_id=JOB-ATTENTION"},
            {"ID": "c-failed", "Labels": f"agimaestro.context={LIVE_ID_2},agimaestro.job_id=JOB-FAILED"},
        ]
    )

    result = reap_orphans(db, runner=fake, is_alive=lambda pid, start: True, home=tmp_path / "home")

    assert result["removed"]["containers"] == ["c-failed"]
    assert [item["context"] for item in result["kept"]] == [LIVE_ID, DEAD_ID, DEAD_ID_2]
    assert ["rm", "-f", "c-queued"] not in fake.calls
    assert ["rm", "-f", "c-waiting"] not in fake.calls
    assert ["rm", "-f", "c-attention"] not in fake.calls


def test_the_reaper_removes_a_dead_pids_context_and_keeps_a_live_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _runtime(monkeypatch)
    fake = _reaper_fake(
        containers=[
            {"ID": "c-dead", "Labels": f"agimaestro.context={DEAD_ID_2},agimaestro.pid=111,agimaestro.process_start=5"},
            {"ID": "c-live", "Labels": f"agimaestro.context={LIVE_ID_2},agimaestro.pid=222,agimaestro.process_start=6"},
        ]
    )

    def alive(pid: Any, start: Any) -> bool:
        return int(pid) == 222

    result = reap_orphans(db, runner=fake, is_alive=alive, home=tmp_path / "home")

    assert result["removed"]["containers"] == ["c-dead"]
    assert [item["context"] for item in result["kept"]] == [LIVE_ID_2]


def test_the_reaper_keeps_an_unreadable_owner_and_a_holder_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _runtime(monkeypatch)
    fake = _reaper_fake(
        containers=[
            {"ID": "c-ownerless", "Labels": f"agimaestro.context={ORPHAN_ID}"},
            {"ID": "c-holder", "Labels": f"agimaestro.context={HOLDER_ID},agimaestro.job_id=JOB-X,agimaestro.keep=true"},
        ]
    )
    _job(db, "JOB-X", "SUCCEEDED")

    result = reap_orphans(db, runner=fake, is_alive=lambda pid, start: True, home=tmp_path / "home")

    assert result["removed"]["containers"] == []
    assert [item["context"] for item in result["kept"]] == [ORPHAN_ID]
    assert ["rm", "-f", "c-holder"] not in fake.calls


@pytest.mark.parametrize(
    "labels",
    [
        f"agimaestro.context={DEAD_ID},agimaestro.pid=not-a-number",
        f"agimaestro.context={DEAD_ID},agimaestro.pid=0",
        f"agimaestro.context={DEAD_ID},agimaestro.pid=-4",
        f"agimaestro.context={DEAD_ID},agimaestro.pid=111,agimaestro.process_start=later",
        f"agimaestro.context={DEAD_ID},agimaestro.pid=111",
    ],
)
def test_the_reaper_keeps_an_owner_whose_labels_cannot_be_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, labels: str
) -> None:
    db = _db(tmp_path)
    _runtime(monkeypatch)
    fake = _reaper_fake(containers=[{"ID": "c-1", "Labels": labels}])

    result = reap_orphans(db, runner=fake, is_alive=lambda pid, start: True, home=tmp_path / "home")

    assert result["removed"]["containers"] == []
    assert [item["context"] for item in result["kept"]] == [DEAD_ID]
    assert result["kept"][0]["reason"] == "the owner cannot be read"
    assert ["rm", "-f", "c-1"] not in fake.calls


def test_the_reaper_keeps_a_context_whose_label_is_not_a_context_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _job(db, "JOB-DEAD", "SUCCEEDED")
    _runtime(monkeypatch)
    home = tmp_path / "home"
    database = home / "database"
    database.mkdir(parents=True)
    (database / "agi-maestro.db").write_text("keep me", encoding="utf-8")
    fake = _reaper_fake(
        containers=[
            {"ID": "c-traversal", "Labels": "agimaestro.context=..,agimaestro.job_id=JOB-DEAD"},
            {"ID": "c-absolute", "Labels": "agimaestro.context=/tmp/x,agimaestro.job_id=JOB-DEAD"},
        ]
    )

    result = reap_orphans(db, runner=fake, is_alive=lambda pid, start: True, home=home)

    assert result["removed"]["containers"] == []
    assert result["removed"]["directories"] == []
    assert [item["context"] for item in result["kept"]] == ["..", "/tmp/x"]
    assert all(item["reason"] == "the context label is not a context id" for item in result["kept"])
    assert ["rm", "-f", "c-traversal"] not in fake.calls
    assert (database / "agi-maestro.db").read_text(encoding="utf-8") == "keep me"
    assert home.is_dir()


def test_the_reaper_reports_docker_unreachable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: None)

    result = reap_orphans(db, is_alive=lambda pid, start: True, home=tmp_path / "home")

    assert result == {"skipped": "docker unreachable"}


def test_the_reaper_skips_everything_when_a_listing_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _job(db, "JOB-DEAD", "SUCCEEDED")
    _runtime(monkeypatch)
    home = tmp_path / "home"
    stale = home / "runtime-contexts" / GONE_ID
    stale.mkdir(parents=True)
    os.utime(stale, (1_000_000, 1_000_000))
    fake = _reaper_fake(
        containers=[{"ID": "c-dead", "Labels": f"agimaestro.context={DEAD_ID},agimaestro.job_id=JOB-DEAD"}],
        listing_failures={"network ls": "Error: cannot connect to the Docker daemon"},
    )

    result = reap_orphans(
        db, runner=fake, is_alive=lambda pid, start: True, home=home, now=1_000_000 + 3600
    )

    assert result == {"skipped": "docker network ls exited 1: Error: cannot connect to the Docker daemon"}
    assert ["rm", "-f", "c-dead"] not in fake.calls
    # The directory sweep is skipped too: a listing that failed says nothing about what is live.
    assert stale.is_dir()


def test_the_reaper_sweeps_a_snapshot_directory_whose_context_left_no_resource(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _runtime(monkeypatch)
    fake = _reaper_fake()
    home = tmp_path / "home"
    stale = home / "runtime-contexts" / GONE_ID
    stale.mkdir(parents=True)
    (stale / "snapshot").mkdir()
    os.utime(stale, (1_000_000, 1_000_000))

    result = reap_orphans(
        db, runner=fake, is_alive=lambda pid, start: True, home=home, now=1_000_000 + 3600
    )

    assert result["removed"]["directories"] == [str(stale)]
    assert not stale.exists()


def test_the_reaper_keeps_a_directory_whose_owner_file_names_a_live_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _runtime(monkeypatch)
    fake = _reaper_fake()
    home = tmp_path / "home"
    live = home / "runtime-contexts" / GONE_ID
    dead = home / "runtime-contexts" / ORPHAN_ID
    for target, pid in ((live, 4242), (dead, 5252)):
        target.mkdir(parents=True)
        (target / sandbox_module.OWNER_FILE_NAME).write_text(
            json.dumps({"pid": pid, "process_start": 99}), encoding="utf-8"
        )
        os.utime(target, (1_000_000, 1_000_000))

    result = reap_orphans(
        db, runner=fake, is_alive=lambda pid, start: int(pid) == 4242, home=home, now=1_000_000 + 3600
    )

    # The directory of the process still exporting its snapshot is left alone; the dead owner's follows the age rule.
    assert result["removed"]["directories"] == [str(dead)]
    assert live.is_dir()
    assert not dead.exists()


def test_the_reaper_keeps_a_directory_that_is_not_a_context_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _runtime(monkeypatch)
    fake = _reaper_fake()
    home = tmp_path / "home"
    root = home / "runtime-contexts"
    outside = root / "not-a-context-id"
    outside.mkdir(parents=True)
    os.utime(outside, (1_000_000, 1_000_000))

    result = reap_orphans(
        db, runner=fake, is_alive=lambda pid, start: True, home=home, now=1_000_000 + 3600
    )

    assert result["removed"]["directories"] == []
    assert outside.is_dir()


# --- the sandbox's own log signatures ----------------------------------------------------------------------------------

def _signature(*, digest: str = "h1", last_seen: str = NOW, location: str | None = "app.py:12") -> ExtractedSignature:
    return ExtractedSignature(
        signature_hash=digest,
        template="boom <NUM>",
        level="ERROR",
        count=2,
        first_seen_at=NOW,
        last_seen_at=last_seen,
        mapped_location=location,
    )


def test_sandbox_signatures_are_stored_per_run_and_never_reach_the_production_tables(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _project(db, tmp_path / "repo")
    _run_row(db, "RUN-1")

    with connect(db) as conn:
        assert store_sandbox_signatures(conn, "RUN-1", [_signature()]) == 1
        conn.commit()
        rows = [dict(row) for row in conn.execute("SELECT * FROM sandbox_log_signatures").fetchall()]
        assert conn.execute("SELECT COUNT(*) FROM runtime_signatures").fetchone()[0] == 0

    assert len(rows) == 1
    assert rows[0]["run_id"] == "RUN-1"
    assert rows[0]["template"] == "boom <NUM>"
    assert rows[0]["mapped_file"] == "app.py"
    assert rows[0]["mapped_line"] == 12

    # The production reads never see them.
    assert runtime_signals.focus_entries(db, "svc") == []
    with connect(db) as conn:
        seen = runtime_signals.usage.runtime_seen_for_findings(
            conn, "svc", [{"finding_id": "F-1", "file_path": "app.py", "line_start": 12, "line_end": 12}]
        )
    assert seen == {}


def test_sandbox_signatures_upsert_by_run_and_signature(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, tmp_path / "repo")
    _run_row(db, "RUN-1")
    _run_row(db, "RUN-2")

    with connect(db) as conn:
        store_sandbox_signatures(conn, "RUN-1", [_signature()])
        store_sandbox_signatures(conn, "RUN-1", [_signature()])
        store_sandbox_signatures(conn, "RUN-2", [_signature()])
        conn.commit()
        rows = [
            dict(row)
            for row in conn.execute(
                "SELECT * FROM sandbox_log_signatures ORDER BY run_id"
            ).fetchall()
        ]

    assert [(row["run_id"], row["count"]) for row in rows] == [("RUN-1", 4), ("RUN-2", 2)]


def test_retention_prunes_the_sandbox_signatures(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, tmp_path / "repo")
    _run_row(db, "RUN-1")
    with connect(db) as conn:
        store_sandbox_signatures(conn, "RUN-1", [_signature(last_seen="2020-01-01 00:00:00")])
        conn.commit()

    document = maintenance.prune(
        db, tmp_path / "home", now=NOW, config={"retention": {"runtime_signature_days": 1}}
    )

    assert document["categories"]["sandbox_log_signatures"]["count"] == 1
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM sandbox_log_signatures").fetchone()[0] == 0


# --- `context check` ---------------------------------------------------------------------------------------------------

def _patch_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db: Path, argv: list[str]) -> None:
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "home")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])


def _store_context(db: Path, context: dict[str, Any]) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO runtime_contexts(
                   project_key, mode, spec_json, compose_path, compose_sha256, image_ids_json,
                   approved_by, approved_at, updated_at
               ) VALUES(?,?,?,?,?,?,?,?,?)""",
            (
                context["project_key"],
                context["mode"],
                json.dumps(context["spec"], sort_keys=True),
                context["compose_path"],
                context["compose_sha256"],
                json.dumps(context["image_ids"], sort_keys=True),
                context["approved_by"],
                context["approved_at"],
                context["updated_at"],
            ),
        )
        conn.commit()


def _check_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, FakeDocker]:
    """A registered project with a stored image-mode context, a fake Docker and a fake runner."""
    repo, _commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={"python:3.12-slim": IMAGE_ID}))
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    monkeypatch.setattr(sandbox_module, "default_runner", lambda runtime: fake)
    # `context check` builds its own Sandbox, so the module's clock and sleep are what it gets: a start timeout that
    # expires is a few fake seconds, never a real wait.
    clock = FakeClock()
    monkeypatch.setattr(sandbox_module, "_monotonic", clock)
    monkeypatch.setattr(sandbox_module, "_sleep", clock.sleep)
    _patch_cli(tmp_path, monkeypatch, db, ["context", "check", "--project", "svc"])
    return db, fake


def test_context_check_refuses_without_a_tty_before_any_docker_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _db_path, fake = _check_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)

    with pytest.raises(NeedsHuman, match="interactive terminal"):
        cli.main()

    assert fake.calls == []


def test_context_check_refuses_under_the_advisor_role_before_any_docker_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _db_path, fake = _check_fixture(tmp_path, monkeypatch)
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    with pytest.raises(NeedsHuman, match="human-only"):
        cli.main()

    assert fake.calls == []


def test_context_check_prints_one_document_on_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _db_path, fake = _check_fixture(tmp_path, monkeypatch)
    _patch_cli(
        tmp_path, monkeypatch, _db_path, ["context", "check", "--project", "svc", "--json"]
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "context check svc")

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert set(document) == {
        "project", "commit", "context_id", "ready", "reason",
        "seconds_to_ready", "log_templates", "teardown",
    }
    assert document["project"] == "svc"
    assert document["ready"] is True
    assert document["reason"] == ""
    assert document["context_id"]
    assert document["teardown"]["snapshot"] is True
    assert fake.runs()


def test_context_check_reports_a_reason_and_still_tears_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _db_path, fake = _check_fixture(tmp_path, monkeypatch)
    fake.probe_statuses = ["503"]
    _patch_cli(
        tmp_path, monkeypatch, _db_path, ["context", "check", "--project", "svc", "--json"]
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "context check svc")

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["ready"] is False
    assert "last probe: 503" in document["reason"]
    assert document["teardown"]["snapshot"] is True


# --- `tools.json` ------------------------------------------------------------------------------------------------------

def test_the_probe_entry_carries_the_new_fields() -> None:
    probe = tool_runner.load_tools()["http-probe"]

    assert probe.image == PROBE_IMAGE
    assert probe.binary == "curl"
    assert probe.serves == ()
    assert probe.optional is True
    assert probe.container_only is True
    assert probe.approx_size_mb == 11
    assert probe.source_url == "https://hub.docker.com/r/curlimages/curl"
    assert probe.assets == ()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("optional", "yes"),
        ("container_only", 1),
        ("approx_size_mb", "11"),
        ("approx_size_mb", 0),
        ("source_url", 11),
        ("source_url", "http://example.invalid"),
        ("assets", {}),
        ("assets", [{"name": "axe", "version": "1", "url": "https://x", "sha256": "short"}]),
    ],
)
def test_a_wrong_type_in_the_new_fields_fails_closed(
    monkeypatch: pytest.MonkeyPatch, field: str, value: Any
) -> None:
    raw = json.loads(tool_runner._package_bytes(tool_runner.TOOLS_FILE).decode("utf-8"))
    raw["tools"][-1][field] = value
    monkeypatch.setattr(tool_runner, "_package_bytes", lambda name: json.dumps(raw).encode("utf-8"))

    with pytest.raises(tool_runner.ToolConfigError):
        tool_runner.load_tools()


def test_a_plain_tools_pull_skips_the_optional_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = tool_runner.load_tools()
    fake = use_tools(missing_images={specs["gitleaks"].image})
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "pull 1 tool image(s)")
    _patch_cli(tmp_path, monkeypatch, _db(tmp_path), ["tools", "pull", "--json"])

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert [item["tool"] for item in payload["pulled"]] == ["gitleaks"]
    assert PROBE_IMAGE not in [item["image"] for item in payload["skipped"]]
    assert PROBE_IMAGE not in [item["image"] for item in payload["holders"]]
    assert [call for call in fake.calls if call[:2] == ["docker", "pull"] and call[-1] == PROBE_IMAGE] == []


def test_tools_pull_names_the_probe_size_when_it_is_asked_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = tool_runner.load_tools()
    fake = use_tools(missing_images={specs["http-probe"].image})
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "pull 1 tool image(s)")
    _patch_cli(
        tmp_path, monkeypatch, _db(tmp_path), ["tools", "pull", "--tool", "http-probe", "--json"]
    )

    cli.main()

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert [item["tool"] for item in payload["pulled"]] == ["http-probe"]
    # The consent states the size the download costs (ADR 0017 §2).
    assert "about 11 MB" in captured.err
    assert [call for call in fake.calls if call[:2] == ["docker", "pull"]] == [
        ["docker", "pull", specs["http-probe"].image]
    ]
    assert [item["tool"] for item in payload["holders"]] == ["http-probe"]


def test_tools_check_lists_the_probe_only_when_a_project_declares_a_context(tmp_path: Path) -> None:
    db = _db(tmp_path)
    status = {
        "runtime": {"available": True, "command": ["docker"], "server_version": "27", "translate_paths": False},
        "tools": [
            {"name": "http-probe", "image": PROBE_IMAGE, "image_present": False},
            {"name": "gitleaks", "image": "ghcr.io/x/tools@sha256:1", "image_present": False},
        ],
    }

    without = maintenance.tools_check(db, now=NOW, config={}, status=status)
    assert without["missing"] == ["ghcr.io/x/tools@sha256:1"]

    _project(db, tmp_path / "repo")
    _store_context(db, _context(image_ids={"python:3.12-slim": IMAGE_ID}))
    with_context = maintenance.tools_check(db, now=NOW, config={}, status=status)
    assert with_context["missing"] == sorted(["ghcr.io/x/tools@sha256:1", PROBE_IMAGE])

# --- the review's fixes ------------------------------------------------------------------------------------------------

class TickingClock:
    """A clock that moves on every read, so a bounded pass reaches its deadline without sleeping."""

    def __init__(self, step: float = 40.0, start: float = 1000.0) -> None:
        self.now = float(start)
        self.step = float(step)

    def __call__(self) -> float:
        self.now += self.step
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += float(seconds)


class FakeCiRunner:
    """A ``ci_check.RUN``-style seam: records every argv and answers the Docker listings from a table."""

    def __init__(self, answers: dict[str, str] | None = None) -> None:
        self.answers = dict(answers or {})
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], *, timeout: float = 60, cwd: str | None = None) -> Any:
        self.calls.append(list(cmd))
        joined = " ".join(cmd)
        for key, stdout in self.answers.items():
            if key in joined:
                return _completed(cmd, 0, stdout=stdout)
        return _completed(cmd, 0, stdout="")


def test_a_failed_network_create_is_a_reason_and_tears_down_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake(
        listing_failures={"network create": "Error: network agimaestro-ctx-x already exists"}
    )
    sandbox = _sandbox(
        tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake
    )

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "the internal network could not be created" in raised.value.reason
    assert "already exists" in raised.value.reason
    assert fake.runs() == []
    # The network was never created, so the teardown never tries to remove it.
    result = sandbox.teardown()
    assert result["network"] is None
    assert [call for call in fake.calls if call[:2] == ["network", "rm"]] == []


def test_a_failed_volume_create_is_a_reason(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": COMPOSE, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID},
        listing_failures={"volume create": "Error: volume name is invalid"},
    )
    sandbox = _sandbox(tmp_path, repo, _compose_context(), commit=commit, runner=fake)

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "the volume 'data' could not be created" in raised.value.reason
    assert "volume name is invalid" in raised.value.reason
    assert fake.runs() == []
    result = sandbox.teardown()
    assert result["network"] == f"agimaestro-ctx-{sandbox.context_id}"
    assert result["volumes"] == []


def test_a_snapshot_that_cannot_be_exported_is_a_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}),
        commit="not-a-commit",
        runner=fake,
    )

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "cannot be exported" in raised.value.reason
    assert "not a commit id" in raised.value.reason
    assert fake.calls == []


def test_the_probe_names_curl_as_the_entrypoint(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake
    )

    sandbox.start()

    probe = fake.runs()[1]
    image_index = probe.index(PROBE_ID)
    assert probe[image_index - 2:image_index] == ["--entrypoint", "curl"]
    # The arguments after the image are curl's own: no leading `curl` that would run `curl curl -sS ...`.
    assert probe[image_index + 1] == "-sS"
    assert "curl" not in probe[image_index + 1:]


def test_a_dependency_that_exits_under_service_started_ends_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: python:3.12-slim\n"
        '    ports: ["80"]\n'
        "    depends_on:\n"
        "      db:\n"
        "        condition: service_started\n"
        "  db:\n"
        "    image: postgres:16\n"
    )
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": compose, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)

    def states(name: str, index: int) -> dict[str, Any]:
        if name.endswith("-db"):
            return {"Running": False, "Status": "exited", "ExitCode": 5}
        return {"Running": True, "Status": "running", "ExitCode": 0}

    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID},
        states=states,
    )
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(compose.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID},
    )
    clock = FakeClock()
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake, clock=clock)

    with pytest.raises(SandboxUnavailable, match="exited with code 5"):
        sandbox.start()

    # The wait ends at once: no probe interval is ever slept.
    assert clock.sleeps == []


def test_a_healthcheck_of_none_disables_the_images_healthcheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: python:3.12-slim\n"
        '    ports: ["80"]\n'
        "    healthcheck:\n"
        '      test: ["NONE"]\n'
    )
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": compose, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(image_ids={"python:3.12-slim": IMAGE_ID, PROBE_IMAGE: PROBE_ID})
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(compose.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID},
    )
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    sandbox.start()

    app = fake.runs()[0]
    assert "--no-healthcheck" in app
    assert "--health-cmd" not in app


def test_the_logs_of_a_failed_docker_logs_call_are_not_fed_to_the_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake
    )
    sandbox.start()
    name = sandbox.document()["containers"][0]
    fake.log_failures[name] = "Error: No such container: gone"

    assert sandbox.logs() == []
    assert sandbox.log_errors
    assert "docker logs exited 1" in sandbox.log_errors[0]
    assert "No such container" in sandbox.log_errors[0]


def test_teardown_records_a_listing_failure_and_removes_nothing_of_that_kind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake
    )
    sandbox.start()
    fake.containers = [{"ID": "c1", "Labels": f"agimaestro.context={sandbox.context_id}"}]
    fake.listing_failures["ps"] = "Error: cannot connect to the Docker daemon"

    result = sandbox.teardown()

    assert result["containers"] == []
    assert any("docker ps -a exited 1" in error for error in result["errors"])
    assert ["rm", "-f", "c1"] not in fake.calls
    # The other kinds are still removed: one failed listing does not stop the teardown.
    assert result["network"] == f"agimaestro-ctx-{sandbox.context_id}"


def test_teardown_stops_at_its_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    clock = TickingClock()
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}),
        commit=commit,
        runner=fake,
        clock=clock,
    )
    sandbox.start()
    fake.containers = [{"ID": "c1", "Labels": f"agimaestro.context={sandbox.context_id}"}]

    result = sandbox.teardown()

    assert result["containers"] == []
    assert ["rm", "-f", "c1"] not in fake.calls
    assert any("deadline" in error for error in result["errors"])


def test_the_logs_split_stdout_and_stderr_into_lines_separately(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake
    )
    sandbox.start()
    name = sandbox.document()["containers"][0]
    # A stdout without a trailing newline and a stderr line: two lines, never one glued line.
    fake.logs[name] = "ERROR boom 42"
    fake.log_stderrs[name] = "ERROR bang 43\n"

    signatures = sandbox.logs()

    templates = sorted(signature.template for signature in signatures)
    assert len(templates) == 2
    assert "bang" in templates[0] and "boom" in templates[1]


def test_a_mount_source_that_holds_a_mount_option_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake
    )
    # The path is one the sandbox built, so this is an assertion: a comma would add an option of its own.
    monkeypatch.setattr(sandbox, "_runtime_path", lambda path: "/tmp/a,b")

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "cannot be mounted" in raised.value.reason
    assert fake.runs() == []


def test_a_dependency_working_dir_is_passed_as_its_own_workdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose = (
        "services:\n"
        "  web:\n"
        "    image: python:3.12-slim\n"
        '    ports: ["80"]\n'
        "    depends_on:\n"
        "      db:\n"
        "        condition: service_started\n"
        "  db:\n"
        "    image: postgres:16\n"
        "    working_dir: /srv\n"
    )
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": compose, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID}
    )
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(compose.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID},
    )
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    sandbox.start()

    db = [call for call in fake.runs() if f"agimaestro-ctx-{sandbox.context_id}-db" in call][0]
    assert db[db.index("-w") + 1] == "/srv"
    # The snapshot stays on the declared service only.
    assert [mount for mount in _mounts_of(db) if mount.startswith("type=bind")] == []


def test_the_pins_are_checked_through_the_sandboxs_own_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    # The detection finds nothing: only the runtime the sandbox was given can answer.
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: None)
    runtime = ci_check.DockerRuntime(
        command=["wsl.exe", "-e", "docker"], translate_paths=False, server_version="29.0"
    )
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path,
        repo,
        _context(image_ids={"python:3.12-slim": IMAGE_ID}),
        commit=commit,
        runner=fake,
        runtime=runtime,
    )

    sandbox.start()

    assert sandbox.ready is True
    assert fake.runs()


def test_a_snapshot_that_differs_from_the_pin_is_stale_even_when_the_live_file_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": COMPOSE, "app.py": "print('hi')\n"})
    # The working tree is edited and the pin is taken from it: the live file matches the pin, the commit does not.
    live = COMPOSE.replace(
        '    image: "python:3.12-slim"\n',
        '    image: "python:3.12-slim"\n    environment:\n      DEBUG: "true"\n',
    )
    (repo / "docker-compose.yml").write_text(live, encoding="utf-8")
    _runtime(monkeypatch)
    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID}
    )
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(live.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID},
    )
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "changed (sha256" in raised.value.reason
    assert fake.runs() == []


def test_the_export_refuses_an_export_larger_than_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "x" * 8192 + "\n"})
    monkeypatch.setattr(snapshot_module, "MAX_SNAPSHOT_BYTES", 512)
    dest = tmp_path / "snapshot"

    with pytest.raises(snapshot_module.SnapshotError, match="larger than 512 bytes"):
        export_snapshot(repo, commit, dest)

    # The destination this call created is removed: a refused export leaves nothing behind.
    assert not dest.exists()


def test_the_export_skips_a_member_that_is_not_a_file_or_a_directory(tmp_path: Path) -> None:
    dest = tmp_path / "snapshot"
    dest.mkdir()
    data = _tar_bytes([("app.py", b"print('hi')\n", None), ("odd", b"", "unknown")])

    files, _total, skipped = snapshot_module._extract(data, dest)

    assert files == 1
    assert {item["name"]: item["reason"] for item in skipped}["odd"] == (
        "not a regular file or a directory"
    )
    assert not (dest / "odd").exists()


def test_the_signatures_update_the_file_and_the_line_together(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, tmp_path / "repo")
    _run_row(db, "RUN-1")

    with connect(db) as conn:
        store_sandbox_signatures(conn, "RUN-1", [_signature(location="app.py:12")])
        # A row with no mapping keeps both halves of the stored one.
        store_sandbox_signatures(conn, "RUN-1", [_signature(location=None)])
        conn.commit()
        row = dict(conn.execute("SELECT * FROM sandbox_log_signatures").fetchone())
    assert (row["mapped_file"], row["mapped_line"]) == ("app.py", 12)

    with connect(db) as conn:
        # A new file replaces the line too: the old line belongs to the old file.
        store_sandbox_signatures(conn, "RUN-1", [_signature(location="other.py")])
        conn.commit()
        row = dict(conn.execute("SELECT * FROM sandbox_log_signatures").fetchone())
    assert (row["mapped_file"], row["mapped_line"]) == ("other.py", None)


def test_the_engine_logs_the_reaped_contexts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import datetime, timezone

    from agi_maestro.engine import runner as engine_runner
    from agi_maestro.runtime_context import reaper as reaper_module

    db = _db(tmp_path)
    home = tmp_path / "home"
    log = engine_runner.EngineLog(
        home, lambda: datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
    )
    monkeypatch.setattr(
        reaper_module,
        "reap_orphans",
        lambda *args, **kwargs: {
            "removed": {"containers": ["c1"], "networks": [], "volumes": ["v1"], "directories": []},
            "kept": [],
            "errors": [],
        },
    )

    engine_runner._reap_runtime_contexts(db, log, home=home)

    text = log.path().read_text(encoding="utf-8")
    assert "RUNTIME_CONTEXT_REAPED" in text
    assert '"containers": 1' in text
    assert '"volumes": 1' in text


def test_the_engine_logs_a_reap_that_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import datetime, timezone

    from agi_maestro.engine import runner as engine_runner
    from agi_maestro.runtime_context import reaper as reaper_module

    db = _db(tmp_path)
    home = tmp_path / "home"
    log = engine_runner.EngineLog(
        home, lambda: datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
    )

    def boom(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("docker is gone")

    monkeypatch.setattr(reaper_module, "reap_orphans", boom)
    engine_runner._reap_runtime_contexts(db, log, home=home)
    monkeypatch.setattr(
        reaper_module,
        "reap_orphans",
        lambda *args, **kwargs: {
            "removed": {"containers": [], "networks": [], "volumes": [], "directories": []},
            "kept": [],
            "errors": ["docker rm exited 1: container is busy"],
        },
    )
    engine_runner._reap_runtime_contexts(db, log, home=home)

    text = log.path().read_text(encoding="utf-8")
    assert "RUNTIME_CONTEXT_REAP_FAILED" in text
    assert "docker is gone" in text
    assert "container is busy" in text


def test_maintenance_prune_sweeps_the_runtime_contexts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _job(db, "JOB-DEAD", "SUCCEEDED")
    home = tmp_path / "home"
    runtime = ci_check.DockerRuntime(
        command=["wsl.exe", "-e", "docker"], translate_paths=False, server_version="29.0"
    )
    runner = FakeCiRunner(
        {
            "ps -a": _json_lines(
                [
                    {
                        "ID": "c-dead",
                        "Labels": f"agimaestro.context={DEAD_ID},agimaestro.job_id=JOB-DEAD",
                    }
                ]
            )
        }
    )

    document = maintenance.prune(db, home, now=NOW, config={}, runtime=runtime, runner=runner)

    block = document["categories"]["runtime_contexts"]
    assert block["count"] == 1
    assert block["items"] == [{"kind": "containers", "name": "c-dead", "deleted": True}]
    # The sweep runs the detected runtime's command, never a hardcoded `docker`.
    assert any(call[:3] == ["wsl.exe", "-e", "docker"] for call in runner.calls)
    assert all(call[:1] != ["docker"] for call in runner.calls)


def test_maintenance_prune_skips_the_sweep_without_a_runtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: None)

    document = maintenance.prune(db, tmp_path / "home", now=NOW, config={})

    block = document["categories"]["runtime_contexts"]
    assert block["count"] == 0
    assert block["skipped"] == "no container runtime is reachable"


def test_a_container_only_tool_never_falls_back_to_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_tools: Any  # noqa: F811
) -> None:
    specs = tool_runner.load_tools()
    fake = use_tools(missing_images={specs["http-probe"].image})
    # `curl` is on PATH, and the tool is still never run from it: its pinned image is the only way to run it.
    monkeypatch.setattr("shutil.which", lambda name: f"/fake/bin/{name}")
    repo = tmp_path / "repo"
    repo.mkdir()

    result = tool_runner.run_tool(specs["http-probe"], repo, project_key="svc")

    assert result.status == "NOT_AVAILABLE"
    assert result.mode is None
    assert "is not present locally" in result.reason
    assert [call for call in fake.calls if call[:1] == ["/fake/bin/curl"]] == []
    assert fake.calls_for("http-probe") == []


def test_tools_check_skips_the_probe_for_a_disabled_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    status = {
        "runtime": {"available": True, "command": ["docker"], "server_version": "27", "translate_paths": False},
        "tools": [
            {"name": "http-probe", "image": PROBE_IMAGE, "image_present": False},
            {"name": "gitleaks", "image": "ghcr.io/x/tools@sha256:1", "image_present": False},
        ],
    }
    _project(db, tmp_path / "repo", enabled=0)
    _store_context(db, _context(image_ids={"python:3.12-slim": IMAGE_ID}))

    document = maintenance.tools_check(db, now=NOW, config={}, status=status)

    # A disabled project is not audited, so its declared context never asks for the probe image.
    assert document["missing"] == ["ghcr.io/x/tools@sha256:1"]


def test_the_network_gives_the_host_no_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`--internal` alone leaves the host reachable at the gateway address (found live); gateway mode isolated closes it."""
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake)

    sandbox.start()

    created = [call for call in fake.calls if call[:2] == ["network", "create"]]
    assert len(created) == 1
    assert "--internal" in created[0]
    options = [created[0][index + 1] for index, arg in enumerate(created[0]) if arg == "-o"]
    assert "com.docker.network.bridge.gateway_mode_ipv4=isolated" in options
    assert "com.docker.network.bridge.gateway_mode_ipv6=isolated" in options


@pytest.mark.parametrize("version", ["27.5.1", "20.10.7", "", "unknown", None])
def test_a_docker_that_cannot_isolate_the_network_is_refused_before_any_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: Any
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    old = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version=version or "")
    sandbox = _sandbox(
        tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake, runtime=old
    )

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "28.0 or newer" in raised.value.reason
    assert fake.calls == []


@pytest.mark.parametrize(
    ("version", "expected"),
    [("28.0.0", True), ("29.8.0", True), ("v28.1", True), ("27.9.9", False), ("", False), (None, False), ("x", False)],
)
def test_docker_isolates_networks_reads_the_major_version(version: Any, expected: bool) -> None:
    assert sandbox_module.docker_isolates_networks(version) is expected


def test_an_empty_argument_goes_through_wsl_on_stdin() -> None:
    """`wsl.exe -e` refuses an empty argument (found live): such a call reads its arguments NUL-separated from stdin."""
    wsl = ["wsl.exe", "-e", "docker"]
    args = ["run", "-d", "redis:7-alpine", "redis-server", "--save", "", "--appendonly", "no"]

    argv, stdin_text = sandbox_module.docker_argv(wsl, args)

    assert argv[:2] == ["wsl.exe", "-e"]
    assert argv[2:4] == ["bash", "-c"]
    assert argv[4] == sandbox_module.WSL_ARGV_FROM_STDIN
    assert "" not in argv
    assert stdin_text == "".join(arg + "\0" for arg in args)
    assert stdin_text.split("\0")[:-1] == args


def test_a_call_without_an_empty_argument_or_without_wsl_stays_on_argv() -> None:
    args = ["run", "-d", "busybox:1.37", "httpd", "-f"]
    assert sandbox_module.docker_argv(["wsl.exe", "-e", "docker"], args) == (["wsl.exe", "-e", "docker", *args], None)
    with_empty = ["run", "x", ""]
    assert sandbox_module.docker_argv(["docker"], with_empty) == (["docker", *with_empty], None)


def test_the_default_runner_feeds_stdin_only_for_the_wsl_form(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[dict[str, Any]] = []

    def fake_run(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        seen.append({"argv": argv, **kwargs})
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(sandbox_module.subprocess, "run", fake_run)
    runtime = ci_check.DockerRuntime(command=["wsl.exe", "-e", "docker"], translate_paths=True, server_version="29.0")
    runner = sandbox_module.default_runner(runtime)

    runner(["run", "--rm", "x", ""], 5)
    runner(["ps", "-a"], 5)

    assert seen[0]["input"] == "run\0--rm\0x\0\0" and "stdin" not in seen[0]
    assert seen[1]["stdin"] is subprocess.DEVNULL and "input" not in seen[1]
    assert all("shell" not in call for call in seen)


# --- the review's fixes, round 3 ---------------------------------------------------------------------------------------

class _BlockingStream:
    """A ``git archive`` stdout that never answers until the child is killed."""

    def __init__(self) -> None:
        self.released = threading.Event()
        self.closed = False

    def read(self, size: int) -> bytes:
        self.released.wait(10.0)
        return b""

    def close(self) -> None:
        self.closed = True


class _BrokenStream:
    """A ``git archive`` stdout whose read fails the way a killed child's pipe does."""

    def __init__(self) -> None:
        self.closed = False

    def read(self, size: int) -> bytes:
        raise OSError("the pipe is broken")

    def close(self) -> None:
        self.closed = True


class _FakeArchiveProcess:
    """A ``git archive`` child: its stdout is scripted, and ``kill`` releases a blocked read."""

    def __init__(self, stream: Any) -> None:
        self.stdout = stream
        self.killed = False
        self.waits = 0
        self.returncode: int | None = None

    def kill(self) -> None:
        self.killed = True
        release = getattr(self.stdout, "released", None)
        if release is not None:
            release.set()

    def wait(self, timeout: float | None = None) -> int:
        self.waits += 1
        self.returncode = -9 if self.killed else 0
        return self.returncode


class _FakeSubprocess:
    """The ``subprocess`` names ``_archive_bytes`` uses, with a ``Popen`` that answers one fake child."""

    PIPE = subprocess.PIPE
    DEVNULL = subprocess.DEVNULL
    CompletedProcess = subprocess.CompletedProcess
    SubprocessError = subprocess.SubprocessError
    TimeoutExpired = subprocess.TimeoutExpired

    def __init__(self, process: Any) -> None:
        self.process = process

    def Popen(self, *args: Any, **kwargs: Any) -> Any:
        return self.process


def test_a_git_archive_that_hangs_is_killed_reaped_and_leaves_no_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    process = _FakeArchiveProcess(_BlockingStream())
    monkeypatch.setattr(snapshot_module, "subprocess", _FakeSubprocess(process))
    monkeypatch.setattr(snapshot_module, "GIT_TIMEOUT_SECONDS", 0.05)
    dest = tmp_path / "snapshot"

    with pytest.raises(snapshot_module.SnapshotError, match="timed out after 0.05 s"):
        export_snapshot(repo, commit, dest)

    # The deadline covers the read itself: the child is killed and reaped, and the destination this call created goes.
    assert process.killed is True
    assert process.waits >= 1
    assert not dest.exists()


def test_a_read_that_fails_kills_the_child_and_removes_the_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    process = _FakeArchiveProcess(_BrokenStream())
    monkeypatch.setattr(snapshot_module, "subprocess", _FakeSubprocess(process))
    dest = tmp_path / "snapshot"

    with pytest.raises(snapshot_module.SnapshotError, match="cannot be read: OSError: the pipe is broken"):
        export_snapshot(repo, commit, dest)

    assert process.killed is True
    assert process.waits >= 1
    assert not dest.exists()


def test_the_export_is_buffered_in_a_file_and_never_held_twice_in_memory(tmp_path: Path) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    dest = tmp_path / "snapshot"
    created = snapshot_module._prepare_destination(dest)

    archive = snapshot_module._archive_bytes(repo, commit, dest, created)
    try:
        # A stream, not the whole export in memory: the chunks went to a temporary file under the context directory.
        assert not isinstance(archive, (bytes, bytearray))
        files, total, skipped = snapshot_module._extract(archive, dest)
    finally:
        archive.close()

    # `git archive` applies the host's end-of-line conversion (`core.autocrlf`), so the size is the extracted file's.
    content = (dest / "app.py").read_bytes()
    assert content.replace(b"\r\n", b"\n") == b"print('hi')\n"
    assert (files, total, skipped) == (1, len(content), [])


def test_the_reapers_reason_is_the_first_stderr_line_and_is_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _runtime(monkeypatch)
    fake = _reaper_fake(
        listing_failures={
            "ps": "Error: password=hunter2 rejected\nError: cannot connect to the Docker daemon"
        }
    )

    result = reap_orphans(db, runner=fake, is_alive=lambda pid, start: True, home=tmp_path / "home")

    # The first line, like the sandbox's own reason, and redacted: the reason reaches the maintenance document and
    # the Engine log verbatim.
    assert result["skipped"] == "docker ps -a exited 1: Error: password=<REDACTED> rejected"
    assert "hunter2" not in result["skipped"]
    assert "cannot connect" not in result["skipped"]


def test_a_volume_source_that_holds_a_mount_option_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": COMPOSE, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID}
    )
    sandbox = _sandbox(tmp_path, repo, _compose_context(), commit=commit, runner=fake)
    # The name is one the sandbox built, so this is an assertion: a comma would add an option of its own.
    monkeypatch.setattr(sandbox, "_volume_name", lambda volume: f"agimaestro-ctx-x-{volume},readonly")

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "cannot be mounted" in raised.value.reason
    assert fake.runs() == []


def test_the_logs_are_bounded_per_container_not_per_stream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _git_repo(tmp_path, {"app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = _image_mode_fake()
    sandbox = _sandbox(
        tmp_path, repo, _context(image_ids={"python:3.12-slim": IMAGE_ID}), commit=commit, runner=fake
    )
    sandbox.start()
    name = sandbox.document()["containers"][0]
    fake.logs[name] = "a" * 32
    fake.log_stderrs[name] = "b" * 32
    monkeypatch.setattr(sandbox_module, "MAX_LOG_BYTES", 16)
    captured: list[list[str]] = []

    def capture(lines: list[str], *, repo_path: Path, now: Any = None) -> list[Any]:
        captured.append(list(lines))
        return []

    monkeypatch.setattr(sandbox_module, "process_log_lines", capture)

    assert sandbox.logs() == []
    # One container contributes at most MAX_LOG_BYTES, across both streams.
    assert captured == [["a" * 16]]


# A compose file whose SHA-256 still matches the pin but which the allowlist refuses: the plan is stale too.
STALE_PLAN_COMPOSE = COMPOSE.replace(
    '    image: "python:3.12-slim"\n', '    image: "python:3.12-slim"\n    build: .\n'
)


@pytest.mark.parametrize("stale", ["pins", "plan"])
def test_a_stale_declaration_leaves_no_snapshot_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stale: str
) -> None:
    compose = COMPOSE if stale == "pins" else STALE_PLAN_COMPOSE
    repo, commit = _git_repo(tmp_path, {"docker-compose.yml": compose, "app.py": "print('hi')\n"})
    _runtime(monkeypatch)
    fake = FakeDocker(
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID, PROBE_IMAGE: PROBE_ID}
    )
    context = _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(compose.encode("utf-8")).hexdigest(),
        image_ids={"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID},
    )
    if stale == "pins":
        context["compose_sha256"] = "0" * 64
    sandbox = _sandbox(tmp_path, repo, context, commit=commit, runner=fake)

    with pytest.raises(SandboxUnavailable) as raised:
        sandbox.start()

    assert "context approval stale" in raised.value.reason
    assert sandbox.context_id is not None
    # The snapshot this call exported is removed: a start() called directly leaves nothing for the reaper's sweep.
    assert not (tmp_path / "home" / "runtime-contexts" / sandbox.context_id).exists()
    assert fake.runs() == []



def test_docker_timestamps_are_taken_off_before_mining(tmp_path: Path) -> None:
    """Found live: with `docker logs --timestamps` stamps in front, a traceback split into records and mapped nothing."""
    (tmp_path / "app.py").write_text("\n" * 5 + "raise ValueError('negative amount')\n", encoding="utf-8")
    lines = [
        "2026-12-10T16:32:12.143456789Z Traceback (most recent call last):",
        '2026-12-10T16:32:12.143556789Z   File "/work/app.py", line 6, in charge',
        "2026-12-10T16:32:12.143656789Z ValueError: negative amount",
        "2026-12-10T16:32:15.000000001Z ValueError: negative amount",
    ]

    signatures = sandbox_module.mine_timestamped_lines(lines, repo_path=tmp_path)

    traced = [one for one in signatures if one.mapped_location]
    assert len(traced) == 1
    assert traced[0].mapped_location == "app.py:6"
    assert traced[0].template == "ValueError: negative amount"
    assert traced[0].first_seen_at == "2026-12-10 16:32:12"
    assert all("2026-12-10T" not in one.template for one in signatures)


def test_lines_without_a_stamp_are_still_mined(tmp_path: Path) -> None:
    signatures = sandbox_module.mine_timestamped_lines(["ERROR the cache is cold"], repo_path=tmp_path)
    assert [one.template for one in signatures] == ["ERROR the cache is cold"]
