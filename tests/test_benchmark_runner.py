"""ADR 0017 §3, part B: the measurement in the sandbox.

Hermetic: a scripted fake ``DockerRunner`` records every argv and answers from a table, a fake clock and sleep never
wait, and the snapshots are exports of throw-away local git repositories. No test starts a container, creates a
network, reaches the network or sleeps. The bounded reader's own tests run a throw-away local Python process, never
Docker.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import pytest

from agi_maestro import ci_check, cli, cli_exit, paths
from agi_maestro.benchmarks import lock, stats, store
from agi_maestro.benchmarks import runner as runner_module
from agi_maestro.cli_exit import NeedsHuman
from agi_maestro.db import connect, initialize
from agi_maestro.runtime_context.reaper import reap_orphans

IMAGE = "python:3.12-slim"
IMAGE_ID = "sha256:" + "a" * 64
PROBE_ID = "sha256:" + "c" * 64
PROBE_IMAGE = (
    "curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"
)
NOW = "2026-12-09 12:00:00"
MOMENT = datetime(2026, 12, 9, 12, 0, 0, tzinfo=timezone.utc)
METRIC = "tests/test_parser.py::test_parse_document"
COMPOSE = """\
services:
  web:
    image: "python:3.12-slim"
    command: ["python", "app.py"]
    ports:
      - "8080:80"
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


@dataclass
class Answer:
    """What one benchmark run answers: the value, its raw samples, and how the run ends."""

    value: float = 0.010
    raw: tuple[float, ...] = ()
    stdout: str = ""
    returncode: int = 0
    stderr: str = ""
    timeout: bool = False
    result_file: str | None = None


def _pytest_report(value: float, raw: tuple[float, ...]) -> dict[str, Any]:
    return {
        "benchmarks": [
            {
                "name": "test_parse_document",
                "fullname": METRIC,
                "stats": {"median": value, "data": list(raw)},
            }
        ],
        "version": "5.1.0",
    }


def _hyperfine_export(value: float, raw: tuple[float, ...]) -> dict[str, Any]:
    return {"results": [{"command": "python bench.py", "median": value, "times": list(raw)}]}


def _labels_of_row(row: dict[str, Any]) -> dict[str, str]:
    raw = row.get("Labels")
    if isinstance(raw, dict):
        return {str(key): str(value) for key, value in raw.items()}
    out: dict[str, str] = {}
    for part in str(raw or "").split(","):
        key, _, value = part.partition("=")
        if key.strip():
            out[key.strip()] = value.strip()
    return out


def _filtered(rows: list[dict[str, Any]], args: list[str]) -> list[dict[str, Any]]:
    """The rows a ``--filter label=K=V`` (or ``label=K``) listing answers: the fake honours the filter, as Docker does."""
    wanted = [part.split("=", 1)[1] for part in args if part.startswith("label=")]
    if not wanted:
        return list(rows)
    out: list[dict[str, Any]] = []
    for row in rows:
        labels = _labels_of_row(row)
        if all(_label_matches(labels, item) for item in wanted):
            out.append(row)
    return out


def _label_matches(labels: dict[str, str], wanted: str) -> bool:
    """Whether one ``label=K=V`` (or ``label=K``) filter matches a row's labels."""
    key, separator, value = wanted.partition("=")
    if not separator:
        return key in labels
    return labels.get(key) == value


def _json_lines(rows: list[dict[str, Any]]) -> str:
    return "".join(json.dumps(row) + "\n" for row in rows)


def _labels_text(call: list[str]) -> str:
    """The ``--label`` pairs of one call as Docker's comma-separated ``Labels`` string."""
    return ",".join(_labels_of(call))


def _labels_of(call: list[str]) -> list[str]:
    return [call[index + 1] for index, part in enumerate(call) if part == "--label"]


def _mounts_of(call: list[str]) -> list[str]:
    return [call[index + 1] for index, part in enumerate(call) if part == "--mount"]


def _name_of(call: list[str]) -> str:
    return call[call.index("--name") + 1] if "--name" in call else ""


def _entrypoint_of(call: list[str]) -> str:
    return call[call.index("--entrypoint") + 1] if "--entrypoint" in call else ""


def _volume_of(call: list[str]) -> str:
    """The output volume one call mounts: ``-v <vol>:/out[:ro]`` or ``--mount type=volume,src=<vol>,dst=/out``."""
    if "-v" in call:
        return call[call.index("-v") + 1].split(":")[0]
    for mount in _mounts_of(call):
        if mount.startswith("type=volume"):
            for part in mount.split(","):
                if part.startswith("src="):
                    return part[len("src="):]
    return ""


def _side_of(call: list[str]) -> str:
    """The side a benchmark container runs for: ``agimaestro-bench-<id>-<side>-<n>``."""
    return _name_of(call).split("-")[-2]


class FakeDocker:
    """A scripted Docker CLI for the measurement: records every argv and answers from a table.

    A created network, volume and container are recorded with their labels, the way Docker lists them, so a teardown
    that finds its resources by ``--filter label=...`` sees what the start created.
    """

    def __init__(
        self,
        *,
        image_ids: dict[str, str] | None = None,
        users: dict[str, str] | None = None,
        bench: Callable[[str, int], Answer] | None = None,
        probe_statuses: list[str] | None = None,
        states: Any = None,
        containers: list[dict[str, Any]] | None = None,
        volumes: list[dict[str, Any]] | None = None,
        networks: list[dict[str, Any]] | None = None,
        failures: dict[str, str] | None = None,
    ) -> None:
        self.image_ids = dict(image_ids or {})
        self.users = dict(users or {})
        self.bench = bench or (lambda side, index: Answer())
        self.probe_statuses = list(probe_statuses or ["200"])
        self.states = states
        self.containers = list(containers or [])
        self.volumes = list(volumes or [])
        self.networks = list(networks or [])
        self.failures = dict(failures or {})
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []
        self.files: dict[str, str] = {}
        self.probes = 0
        self.inspections: dict[str, int] = {}

    def __call__(self, args: list[str], timeout: float) -> Any:
        self.calls.append(list(args))
        self.timeouts.append(float(timeout))
        return self._answer(list(args))

    # --- what the tests ask ------------------------------------------------------------------------------------------

    def runs(self) -> list[list[str]]:
        return [call for call in self.calls if call[:1] == ["run"]]

    def bench_runs(self) -> list[list[str]]:
        return [call for call in self.runs() if _name_of(call).startswith("agimaestro-bench-")]

    def helper_runs(self) -> list[list[str]]:
        return [call for call in self.runs() if _entrypoint_of(call) in ("chmod", "cat")]

    def probe_runs(self) -> list[list[str]]:
        return [call for call in self.runs() if _entrypoint_of(call) == "curl"]

    # --- the answers -------------------------------------------------------------------------------------------------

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
            self.networks.append({"Name": args[-1], "Labels": _labels_text(args)})
            return _completed(args, 0, stdout="network-id\n")
        if args[:2] == ["network", "ls"]:
            return _completed(args, 0, stdout=_json_lines(_filtered(self.networks, args)))
        if args[:2] == ["network", "rm"]:
            self.networks = [row for row in self.networks if row.get("Name") != args[-1]]
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["volume", "create"]:
            self.volumes.append({"Name": args[-1], "Labels": _labels_text(args)})
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["volume", "rm"]:
            self.volumes = [row for row in self.volumes if row.get("Name") != args[-1]]
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["volume", "ls"]:
            return _completed(args, 0, stdout=_json_lines(_filtered(self.volumes, args)))
        if args[:2] == ["ps", "-a"]:
            return _completed(args, 0, stdout=_json_lines(_filtered(self.containers, args)))
        if args[:1] == ["rm"]:
            self.containers = [row for row in self.containers if row.get("ID") != args[-1]]
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:1] == ["inspect"]:
            name = args[-1]
            state = self._state(name)
            if state is None:
                return _completed(args, 1, stderr=f"Error: No such object: {name}")
            return _completed(args, 0, stdout=json.dumps(state) + "\n")
        if args[:1] == ["logs"]:
            return _completed(args, 0, stdout="")
        if args[:1] == ["run"]:
            return self._run(args)
        return _completed(args, 1, stderr=f"unexpected call: {args}")

    def _run(self, args: list[str]) -> Any:
        entrypoint = _entrypoint_of(args)
        if entrypoint == "chmod":
            return _completed(args, 0, stdout="mode of '/out' changed\n")
        if entrypoint == "cat":
            volume = _volume_of(args)
            if volume not in self.files:
                return _completed(args, 1, stderr="cat: /out/result.json: No such file or directory")
            return _completed(args, 0, stdout=self.files[volume])
        if entrypoint == "curl":
            index = min(self.probes, len(self.probe_statuses) - 1)
            status = self.probe_statuses[index]
            self.probes += 1
            if status is None:
                return _completed(args, 28, stderr="curl: (28) timed out")
            return _completed(args, 0, stdout=status)
        name = _name_of(args)
        if name:
            self.containers.append(
                {
                    "ID": f"container-{len(self.containers) + 1}",
                    "Names": name,
                    "Labels": _labels_text(args),
                }
            )
        if not name.startswith("agimaestro-bench-"):
            # A sandbox service: it starts and stays up until its own teardown.
            return _completed(args, 0, stdout="container-id\n")
        if name in self.failures:
            return _completed(args, 125, stderr=self.failures[name])
        side, index = _side_and_index(name)
        answer = self.bench(side, index)
        if answer.timeout:
            raise subprocess.TimeoutExpired(args, 1.0)
        if answer.returncode != 0:
            return _completed(args, answer.returncode, stdout=answer.stdout, stderr=answer.stderr)
        volume = _volume_of(args)
        if answer.result_file is not None:
            self.files[volume] = answer.result_file
        elif any(token.startswith("--benchmark-json=") for token in args):
            self.files[volume] = json.dumps(_pytest_report(answer.value, answer.raw))
        elif "--export-json" in args:
            self.files[volume] = json.dumps(_hyperfine_export(answer.value, answer.raw))
        return _completed(args, 0, stdout=answer.stdout)

    def _state(self, name: str) -> dict[str, Any] | None:
        index = self.inspections.get(name, 0)
        self.inspections[name] = index + 1
        if callable(self.states):
            return self.states(name, index)
        if isinstance(self.states, dict):
            return self.states.get(name)
        return {"Running": True, "Status": "running", "ExitCode": 0}


def _side_and_index(name: str) -> tuple[str, int]:
    parts = name.split("-")
    return parts[-2], int(parts[-1])


class FakeClock:
    """A monotonic clock that only moves when the measurement sleeps."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = float(start)
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(float(seconds))
        self.now += float(seconds)


def _runtime() -> ci_check.DockerRuntime:
    return ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="29.0")


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _project(
    db: Path, repo: Path | None, *, key: str = "svc", approved_hash: str | None = None
) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, enabled, "
            "repo_rubric_hash) VALUES(?, ?, ?, '', 1, ?)",
            (key, key.upper(), str(repo) if repo is not None else "", approved_hash),
        )
        conn.commit()


def _job(db: Path, job_id: str, state: str) -> None:
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO engine_jobs(job_id, kind, state) VALUES(?, 'audit', ?)", (job_id, state)
        )
        conn.commit()


def _git(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", check=True
    )
    return completed.stdout


def _two_commits(
    tmp_path: Path,
    files: dict[str, str] | None = None,
    *,
    head_files: dict[str, str] | None = None,
) -> tuple[Path, str, str]:
    """A throw-away repository with a base commit and a head commit; real ``git``, local only.

    ``files`` are written before the base commit, ``head_files`` before the head commit, so a file that only the head
    has is a file the base commit lacks.
    """
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "owner@example.invalid")
    _git(repo, "config", "user.name", "owner")
    _git(repo, "config", "commit.gpgsign", "false")
    for name, text in (files or {}).items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (repo / "bench.py").write_text("print('base')\n", encoding="utf-8")
    _git(repo, "add", "-A", "-f")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD").strip()
    for name, text in (head_files or {}).items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (repo / "bench.py").write_text("print('head')\n", encoding="utf-8")
    _git(repo, "add", "-A", "-f")
    _git(repo, "commit", "-q", "-m", "head")
    head = _git(repo, "rev-parse", "HEAD").strip()
    return repo, base, head


def _context(
    *,
    mode: str = "image",
    port: int = 8000,
    cpus: float = 4.0,
    memory_mb: int = 4096,
    image: str = IMAGE,
    image_ids: dict[str, str] | None = None,
    compose_path: str | None = None,
    compose_service: str | None = None,
    compose_sha256: str | None = None,
) -> dict[str, Any]:
    """A stored context, shaped exactly as ``store.load_context`` returns one."""
    spec: dict[str, Any] = {
        "mode": mode,
        "port": port,
        "environment": {},
        "readiness": {
            "path": "/",
            "interval_seconds": 2,
            "timeout_seconds": 5,
            "start_timeout_seconds": 120,
        },
        "caps": {"cpus": cpus, "memory_mb": memory_mb},
    }
    if mode == "image":
        spec["image"] = image
        spec["argv"] = ["python", "app.py"]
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


def _benchmark(**overrides: Any) -> dict[str, Any]:
    """One valid benchmark record, with the given keys replaced."""
    record: dict[str, Any] = {
        "name": "parse-document",
        "argv": ["python", "bench.py"],
        "parser": "pytest-benchmark",
        "metric": METRIC,
        "unit": "ms",
        "direction": "lower",
        "timeout": 120,
        "needs_app": False,
        "source": "user",
    }
    record.update(overrides)
    return record


def _fake(**kwargs: Any) -> FakeDocker:
    return FakeDocker(image_ids={IMAGE: IMAGE_ID, PROBE_IMAGE: PROBE_ID}, **kwargs)


def _measure(
    tmp_path: Path,
    db: Path,
    repo: Path,
    *,
    head_commit: str,
    base_commit: str | None,
    fake: FakeDocker,
    benchmark: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
    seed: int | None = 7,
    exclusive: bool = True,
    owner: dict[str, Any] | None = None,
    clock: FakeClock | None = None,
    bounded: Any = None,
    renew: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    fake_clock = clock or FakeClock()
    return runner_module.measure(
        db,
        project_key="svc",
        context=context or _context(image_ids={IMAGE: IMAGE_ID}),
        repo_path=repo,
        head_commit=head_commit,
        base_commit=base_commit,
        benchmark=benchmark or _benchmark(),
        owner=owner or {"job_id": "JOB-1"},
        home=tmp_path / "home",
        exclusive=exclusive,
        seed=seed,
        runner=fake,
        bounded=bounded if bounded is not None else fake,
        runtime=_runtime(),
        clock=fake_clock,
        sleep=fake_clock.sleep,
        renew=renew,
    )


def _samples(row: dict[str, Any], side: str) -> list[float]:
    return json.loads(row[f"{side}_samples_json"] or "[]")


# --- the bounded output -----------------------------------------------------------------------------------------------

def test_the_bounded_reader_stops_at_the_bound_and_kills_the_program(tmp_path: Path) -> None:
    marker = tmp_path / "finished"
    script = (
        "import sys; sys.stdout.write('x' * 1048576); sys.stdout.flush(); "
        "open(sys.argv[1], 'w', encoding='utf-8').write('done')"
    )

    with pytest.raises(runner_module.OutputTooLarge):
        runner_module.bounded_run(
            [sys.executable, "-c", script, str(marker)], timeout=60, limit=1024
        )

    # The program never reached its last line: the reader killed it at the bound.
    assert not marker.exists()


def test_the_bounded_reader_keeps_a_multi_byte_output_intact() -> None:
    text = "é" * 400
    script = "import sys; sys.stdout.buffer.write(sys.argv[1].encode('utf-8'))"

    completed = runner_module.bounded_run(
        [sys.executable, "-c", script, text], timeout=60, limit=4096
    )

    assert completed.returncode == 0
    assert completed.stdout == text
    assert "\ufffd" not in completed.stdout


def test_the_benchmark_and_the_result_file_are_read_through_the_bounded_reader(
    tmp_path: Path,
) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()
    seen: list[list[str]] = []

    def bounded(args: list[str], timeout: float) -> Any:
        seen.append(list(args))
        return fake(args, timeout)

    _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake, bounded=bounded)

    assert any(_name_of(call).startswith("agimaestro-bench-") for call in seen)
    assert any(_entrypoint_of(call) == "cat" for call in seen)
    assert any(_entrypoint_of(call) == "chmod" for call in seen)


def test_a_reader_that_passes_the_bound_is_unmeasured(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    def bounded(args: list[str], timeout: float) -> Any:
        if _name_of(args).startswith("agimaestro-bench-"):
            raise runner_module.OutputTooLarge()
        return fake(args, timeout)

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake, bounded=bounded)

    assert row["status"] == stats.UNMEASURED
    assert row["reason"] == "the benchmark's output is larger than 4 MB"


def test_an_output_over_the_bound_is_unmeasured(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    oversized = "x" * (runner_module.MAX_OUTPUT_BYTES + 1)
    fake = _fake(bench=lambda side, index: Answer(stdout=oversized))

    row = _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        benchmark=_benchmark(parser="line", metric="parse_document", unit="us"),
    )

    assert row["status"] == stats.UNMEASURED
    assert row["reason"] == "the benchmark's output is larger than 4 MB"


def test_a_result_file_over_the_bound_is_unmeasured(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    oversized = "x" * (runner_module.MAX_OUTPUT_BYTES + 1)
    fake = _fake(bench=lambda side, index: Answer(result_file=oversized))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert row["status"] == stats.UNMEASURED
    assert row["reason"] == "the result file is larger than 4 MB"


# --- the hardening of every benchmark container -----------------------------------------------------------------------

def test_every_benchmark_run_is_hardened_and_mounts_the_snapshot_read_only(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    runs = fake.bench_runs()
    assert len(runs) == 2 * (runner_module.WARMUP_RUNS + stats.PAIRS)
    for call in runs:
        assert "--cap-drop=ALL" in call
        assert call[call.index("--security-opt") + 1] == "no-new-privileges:true"
        assert "--read-only" in call
        assert call[call.index("--pids-limit") + 1] == "512"
        assert call[call.index("--log-opt") + 1] == "max-size=10m"
        assert "max-file=2" in call
        assert "--cpus" in call and "--memory" in call and "--memory-swap" in call
        assert call[call.index("--network") + 1] == "none"
        assert call[call.index("--pull") + 1] == "never"
        assert IMAGE_ID in call
        assert IMAGE not in call
        assert "-p" not in call and "--publish" not in call
        assert "--privileged" not in call
        assert "--cap-add" not in call
        assert not any("docker.sock" in part for part in call)
        assert call[call.index("--tmpfs") + 1] == runner_module.BENCH_TMPFS
        binds = [mount for mount in _mounts_of(call) if mount.startswith("type=bind")]
        assert len(binds) == 1
        assert binds[0].endswith(",readonly")
        assert "dst=/work" in binds[0]
        assert call[call.index("-w") + 1] == "/work"
        volumes = [mount for mount in _mounts_of(call) if mount.startswith("type=volume")]
        assert len(volumes) == 1 and "dst=/out" in volumes[0]
        labels = _labels_of(call)
        assert f"agimaestro.measurement={row['measurement_id']}" in labels
        assert "agimaestro.job_id=JOB-1" in labels
        assert "agimaestro.project=svc" in labels
        assert any(label.startswith("agimaestro.context=") for label in labels)


def test_the_output_volume_is_prepared_and_read_by_the_probe_image(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    helpers = fake.helper_runs()
    assert helpers
    for call in helpers:
        assert "--cap-drop=ALL" in call
        assert "--cap-add" not in call
        assert PROBE_ID in call
        assert IMAGE_ID not in call
        assert call[call.index("--network") + 1] == "none"
        assert call[call.index("--pull") + 1] == "never"
        assert [mount for mount in _mounts_of(call) if mount.startswith("type=bind")] == []
        assert not any("dst=/work" in part for part in call)
        assert str(repo) not in " ".join(call)
    chmod = [call for call in helpers if _entrypoint_of(call) == "chmod"]
    cat = [call for call in helpers if _entrypoint_of(call) == "cat"]
    assert len(chmod) == 2 * (runner_module.WARMUP_RUNS + stats.PAIRS)
    assert len(cat) == 2 * (runner_module.WARMUP_RUNS + stats.PAIRS)
    for call in chmod:
        assert call[call.index("--user") + 1] == "0"
        assert call[-2:] == ["1777", "/out"]
        assert call[call.index("-v") + 1].endswith(":/out")
    for call in cat:
        assert call[-1] == "/out/result.json"
        assert call[call.index("-v") + 1].endswith(":/out:ro")


def test_the_caps_are_divided_over_the_containers_alive_at_once(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        context=_context(image_ids={IMAGE: IMAGE_ID}, cpus=4.0, memory_mb=4096),
    )

    call = fake.bench_runs()[0]
    # One benchmark container, and nothing else: the whole cap, up to the per-container maximum.
    assert call[call.index("--cpus") + 1] == "2"
    assert call[call.index("--memory") + 1] == "2048m"
    assert call[call.index("--memory-swap") + 1] == "2048m"


def test_the_caps_count_the_benchmark_and_both_started_sandboxes(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        benchmark=_benchmark(needs_app=True),
        context=_context(image_ids={IMAGE: IMAGE_ID}, cpus=4.0, memory_mb=4096),
    )

    call = fake.bench_runs()[0]
    # n = 1 + 2 * (1 + 1) = 5: the benchmark, and each sandbox's one container and its probe.
    assert call[call.index("--cpus") + 1] == "0.8"
    assert call[call.index("--memory") + 1] == "819m"


def test_the_caps_count_only_the_sandbox_that_started(tmp_path: Path) -> None:
    repo, _base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=None,
        fake=fake,
        benchmark=_benchmark(needs_app=True),
        context=_context(image_ids={IMAGE: IMAGE_ID}, cpus=4.0, memory_mb=4096),
    )

    call = fake.bench_runs()[0]
    # n = 1 + (1 + 1) = 3: the benchmark, and the head sandbox's one container and its probe.
    assert call[call.index("--cpus") + 1] == "1.3"
    assert call[call.index("--memory") + 1] == "1365m"


# --- the export flag --------------------------------------------------------------------------------------------------

def test_the_export_flag_is_appended_for_pytest_benchmark(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    call = fake.bench_runs()[0]
    assert call[-1] == "--benchmark-json=/out/result.json"
    assert call[-2] == "bench.py"
    argv = call[call.index(IMAGE_ID) + 1:]
    assert row["argv_sha256"] == hashlib.sha256("\0".join(argv).encode("utf-8")).hexdigest()
    assert row["status"] == stats.OK


def test_the_export_flag_is_appended_for_hyperfine(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        benchmark=_benchmark(parser="hyperfine", metric="python bench.py"),
    )

    call = fake.bench_runs()[0]
    assert call[-2:] == ["--export-json", "/out/result.json"]


def test_the_line_parser_gets_no_export_flag_and_no_result_file(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(bench=lambda side, index: Answer(stdout="parse_document 10.0 us\n"))

    row = _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        benchmark=_benchmark(parser="line", metric="parse_document", unit="us"),
    )

    call = fake.bench_runs()[0]
    assert not any(token.startswith("--benchmark-json=") for token in call)
    assert "--export-json" not in call
    assert [item for item in fake.helper_runs() if _entrypoint_of(item) == "cat"] == []
    assert row["status"] == stats.OK
    assert row["head_median"] == pytest.approx(10.0)


# --- the runs and the seed --------------------------------------------------------------------------------------------

def test_two_warm_up_runs_per_side_are_discarded(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    # The warm-ups answer a value the samples must never carry.
    fake = _fake(bench=lambda side, index: Answer(value=99.0 if index <= 4 else 0.010))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    sides = [_side_of(call) for call in fake.bench_runs()]
    assert sides[:4] == ["base", "base", "head", "head"]
    assert len(sides) == 4 + 2 * stats.PAIRS
    assert _samples(row, "base") == pytest.approx([10.0] * stats.PAIRS)
    assert _samples(row, "head") == pytest.approx([10.0] * stats.PAIRS)


def test_the_pair_order_follows_the_seed_and_the_seed_is_stored(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake, seed=1234)

    assert row["seed"] == 1234
    sides = [_side_of(call) for call in fake.bench_runs()][4:]
    assert sides == [side for pair in stats.pair_order(1234) for side in pair]


def test_a_generated_seed_is_stored_and_orders_the_pairs(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake, seed=None)

    assert isinstance(row["seed"], int)
    assert 0 <= row["seed"] < 2**31
    sides = [_side_of(call) for call in fake.bench_runs()][4:]
    assert sides == [side for pair in stats.pair_order(row["seed"]) for side in pair]
    with connect(db) as conn:
        stored = store.latest_measurements(conn, "svc")[0]
    assert stored["seed"] == row["seed"]


def test_a_slower_head_is_a_regression(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(bench=lambda side, index: Answer(value=0.020 if side == "head" else 0.010))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert row["status"] == stats.REGRESSION
    assert row["severity"] == stats.HIGH
    assert row["ratio_median"] == pytest.approx(2.0)
    assert row["base_median"] == pytest.approx(10.0)
    assert row["head_median"] == pytest.approx(20.0)


def test_identical_values_flag_nothing(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(bench=lambda side, index: Answer(value=0.010))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert row["status"] == stats.OK
    assert row["severity"] is None
    assert row["reason"] is None
    assert row["ratio_median"] == pytest.approx(1.0)


def test_the_head_raw_samples_are_pooled_for_the_percentiles(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    raw = tuple(0.009 + 0.0001 * step for step in range(5))
    fake = _fake(bench=lambda side, index: Answer(value=0.010, raw=raw))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    pooled = json.loads(row["head_raw_json"])
    assert len(pooled) == stats.PAIRS * len(raw)
    assert pooled[0] == pytest.approx(9.0)


# --- the failures -----------------------------------------------------------------------------------------------------

def test_a_failing_run_is_unmeasured(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(bench=lambda side, index: Answer(returncode=1, stderr="boom"))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert row["status"] == stats.UNMEASURED
    assert "exited 1" in str(row["reason"])
    assert "boom" in str(row["reason"])
    assert row["head_median"] is None


def test_a_timeout_is_unmeasured(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(bench=lambda side, index: Answer(timeout=True))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert row["status"] == stats.UNMEASURED
    assert "timed out" in str(row["reason"])


def test_an_unparseable_result_is_unmeasured(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(bench=lambda side, index: Answer(result_file="not json"))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert row["status"] == stats.UNMEASURED
    assert "cannot be parsed" in str(row["reason"])


def test_a_missing_image_is_unmeasured_before_any_run(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = FakeDocker(image_ids={PROBE_IMAGE: PROBE_ID})

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert row["status"] == stats.UNMEASURED
    assert "not present locally" in str(row["reason"])
    assert fake.bench_runs() == []


def test_no_base_measures_the_head_only_and_checks_the_budget(tmp_path: Path) -> None:
    repo, _base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(bench=lambda side, index: Answer(value=0.010))

    row = _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=None,
        fake=fake,
        benchmark=_benchmark(budget={"stat": "median", "value": 5.0, "unit": "ms"}),
    )

    assert [_side_of(call) for call in fake.bench_runs()] == ["head"] * (
        runner_module.WARMUP_RUNS + stats.PAIRS
    )
    assert row["base_commit"] is None
    assert row["status"] == stats.BUDGET_VIOLATION
    assert row["severity"] == stats.HIGH
    assert row["scope_note"] == stats.NO_BASE_NOTE


# --- the teardown -----------------------------------------------------------------------------------------------------

def _measurement(tmp_path: Path, fake: FakeDocker) -> Any:
    """One measurement object, never run: the teardown's own tests build the resources it must find."""
    clock = FakeClock()
    return runner_module._Measurement(
        context=_context(image_ids={IMAGE: IMAGE_ID}),
        repo_path=tmp_path / "repo",
        head_commit="d" * 40,
        base_commit=None,
        declaration=runner_module._declaration(_benchmark()),
        run_argv=["python", "bench.py"],
        owner={"job_id": "JOB-1"},
        home=tmp_path / "home",
        run_id=None,
        measurement_id="m" * 32,
        seed=7,
        runner=fake,
        bounded=fake,
        runtime=_runtime(),
        clock=clock,
        sleep=clock.sleep,
    )


def test_the_teardown_lists_by_the_measurement_label_and_removes_the_directory(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    measurement = f"label=agimaestro.measurement={row['measurement_id']}"
    listings = [call for call in fake.calls if call[:2] == ["ps", "-a"]]
    assert listings and all(measurement in call for call in listings)
    volumes = [call for call in fake.calls if call[:2] == ["volume", "ls"]]
    assert volumes and all(measurement in call for call in volumes)
    assert fake.containers == []
    assert fake.volumes == []
    assert list((tmp_path / "home" / "runtime-contexts").iterdir()) == []


def test_the_teardown_removes_a_leftover_container_and_volume(tmp_path: Path) -> None:
    fake = _fake()
    measurement = _measurement(tmp_path, fake)
    labels = (
        f"agimaestro.context={measurement.context_id},"
        f"agimaestro.measurement={measurement.measurement_id}"
    )
    fake.containers.append({"ID": "leftover-container", "Labels": labels})
    fake.volumes.append({"Name": "leftover-volume", "Labels": labels})
    measurement.directory.mkdir(parents=True, exist_ok=True)

    result = measurement.teardown()

    assert result["containers"] == ["leftover-container"]
    assert result["volumes"] == ["leftover-volume"]
    assert result["directory"] is True
    assert fake.containers == []
    assert fake.volumes == []
    assert not measurement.directory.exists()


def test_the_teardown_never_touches_a_holder(tmp_path: Path) -> None:
    fake = _fake()
    measurement = _measurement(tmp_path, fake)
    holder = {
        "ID": "holder-container",
        "Labels": (
            f"agimaestro.context={measurement.context_id},"
            f"agimaestro.measurement={measurement.measurement_id},"
            "agimaestro.keep=true"
        ),
    }
    fake.containers.append(holder)

    result = measurement.teardown()

    assert result["containers"] == []
    assert fake.containers == [holder]


def test_the_teardown_runs_after_a_failed_measurement(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(bench=lambda side, index: Answer(returncode=1, stderr="boom"))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert row["status"] == stats.UNMEASURED
    assert [call for call in fake.calls if call[:2] == ["ps", "-a"]]
    assert fake.volumes == []
    assert list((tmp_path / "home" / "runtime-contexts").iterdir()) == []


def test_the_teardown_runs_after_an_unexpected_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    def explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner_module.parsers, "parse_result", explode)

    with pytest.raises(RuntimeError):
        _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    assert [call for call in fake.calls if call[:2] == ["ps", "-a"]]
    assert fake.volumes == []
    assert list((tmp_path / "home" / "runtime-contexts").iterdir()) == []


def test_the_reaper_removes_a_measurements_leftovers(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _job(db, "JOB-1", "SUCCEEDED")
    fake = _fake()

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=base, fake=fake)

    # The measurement's own teardown removed everything; put back what a crash would have left behind.
    labels = ",".join(_labels_of(fake.bench_runs()[0]))
    volume = _volume_of([call for call in fake.helper_runs() if _entrypoint_of(call) == "chmod"][0])
    fake.containers.append({"ID": "leftover-container", "Labels": labels})
    fake.volumes.append({"Name": volume, "Labels": labels})
    context_id = dict(part.split("=", 1) for part in labels.split(","))["agimaestro.context"]
    directory = paths.runtime_contexts_dir(tmp_path / "home") / context_id
    directory.mkdir(parents=True, exist_ok=True)

    result = reap_orphans(
        db,
        runner=fake,
        is_alive=lambda pid, start: True,
        runtime=_runtime(),
        home=tmp_path / "home",
    )

    assert result["removed"]["containers"] == ["leftover-container"]
    assert result["removed"]["volumes"] == [volume]
    assert str(directory) in result["removed"]["directories"]
    assert fake.containers == []
    assert fake.volumes == []
    assert not directory.exists()
    assert row["measurement_id"]


# --- needs_app --------------------------------------------------------------------------------------------------------

def test_both_sandboxes_start_and_stop_with_needs_app(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake()

    row = _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        benchmark=_benchmark(needs_app=True),
    )

    created = [call for call in fake.calls if call[:2] == ["network", "create"]]
    assert len(created) == 2
    networks = {call[-1] for call in created}
    assert len(networks) == 2
    for call in fake.bench_runs():
        assert call[call.index("--network") + 1] in networks
    # Both sandboxes are torn down: their networks and their application containers are gone.
    assert len([call for call in fake.calls if call[:2] == ["network", "rm"]]) == 2
    assert fake.networks == []
    assert row["status"] == stats.OK


def test_a_sandbox_that_cannot_start_is_unmeasured(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    fake = _fake(probe_statuses=["500"])

    row = _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        benchmark=_benchmark(needs_app=True),
    )

    assert row["status"] == stats.UNMEASURED
    assert "did not become ready" in str(row["reason"])
    assert fake.bench_runs() == []


def _compose_context() -> dict[str, Any]:
    """A stored compose context whose pin is the compose file the head commit carries."""
    return _context(
        mode="compose",
        port=80,
        compose_path="docker-compose.yml",
        compose_service="web",
        compose_sha256=hashlib.sha256(COMPOSE.encode("utf-8")).hexdigest(),
        image_ids={IMAGE: IMAGE_ID},
    )


def test_a_benchmark_that_needs_no_app_ignores_the_base_compose_file(tmp_path: Path) -> None:
    # The base commit has no compose file at all: a benchmark that never joins the application still measures.
    repo, base, head = _two_commits(tmp_path, head_files={"docker-compose.yml": COMPOSE})
    db = _db(tmp_path)
    fake = _fake()

    row = _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        context=_compose_context(),
    )

    assert row["status"] == stats.OK
    call = fake.bench_runs()[0]
    assert call[call.index("--network") + 1] == "none"
    assert IMAGE_ID in call
    assert IMAGE not in call


def test_a_benchmark_that_needs_the_app_still_checks_the_compose_file(tmp_path: Path) -> None:
    repo, base, head = _two_commits(tmp_path, head_files={"docker-compose.yml": COMPOSE})
    db = _db(tmp_path)
    fake = _fake()

    row = _measure(
        tmp_path,
        db,
        repo,
        head_commit=head,
        base_commit=base,
        fake=fake,
        benchmark=_benchmark(needs_app=True),
        context=_compose_context(),
    )

    assert row["status"] == stats.UNMEASURED
    assert "context approval stale" in str(row["reason"])
    assert fake.bench_runs() == []


# --- the project ------------------------------------------------------------------------------------------------------

def _owner_config(**overrides: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "name": "parse-document",
        "project": "svc",
        "argv": ["python", "bench.py"],
        "parser": "pytest-benchmark",
        "metric": METRIC,
        "unit": "ms",
        "budget": {"stat": "median", "value": 100.0, "unit": "ms"},
    }
    entry.update(overrides)
    return {"benchmarks": [entry]}


def _measure_project(
    tmp_path: Path,
    db: Path,
    *,
    fake: FakeDocker,
    config: dict[str, Any] | None = None,
    job_id: str | None = None,
    owner: dict[str, Any] | None = None,
    names: list[str] | None = None,
    default_branch: str | None = None,
    git: Callable[..., str] | None = None,
    bounded: Any = None,
) -> dict[str, Any]:
    clock = FakeClock()
    return runner_module.measure_project(
        db,
        project_key="svc",
        names=names,
        owner=owner or {"pid": 4321, "process_start": 1},
        home=tmp_path / "home",
        job_id=job_id,
        default_branch=default_branch,
        config=config if config is not None else _owner_config(),
        runner=fake,
        bounded=bounded if bounded is not None else fake,
        runtime=_runtime(),
        clock=clock,
        sleep=clock.sleep,
        now_fn=lambda: MOMENT,
        git=git,
    )


def test_a_missing_context_measures_nothing(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    fake = _fake()

    document = _measure_project(tmp_path, db, fake=fake)

    assert document["benchmarks"][0]["status"] == stats.UNMEASURED
    assert "no runtime context" in str(document["benchmarks"][0]["reason"])
    assert fake.calls == []


def test_a_stale_context_measures_nothing(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path, {"docker-compose.yml": COMPOSE})
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(
        db,
        _context(
            mode="compose",
            port=80,
            compose_path="docker-compose.yml",
            compose_service="web",
            compose_sha256="0" * 64,
            image_ids={IMAGE: IMAGE_ID},
        ),
    )
    fake = _fake()

    document = _measure_project(tmp_path, db, fake=fake)

    assert document["benchmarks"][0]["status"] == stats.UNMEASURED
    assert "context approval stale" in str(document["benchmarks"][0]["reason"])
    assert fake.calls == []


def test_a_measurement_is_stored_and_reported(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    fake = _fake()

    document = _measure_project(tmp_path, db, fake=fake)

    assert document["project"] == "svc"
    assert document["head"]
    assert document["exclusive"] is True
    entry = document["benchmarks"][0]
    assert entry["name"] == "parse-document"
    assert entry["status"] == stats.OK
    assert entry["measurement_id"]
    with connect(db) as conn:
        rows = store.latest_measurements(conn, "svc")
    assert len(rows) == 1
    assert rows[0]["measurement_id"] == entry["measurement_id"]
    assert rows[0]["exclusive"] is True
    assert rows[0]["seed"] is not None


# --- the measurement's lease heartbeat (ADR 0017 §3) ------------------------------------------------------------------

def test_the_heartbeat_renews_the_lease_while_the_measurement_runs() -> None:
    """A measurement is 16 to 18 container runs: a lease nobody renews expires under it, so it renews itself."""
    calls: list[int] = []

    def renew() -> bool:
        calls.append(1)
        return True

    heartbeat = runner_module._LeaseHeartbeat(renew, interval=0.01)
    heartbeat.start()
    try:
        deadline = time.monotonic() + 10
        while heartbeat.beats < 3 and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        heartbeat.stop()

    assert heartbeat.beats >= 3 and heartbeat.lost is False
    assert len(calls) >= 3
    assert heartbeat._thread is None  # stopped, and the thread is a daemon, so it never keeps the process alive


def test_the_heartbeat_stops_when_the_lock_is_gone() -> None:
    """A renewal that fails means the host is no longer held: the heartbeat stops and says so, and never raises."""
    def renew() -> bool:
        return False

    heartbeat = runner_module._LeaseHeartbeat(renew, interval=0.01)
    heartbeat.start()
    try:
        deadline = time.monotonic() + 10
        while not heartbeat.lost and time.monotonic() < deadline:
            time.sleep(0.01)
    finally:
        heartbeat.stop()

    assert heartbeat.lost is True and heartbeat.beats == 0
    assert heartbeat.beat() is False  # a lost lock is never renewed again


def test_a_renewal_that_raises_never_crashes_the_measurement() -> None:
    """A database that cannot be written is a lost lock, not an exception in the middle of a benchmark."""
    def renew() -> bool:
        raise RuntimeError("the database is gone")

    heartbeat = runner_module._LeaseHeartbeat(renew, interval=0.01)

    assert heartbeat.beat() is False and heartbeat.lost is True


def test_a_measurement_renews_its_lease_and_records_itself_exclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`measure` renews while the runs go on, and the row keeps `exclusive = 1` while the lease holds."""
    started: list[Any] = []

    class _Spy:
        lost = False

        def __init__(self, renew: Any, **kwargs: Any) -> None:
            self.renew = renew
            started.append(self)

        def start(self) -> None:
            self.renew()

        def stop(self) -> None:
            pass

    monkeypatch.setattr(runner_module, "_LeaseHeartbeat", _Spy)
    repo, _base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    renewed: list[int] = []

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=head, fake=_fake(),
                   renew=lambda: (renewed.append(1), True)[1])

    assert renewed == [1] and len(started) == 1
    assert bool(row["exclusive"]) is True  # the stored row reads 1


def test_a_measurement_that_lost_its_lease_is_recorded_as_not_exclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock was taken away mid-measurement: the numbers were taken under another job's load (ADR 0017 §3)."""
    class _Spy:
        lost = True

        def __init__(self, renew: Any, **kwargs: Any) -> None:
            self.renew = renew

        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

    monkeypatch.setattr(runner_module, "_LeaseHeartbeat", _Spy)
    repo, _base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=head, fake=_fake(),
                   renew=lambda: False)

    assert row["exclusive"] in (False, 0)
    with connect(db) as conn:
        assert store.latest_measurements(conn, "svc")[0]["exclusive"] is False


def test_a_measurement_without_a_renewer_starts_no_heartbeat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The terminal's own measurement passes no renewal when it holds no lock: nothing to keep alive."""
    started: list[Any] = []

    class _Spy:
        lost = False

        def __init__(self, renew: Any, **kwargs: Any) -> None:
            started.append(self)

        def start(self) -> None:
            raise AssertionError("a measurement with no renewer started a heartbeat")

        def stop(self) -> None:
            pass

    monkeypatch.setattr(runner_module, "_LeaseHeartbeat", _Spy)
    repo, _base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))

    row = _measure(tmp_path, db, repo, head_commit=head, base_commit=head, fake=_fake(), exclusive=False)

    assert started == [] and row["exclusive"] in (False, 0)


def test_an_unknown_benchmark_name_is_refused(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    fake = _fake()

    with pytest.raises(store.BenchmarksError):
        _measure_project(tmp_path, db, fake=fake, names=["nope"])

    assert fake.calls == []


def _line_entry(name: str, metric: str, **overrides: Any) -> dict[str, Any]:
    """One owner benchmark read from a ``<metric> <value> <unit>`` line, with a budget the fake's value meets."""
    entry: dict[str, Any] = {
        "name": name,
        "project": "svc",
        "argv": ["python", "bench.py"],
        "parser": "line",
        "metric": metric,
        "unit": "ms",
        "budget": {"stat": "median", "value": 100.0, "unit": "ms"},
    }
    entry.update(overrides)
    return entry


def _two_benchmarks_config() -> dict[str, Any]:
    """Two owner benchmarks, declared out of alphabetical order."""
    return {"benchmarks": [_line_entry("zulu", "zulu_metric"), _line_entry("alpha", "alpha_metric")]}


def _line_stdout() -> str:
    """One output that answers every ``line`` benchmark of the order test."""
    return "zulu_metric 10.0 ms\nalpha_metric 10.0 ms\nrepo_metric 10.0 ms\n"


def test_name_selects_a_subset_of_the_benchmarks(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    fake = _fake(bench=lambda side, index: Answer(stdout=_line_stdout()))

    document = _measure_project(
        tmp_path, db, fake=fake, config=_two_benchmarks_config(), names=["alpha"]
    )

    assert [entry["name"] for entry in document["benchmarks"]] == ["alpha"]
    assert document["benchmarks"][0]["status"] == stats.OK
    # One benchmark only: the head's 2 warm-ups and 7 runs, and nothing for the other one.
    assert len(fake.bench_runs()) == runner_module.WARMUP_RUNS + stats.PAIRS


def test_the_benchmarks_are_measured_in_declaration_order(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(
        tmp_path,
        {
            ".agimaestro.toml": (
                '[[benchmarks]]\nname = "repo-one"\nargv = ["python", "bench.py"]\n'
                'parser = "line"\nmetric = "repo_metric"\nunit = "ms"\n'
                'budget = { stat = "median", value = 100.0, unit = "ms" }\n'
            )
        },
    )
    digest = hashlib.sha256((repo / ".agimaestro.toml").read_bytes()).hexdigest()
    db = _db(tmp_path)
    _project(db, repo, approved_hash=digest)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    fake = _fake(bench=lambda side, index: Answer(stdout=_line_stdout()))

    document = _measure_project(tmp_path, db, fake=fake, config=_two_benchmarks_config())

    # The owner's entries in their order, then the repository's: never alphabetical.
    assert [entry["name"] for entry in document["benchmarks"]] == ["zulu", "alpha", "repo-one"]
    assert all(entry["status"] == stats.OK for entry in document["benchmarks"])


def test_a_repository_without_a_default_branch_measures_the_head_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _base, head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    monkeypatch.setattr(runner_module.audit_scope, "default_branch", lambda path: None)
    fake = _fake()

    document = _measure_project(tmp_path, db, fake=fake)

    assert document["head"] == head
    assert document["base"] is None
    assert document["base_reason"] == "the repository has no default branch"
    assert document["benchmarks"][0]["status"] == stats.OK


def test_a_repository_without_a_commit_measures_nothing(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    fake = _fake()

    document = _measure_project(
        tmp_path, db, fake=fake, default_branch="main", git=lambda *args, **kwargs: ""
    )

    assert document["head"] is None
    assert document["benchmarks"][0]["status"] == stats.UNMEASURED
    assert document["benchmarks"][0]["reason"] == "the repository has no commit"
    assert fake.calls == []


# --- the lock ---------------------------------------------------------------------------------------------------------

def test_a_job_that_cannot_take_the_lock_is_parked(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    _job(db, "JOB-OTHER", "RUNNING")
    assert lock.try_acquire(db, job_id="JOB-OTHER", now=NOW)
    fake = _fake()

    document = _measure_project(
        tmp_path, db, fake=fake, job_id="JOB-1", owner={"job_id": "JOB-1"}
    )

    assert document["status"] == "parked"
    assert document["reason"] == lock.LOCK_WAIT_REASON
    assert fake.calls == []


def test_a_foreground_run_without_the_lock_records_not_exclusive(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    _job(db, "JOB-OTHER", "RUNNING")
    assert lock.try_acquire(db, job_id="JOB-OTHER", now=NOW)
    fake = _fake()

    document = _measure_project(tmp_path, db, fake=fake)

    assert document["exclusive"] is False
    assert document["benchmarks"][0]["status"] == stats.OK
    with connect(db) as conn:
        rows = store.latest_measurements(conn, "svc")
    assert rows[0]["exclusive"] is False


def test_the_lock_is_released_after_the_measurement(tmp_path: Path) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    fake = _fake()

    _measure_project(tmp_path, db, fake=fake, job_id="JOB-1", owner={"job_id": "JOB-1"})

    assert lock.holder(db) is None


def test_the_lock_is_released_after_an_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _db(tmp_path)
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    fake = _fake()

    def explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner_module, "measure", explode)

    with pytest.raises(RuntimeError):
        _measure_project(tmp_path, db, fake=fake, job_id="JOB-1", owner={"job_id": "JOB-1"})

    assert lock.holder(db) is None


# --- `bench run` ------------------------------------------------------------------------------------------------------

def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "home")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _tty(monkeypatch: pytest.MonkeyPatch, *, typed: str | None = None) -> None:
    """A simulated interactive terminal, answering the typed confirmation with ``typed``."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    if typed is not None:
        monkeypatch.setattr("builtins.input", lambda prompt="": typed)


def _no_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)


def _bench_run_fixture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A registered project with a stored context and one owner benchmark, ready for `bench run`."""
    repo, _base, _head = _two_commits(tmp_path)
    db = _cli(tmp_path, monkeypatch, ["bench", "run", "--project", "svc"])
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    config = _owner_config()
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: config)
    return db


def test_bench_run_refuses_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bench_run_fixture(tmp_path, monkeypatch)
    _no_tty(monkeypatch)
    monkeypatch.setattr(
        ci_check, "docker_runtime", lambda **kwargs: pytest.fail("no Docker may be asked")
    )
    monkeypatch.setattr(
        runner_module, "measure_project", lambda *args, **kwargs: pytest.fail("nothing may be measured")
    )

    with pytest.raises(NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3


def test_bench_run_refuses_under_the_advisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _bench_run_fixture(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="bench run svc")
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(
        ci_check, "docker_runtime", lambda **kwargs: pytest.fail("no Docker may be asked")
    )
    monkeypatch.setattr(
        runner_module, "measure_project", lambda *args, **kwargs: pytest.fail("nothing may be measured")
    )

    with pytest.raises(NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3


def test_bench_run_with_a_wrong_confirmation_runs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _bench_run_fixture(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="bench run other")
    monkeypatch.setattr(
        runner_module, "measure_project", lambda *args, **kwargs: pytest.fail("nothing may be measured")
    )

    with pytest.raises(NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3


def test_bench_run_prints_the_plan_and_the_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _bench_run_fixture(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="wrong")
    monkeypatch.setattr(
        runner_module, "measure_project", lambda *args, **kwargs: pytest.fail("nothing may be measured")
    )

    with pytest.raises(NeedsHuman):
        cli.main()

    captured = capsys.readouterr()
    assert "Image: python:3.12-slim (sha256:" in captured.out
    assert "--benchmark-json=/out/result.json" in captured.out
    assert "needs_app=False" in captured.out
    assert cli.BENCH_RUN_SENTENCE in captured.out


def test_bench_run_json_prints_one_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _cli(tmp_path, monkeypatch, ["bench", "run", "--project", "svc", "--json"])
    _project(db, repo)
    _store_context(db, _context(image_ids={IMAGE: IMAGE_ID}))
    config = _owner_config()
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: config)
    _tty(monkeypatch, typed="bench run svc")
    fake = _fake()
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: _runtime())
    monkeypatch.setattr(runner_module, "default_runner", lambda runtime: fake)
    monkeypatch.setattr(runner_module, "bounded_runner", lambda runtime: fake)

    cli.main()

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["project"] == "svc"
    assert payload["benchmarks"][0]["status"] == stats.OK
    assert payload["benchmarks"][0]["measurement_id"]
    assert "Project: svc" in captured.err
    assert cli.BENCH_RUN_SENTENCE in captured.err
    assert fake.bench_runs()


def test_bench_run_refuses_without_a_runtime_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _base, _head = _two_commits(tmp_path)
    db = _cli(tmp_path, monkeypatch, ["bench", "run", "--project", "svc"])
    _project(db, repo)
    config = _owner_config()
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: config)
    _tty(monkeypatch, typed="bench run svc")
    monkeypatch.setattr(
        runner_module, "measure_project", lambda *args, **kwargs: pytest.fail("nothing may be measured")
    )

    with pytest.raises(cli_exit.Usage) as raised:
        cli.main()

    # Exit 2, before anything runs: the documented refusal of a project with no runtime context.
    assert raised.value.code == 2
    assert "no runtime context" in str(raised.value)
