"""ADR 0017 §3: the benchmark and UI-flow declarations, the parsers, the base, the storage and the read surfaces.

Hermetic: temp directories, a throw-away database, a throw-away git repository for the base selection, and no Docker.
Nothing here starts a container, downloads anything or reaches the network.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import benchmarks, cli, paths
from agi_maestro.benchmarks import base as base_module
from agi_maestro.benchmarks import declarations, parsers, stats, store
from agi_maestro.benchmarks.declarations import (
    SANDBOX_SENTENCE,
    BenchmarkDeclarationError,
    load_repository_benchmarks,
    load_user_benchmarks,
    parse_benchmarks,
    resolve_benchmarks,
    resolve_benchmarks_ordered,
)
from agi_maestro.benchmarks.parsers import BenchmarkParseError, parse_result
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version
from agi_maestro.engine import api
from agi_maestro.mcp_server import TOOL_DEFINITIONS, AuditorMCPDispatcher, validate_strict_schema
from agi_maestro.rubrics import REPOSITORY_SOURCE, USER_SOURCE

# A repository file with one benchmark and one flow, and nothing else: the approval must accept it.
BENCHMARKS_ONLY = """\
[[benchmarks]]
name = "parse-document"
argv = ["python", "bench.py", "--case", "parse"]
parser = "pytest-benchmark"
metric = "tests/test_parser.py::test_parse_document"
unit = "ms"
direction = "lower"
timeout = 120

[[ui_flows]]
name = "sign-in"
start = "/login"
steps = [
    { fill = { selector = "#user", value = "owner" } },
    { press = { selector = "#user", key = "Enter" } },
    { expect_status = 200 },
]
timeout = 30
"""

# A repository file with one benchmark, for the override and the approval-state tests.
REPOSITORY_BENCHMARK = """\
[[benchmarks]]
name = "repo-bench"
argv = ["python", "bench.py"]
parser = "line"
metric = "parse_document"
unit = "us"
"""

PYTEST_BENCHMARK_REPORT = {
    "machine_info": {
        "node": "runner",
        "processor": "x86_64",
        "python_implementation": "CPython",
        "python_version": "3.12.4",
    },
    "commit_info": {"id": "0" * 40, "branch": "main"},
    "benchmarks": [
        {
            "group": None,
            "name": "test_parse_document",
            "fullname": "tests/test_parser.py::test_parse_document",
            "params": None,
            "param": None,
            "extra_info": {},
            "options": {"disable_gc": False, "timer": "perf_counter", "min_rounds": 5, "max_time": 1.0},
            "stats": {
                "min": 0.000102,
                "max": 0.000131,
                "mean": 0.000114,
                "stddev": 0.000009,
                "rounds": 5,
                "median": 0.000115,
                "iqr": 0.000011,
                "q1": 0.000108,
                "q3": 0.000119,
                "data": [0.000102, 0.000108, 0.000115, 0.000119, 0.000131],
            },
        },
        {
            "group": None,
            "name": "test_serialize",
            "fullname": "tests/test_parser.py::test_serialize",
            "stats": {"median": 0.000250, "data": [0.000240, 0.000250, 0.000260]},
        },
    ],
    "version": "5.1.0",
}

HYPERFINE_EXPORT = {
    "results": [
        {
            "command": "python bench.py --fast",
            "mean": 0.0521,
            "stddev": 0.0012,
            "median": 0.0518,
            "user": 0.0410,
            "system": 0.0090,
            "min": 0.0501,
            "max": 0.0552,
            "times": [0.0501, 0.0518, 0.0552],
        },
        {
            "command": "python bench.py --slow",
            "median": 0.1200,
            "times": [0.1180, 0.1200, 0.1220],
        },
    ],
    "parameters": {"warmup": 2, "runs": 3},
}


# --- helpers ---------------------------------------------------------------------------------------------------------

def _db(tmp_path: Path) -> Path:
    """A throw-away database with the current schema."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _repo(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    """A throw-away repository with the given files."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    for name, text in (files or {}).items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    return repo


def _project(db: Path, repo: Path | None, *, key: str = "svc") -> None:
    """Register one project."""
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, enabled) "
            "VALUES(?, ?, ?, '', 1)",
            (key, key.upper(), str(repo) if repo is not None else ""),
        )
        conn.commit()


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _tty(monkeypatch: pytest.MonkeyPatch, *, typed: str | None = None) -> None:
    """A simulated interactive terminal, answering the typed confirmation with ``typed``."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    if typed is not None:
        monkeypatch.setattr("builtins.input", lambda: typed)


def _no_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)


def _config(monkeypatch: pytest.MonkeyPatch, config: dict[str, Any]) -> None:
    """The owner's ``config.toml`` as ``paths.load_config`` would return it (never a real file)."""
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: config)


def _digest(repo: Path) -> str:
    return hashlib.sha256((repo / ".agimaestro.toml").read_bytes()).hexdigest()


def _document(text: str, *, source: str = REPOSITORY_SOURCE) -> declarations.BenchmarkSource:
    """One TOML document parsed as a benchmark source, as the loader does it."""
    return parse_benchmarks(tomllib.loads(text), source=source)


def _benchmark(**overrides: Any) -> dict[str, Any]:
    """One valid benchmark entry, with the given keys replaced."""
    entry: dict[str, Any] = {
        "name": "parse-document",
        "argv": ["python", "bench.py"],
        "parser": "line",
        "metric": "parse_document",
        "unit": "us",
    }
    entry.update(overrides)
    return entry


def _flow(**overrides: Any) -> dict[str, Any]:
    """One valid UI flow entry, with the given keys replaced."""
    entry: dict[str, Any] = {
        "name": "sign-in",
        "start": "/login",
        "steps": [{"goto": "/login"}],
    }
    entry.update(overrides)
    return entry


def _refused_reason(entry: dict[str, Any], *, source: str = REPOSITORY_SOURCE) -> str:
    """The reason one entry is refused, or an empty string when it is accepted."""
    document = {"benchmarks": [entry]} if "start" not in entry else {"ui_flows": [entry]}
    parsed = parse_benchmarks(document, source=source)
    assert parsed.refused, f"{entry!r} was accepted"
    return str(parsed.refused[0]["reason"])


class _FakeDispatcher:
    """The API's dispatcher: the benchmarks endpoint reads the database itself, so nothing is asked of it."""

    jsonl_path = None

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return {}


def _request(server: api.EngineApi, method: str, path: str, token: str) -> tuple[int, Any]:
    """One request with `http.client`, against the listener on its own port."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        headers = {"Host": f"127.0.0.1:{server.port}", "Authorization": f"Bearer {token}"}
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        return response.status, json.loads(raw.decode("utf-8")) if raw else None
    finally:
        connection.close()


def _without_the_clock(document: dict[str, Any]) -> dict[str, Any]:
    """The document without the field that names the instant it was built at."""
    trimmed = json.loads(json.dumps(document))
    trimmed.pop("generated_at", None)
    return trimmed


def _git(repo: Path, *args: str) -> str:
    """Run one git command in a throw-away repository and return its stdout."""
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=120
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def _git_repo(tmp_path: Path) -> Path:
    """A real temporary git repository with one commit on ``main``."""
    repo = tmp_path / "gitrepo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "owner@example.invalid")
    _git(repo, "config", "user.name", "owner")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    _git(repo, "commit", "-m", "one")
    return repo


def _commit(repo: Path, name: str, text: str) -> str:
    """One more commit, and its id."""
    (repo / name).write_text(text, encoding="utf-8")
    _git(repo, "add", name)
    _git(repo, "commit", "-m", name)
    return _git(repo, "rev-parse", "HEAD")


# --- the declarations: what is accepted ------------------------------------------------------------------------------

def test_a_valid_benchmark_and_flow_are_accepted() -> None:
    parsed = _document(BENCHMARKS_ONLY)

    assert parsed.error is None
    assert parsed.refused == []
    benchmark = parsed.benchmarks[0]
    assert benchmark.name == "parse-document"
    assert benchmark.argv == ("python", "bench.py", "--case", "parse")
    assert benchmark.parser == "pytest-benchmark"
    assert benchmark.unit == "ms"
    assert benchmark.direction == "lower"
    assert benchmark.timeout == 120
    assert benchmark.needs_app is False
    assert benchmark.source == REPOSITORY_SOURCE
    flow = parsed.ui_flows[0]
    assert flow.start == "/login"
    assert flow.timeout == 30
    assert flow.steps[0] == {"fill": {"selector": "#user", "value": "owner"}}
    assert flow.steps[1] == {"press": {"selector": "#user", "key": "Enter"}}
    assert flow.steps[2] == {"expect_status": 200}


def test_the_defaults_are_the_ones_the_adr_names() -> None:
    parsed = _document('[[benchmarks]]\nname = "b"\nargv = ["python", "b.py"]\nparser = "line"\n'
                       'metric = "m"\nunit = "ms"\n')

    benchmark = parsed.benchmarks[0]
    assert benchmark.direction == "lower"
    assert benchmark.timeout == declarations.DEFAULT_TIMEOUT_SECONDS == 300
    assert benchmark.needs_app is False
    assert benchmark.budget is None


def test_a_budget_is_parsed_with_its_stat_and_unit() -> None:
    parsed = _document(
        '[[benchmarks]]\nname = "b"\nargv = ["python", "b.py"]\nparser = "pytest-benchmark"\nmetric = "m"\n'
        'unit = "ms"\nbudget = { stat = "p95", value = 12.5, unit = "us" }\n'
    )

    budget = parsed.benchmarks[0].budget
    assert budget is not None
    assert budget.stat == "p95"
    assert budget.value == pytest.approx(12.5)
    assert budget.unit == "us"
    assert parsed.benchmarks[0].as_record()["budget"] == {"stat": "p95", "value": 12.5, "unit": "us"}


# --- the declarations: every refused benchmark key and value ---------------------------------------------------------

@pytest.mark.parametrize(
    "entry, fragment",
    [
        (_benchmark(severity="HIGH"), "not allowed"),
        (_benchmark(name=""), "is empty"),
        (_benchmark(name="has space"), "must be 1-64 characters"),
        (_benchmark(name="x" * 65), "at most 64"),
        (_benchmark(name="tab\there"), "control character"),
        (_benchmark(argv=[]), "non-empty array"),
        (_benchmark(argv="python bench.py"), "non-empty array"),
        (_benchmark(argv=["python", 3]), "must be strings"),
        (_benchmark(argv=["bash", "-c", "python bench.py"]), "shell"),
        (_benchmark(argv=["python", "bench.py", "--token=abc"]), "credential"),
        (
            _benchmark(
                parser="pytest-benchmark",
                argv=["python", "bench.py", "--benchmark-json", "out.json"],
            ),
            "adds it itself",
        ),
        (_benchmark(parser="jmh"), "parser"),
        (_benchmark(metric="has space"), "metric"),
        (_benchmark(metric="x" * 129), "metric"),
        (_benchmark(unit="furlongs"), "unit"),
        (_benchmark(direction="sideways"), "direction"),
        (_benchmark(budget="cheap"), "inline table"),
        (_benchmark(budget={"value": 1.0, "unit": "ms", "stat": "max"}), "budget.stat"),
        (_benchmark(budget={"value": 0.0, "unit": "ms"}), "positive finite"),
        (_benchmark(budget={"value": -1.0, "unit": "ms"}), "positive finite"),
        (_benchmark(budget={"value": "1", "unit": "ms"}), "must be a number"),
        (_benchmark(budget={"value": 1.0}), "budget.unit"),
        (_benchmark(budget={"value": 1.0, "unit": "ms", "note": "x"}), "not allowed"),
        (_benchmark(budget={"value": 1.0, "unit": "count"}), "same kind"),
        (_benchmark(timeout=0), "timeout"),
        (_benchmark(timeout=1801), "timeout"),
        (_benchmark(timeout="300"), "integer"),
        (_benchmark(timeout=True), "integer"),
        (_benchmark(needs_app="yes"), "true or false"),
        (_benchmark(project="svc"), "refused in the repository file"),
    ],
)
def test_every_refused_benchmark_value_names_its_reason(entry: dict[str, Any], fragment: str) -> None:
    assert fragment in _refused_reason(entry)


def test_a_line_parser_refuses_a_percentile_budget_a_median_is_fine() -> None:
    """The line parser reports one number: a p95 budget could never be evaluated, so it is refused, not ignored."""
    p95 = _benchmark(parser="line", budget={"stat": "p95", "value": 2.0, "unit": "us"})
    parsed = parse_benchmarks({"benchmarks": [p95]}, source=REPOSITORY_SOURCE)

    assert parsed.benchmarks == []
    assert "raw samples" in str(parsed.refused[0]["reason"])
    assert "stat 'median'" in str(parsed.refused[0]["reason"])

    median = _benchmark(parser="line", budget={"stat": "median", "value": 2.0, "unit": "us"})
    parsed = parse_benchmarks({"benchmarks": [median]}, source=REPOSITORY_SOURCE)
    assert parsed.refused == [] and parsed.benchmarks[0].budget.stat == "median"


def test_a_duplicate_benchmark_name_is_refused() -> None:
    parsed = parse_benchmarks(
        {"benchmarks": [_benchmark(), _benchmark()]}, source=REPOSITORY_SOURCE
    )

    assert len(parsed.benchmarks) == 1
    assert "used twice" in str(parsed.refused[0]["reason"])


def test_an_owner_benchmark_needs_its_project() -> None:
    parsed = parse_benchmarks({"benchmarks": [_benchmark()]}, source=USER_SOURCE)

    assert parsed.benchmarks == []
    assert "'project'" in str(parsed.refused[0]["reason"])


def test_an_owner_benchmark_with_a_project_is_accepted() -> None:
    parsed = parse_benchmarks(
        {"benchmarks": [_benchmark(project="svc")]}, source=USER_SOURCE
    )

    assert parsed.refused == []
    assert parsed.benchmarks[0].project == "svc"
    assert parsed.benchmarks[0].as_record()["project"] == "svc"


def test_a_hyperfine_argv_may_not_carry_the_export_flag() -> None:
    entry = _benchmark(
        parser="hyperfine", argv=["hyperfine", "--export-json=out.json", "python bench.py"]
    )

    assert "adds it itself" in _refused_reason(entry)


def test_a_line_argv_may_carry_any_flag() -> None:
    parsed = parse_benchmarks(
        {"benchmarks": [_benchmark(argv=["python", "bench.py", "--benchmark-json", "out.json"])]},
        source=REPOSITORY_SOURCE,
    )

    assert parsed.refused == []


# --- the declarations: every refused UI-flow key and value -----------------------------------------------------------

@pytest.mark.parametrize(
    "entry, fragment",
    [
        (_flow(selector="#x"), "not allowed"),
        (_flow(name=""), "is empty"),
        (_flow(name="has space"), "must be 1-64 characters"),
        (_flow(start="login"), "must start with '/'"),
        (_flow(start="//evil.example/login"), "must not start with '//'"),
        (_flow(start="https://evil.example/login"), "must start with '/'"),
        (_flow(start="/log in"), "whitespace"),
        (_flow(start="/" + "x" * 512), "at most 512"),
        (_flow(steps=[]), "non-empty array"),
        (_flow(steps="goto /login"), "non-empty array"),
        (_flow(steps=[{"goto": "/a"}] * 21), "at most 20"),
        (_flow(steps=[{"goto": "/a", "click": "#b"}]), "exactly one"),
        (_flow(steps=[{}]), "exactly one"),
        (_flow(steps=[{"hover": "#b"}]), "not allowed"),
        (_flow(steps=[{"goto": "https://evil.example/a"}]), "must start with '/'"),
        (_flow(steps=[{"click": "#" + "x" * 256}]), "at most 256"),
        (_flow(steps=[{"click": "#a\n#b"}]), "control character"),
        (_flow(steps=[{"fill": "#a"}]), "inline table"),
        (_flow(steps=[{"fill": {"selector": "#a"}}]), "must be a string"),
        (_flow(steps=[{"fill": {"selector": "#a", "value": "x", "extra": 1}}]), "not allowed"),
        (_flow(steps=[{"fill": {"selector": "#a", "value": "password=hunter2"}}]), "credential"),
        (_flow(steps=[{"press": "#a"}]), "inline table"),
        (_flow(steps=[{"press": {"selector": "#a"}}]), "'key'"),
        (_flow(steps=[{"press": {"selector": "#a", "key": "Enter", "extra": 1}}]), "not allowed"),
        (_flow(steps=[{"expect_status": 99}]), "100..599"),
        (_flow(steps=[{"expect_status": 600}]), "100..599"),
        (_flow(steps=[{"expect_status": "200"}]), "100..599"),
        (_flow(steps=[{"expect_status": True}]), "100..599"),
        (_flow(timeout=0), "timeout"),
        (_flow(timeout=301), "timeout"),
        (_flow(project="svc"), "refused in the repository file"),
    ],
)
def test_every_refused_flow_value_names_its_reason(entry: dict[str, Any], fragment: str) -> None:
    assert fragment in _refused_reason(entry)


def test_a_duplicate_flow_name_is_refused() -> None:
    parsed = parse_benchmarks({"ui_flows": [_flow(), _flow()]}, source=REPOSITORY_SOURCE)

    assert len(parsed.ui_flows) == 1
    assert "used twice" in str(parsed.refused[0]["reason"])


@pytest.mark.parametrize("path", ["/a//b", "/a/../b//", "/login//"])
def test_a_flow_path_refuses_a_double_slash_anywhere(path: str) -> None:
    assert "must not hold '//'" in _refused_reason(_flow(start=path))
    assert "must not hold '//'" in _refused_reason(_flow(steps=[{"goto": path}]))


def test_an_owner_flow_needs_its_project() -> None:
    parsed = parse_benchmarks({"ui_flows": [_flow()]}, source=USER_SOURCE)

    assert parsed.ui_flows == []
    assert "'project'" in str(parsed.refused[0]["reason"])


def test_a_fill_value_that_is_not_a_credential_is_kept_unchanged() -> None:
    parsed = parse_benchmarks(
        {"ui_flows": [_flow(steps=[{"fill": {"selector": "#user", "value": "owner"}}])]},
        source=REPOSITORY_SOURCE,
    )

    assert parsed.refused == []
    assert parsed.ui_flows[0].steps[0]["fill"]["value"] == "owner"


def test_a_fill_value_is_at_most_five_hundred_and_twelve_characters() -> None:
    accepted = parse_benchmarks(
        {"ui_flows": [_flow(steps=[{"fill": {"selector": "#user", "value": "x" * 512}}])]},
        source=REPOSITORY_SOURCE,
    )
    refused = parse_benchmarks(
        {"ui_flows": [_flow(steps=[{"fill": {"selector": "#user", "value": "x" * 513}}])]},
        source=REPOSITORY_SOURCE,
    )

    assert accepted.refused == []
    assert len(accepted.ui_flows[0].steps[0]["fill"]["value"]) == 512
    assert "at most 512" in str(refused.refused[0]["reason"])


# --- the declarations: the document limits ---------------------------------------------------------------------------

@pytest.mark.parametrize("key", ["benchmarks", "ui_flows"])
def test_more_than_twenty_entries_is_an_error(key: str) -> None:
    entry = _benchmark() if key == "benchmarks" else _flow()
    entries = [{**entry, "name": f"entry-{index}"} for index in range(21)]

    parsed = parse_benchmarks({key: entries}, source=REPOSITORY_SOURCE)

    assert parsed.error is not None
    assert "at most 20" in parsed.error
    assert parsed.benchmarks == [] and parsed.ui_flows == []


def test_a_document_over_the_limit_uses_nothing_of_itself() -> None:
    entries = [{**_benchmark(), "name": f"entry-{index}"} for index in range(21)]

    parsed = parse_benchmarks(
        {"benchmarks": entries, "ui_flows": [_flow()]}, source=REPOSITORY_SOURCE
    )

    assert parsed.error is not None
    assert parsed.benchmarks == []
    assert parsed.ui_flows == []


@pytest.mark.parametrize("key", ["benchmarks", "ui_flows"])
def test_a_key_that_is_not_an_array_is_an_error(key: str) -> None:
    parsed = parse_benchmarks({key: "one"}, source=REPOSITORY_SOURCE)

    assert parsed.error is not None
    assert "must be an array" in parsed.error


def test_a_document_that_is_not_a_table_is_an_error() -> None:
    parsed = parse_benchmarks(["benchmarks"], source=REPOSITORY_SOURCE)

    assert parsed.error == "the file is not a TOML table"


# --- the two sources -------------------------------------------------------------------------------------------------

def test_repository_entries_are_ignored_until_approved_and_again_after_an_edit(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": REPOSITORY_BENCHMARK})
    digest = _digest(repo)

    pending = resolve_benchmarks("svc", config={}, repo_path=repo, approved_hash=None)
    approved = resolve_benchmarks("svc", config={}, repo_path=repo, approved_hash=digest)

    assert pending["repository_state"] == "pending"
    assert pending["benchmarks"] == []
    assert approved["repository_state"] == "approved"
    assert [entry["name"] for entry in approved["benchmarks"]] == ["repo-bench"]
    assert approved["benchmarks"][0]["source"] == REPOSITORY_SOURCE

    (repo / ".agimaestro.toml").write_text(REPOSITORY_BENCHMARK + "\n# edited\n", encoding="utf-8")
    changed = resolve_benchmarks("svc", config={}, repo_path=repo, approved_hash=digest)

    assert changed["repository_state"] == "changed"
    assert changed["benchmarks"] == []


def test_an_absent_repository_file_reads_absent(tmp_path: Path) -> None:
    repo = _repo(tmp_path)

    resolved = resolve_benchmarks("svc", config={}, repo_path=repo, approved_hash=None)

    assert resolved["repository_state"] == "absent"
    assert resolved["benchmarks"] == []
    assert resolved["ui_flows"] == []
    assert resolved["sources"][REPOSITORY_SOURCE]["state"] == "absent"


def test_the_owner_entry_overrides_the_repository_entry(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": REPOSITORY_BENCHMARK})
    config = {
        "benchmarks": [
            {
                "name": "repo-bench",
                "project": "svc",
                "argv": ["python", "owner.py"],
                "parser": "line",
                "metric": "owner_metric",
                "unit": "ms",
            }
        ]
    }

    resolved = resolve_benchmarks("svc", config=config, repo_path=repo, approved_hash=_digest(repo))

    assert len(resolved["benchmarks"]) == 1
    assert resolved["benchmarks"][0]["source"] == USER_SOURCE
    assert resolved["benchmarks"][0]["argv"] == ["python", "owner.py"]
    assert resolved["sources"][USER_SOURCE]["benchmarks"] == 1
    assert resolved["sources"][REPOSITORY_SOURCE]["benchmarks"] == 1


def test_the_ordered_accessor_keeps_the_declaration_order(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": REPOSITORY_BENCHMARK})
    config = {
        "benchmarks": [
            {
                "name": "zulu",
                "project": "svc",
                "argv": ["python", "bench.py"],
                "parser": "line",
                "metric": "zulu_metric",
                "unit": "ms",
            },
            {
                "name": "alpha",
                "project": "svc",
                "argv": ["python", "bench.py"],
                "parser": "line",
                "metric": "alpha_metric",
                "unit": "ms",
            },
        ]
    }

    sorted_document = resolve_benchmarks(
        "svc", config=config, repo_path=repo, approved_hash=_digest(repo)
    )
    ordered = resolve_benchmarks_ordered(
        "svc", config=config, repo_path=repo, approved_hash=_digest(repo)
    )

    # The read surfaces keep the alphabetical order; the measurement gets the owner's order, then the repository's.
    assert [entry["name"] for entry in sorted_document["benchmarks"]] == ["alpha", "repo-bench", "zulu"]
    assert [entry["name"] for entry in ordered["benchmarks"]] == ["zulu", "alpha", "repo-bench"]
    assert ordered["refused"] == sorted_document["refused"]
    assert ordered["sources"] == sorted_document["sources"]
    assert ordered["repository_state"] == sorted_document["repository_state"]


def test_an_owner_entry_of_another_project_is_not_used(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    config = {
        "benchmarks": [
            {
                "name": "other",
                "project": "other-project",
                "argv": ["python", "bench.py"],
                "parser": "line",
                "metric": "m",
                "unit": "ms",
            }
        ]
    }

    resolved = resolve_benchmarks("svc", config=config, repo_path=repo, approved_hash=None)

    assert resolved["benchmarks"] == []
    assert resolved["sources"][USER_SOURCE]["benchmarks"] == 1


def test_the_refused_entries_of_both_sources_are_reported(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": '[[benchmarks]]\nname = "bad name"\n'})
    config = {"benchmarks": [{"name": "no-project"}]}

    resolved = resolve_benchmarks("svc", config=config, repo_path=repo, approved_hash=_digest(repo))

    sources = {entry["source"] for entry in resolved["refused"]}
    assert sources == {USER_SOURCE, REPOSITORY_SOURCE}


def test_a_repository_file_that_does_not_parse_is_reported(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": "[[benchmarks]\nname = 'x'\n"})

    source = load_repository_benchmarks(repo, approved_hash=None)

    assert source.error is not None
    assert "does not parse" in source.error
    assert source.benchmarks == []


def test_an_unreadable_configuration_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise paths.ConfigError("config.toml: broken")

    monkeypatch.setattr(paths, "load_config", refuse)

    with pytest.raises(BenchmarkDeclarationError):
        load_user_benchmarks()


# --- the approval ----------------------------------------------------------------------------------------------------

def test_an_approval_of_a_benchmarks_only_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": BENCHMARKS_ONLY})
    db = _cli(tmp_path, monkeypatch, ["rubrics", "approve", "--project", "svc", "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed="approve rubrics svc")

    cli.main()

    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_rubric_hash FROM projects WHERE project_key='svc'"
        ).fetchone()
    assert row["repo_rubric_hash"] == _digest(repo)


def test_the_preview_prints_every_argv_and_step_and_the_sandbox_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": BENCHMARKS_ONLY})
    db = _cli(tmp_path, monkeypatch, ["rubrics", "approve", "--project", "svc", "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed="approve rubrics svc")

    cli.main()

    err = capsys.readouterr().err
    assert "argv: python bench.py --case parse" in err
    assert "sign-in: /login -> fill #user" in err
    assert "fill #user" in err
    assert "press #user Enter" in err
    assert "expect_status 200" in err
    assert SANDBOX_SENTENCE in err


def test_the_preview_lists_a_refused_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(
        tmp_path,
        {
            ".agimaestro.toml": (
                '[[benchmarks]]\nname = "ok-bench"\nargv = ["python", "b.py"]\n'
                'parser = "line"\nmetric = "m"\nunit = "ms"\n\n'
                '[[benchmarks]]\nname = "bad name"\nargv = ["python", "b.py"]\n'
            )
        },
    )
    db = _cli(tmp_path, monkeypatch, ["rubrics", "approve", "--project", "svc", "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed="approve rubrics svc")

    cli.main()

    err = capsys.readouterr().err
    assert "ok-bench [line m ms lower]" in err
    assert "REFUSED benchmark bad name" in err


def test_the_preview_prints_the_source_error() -> None:
    parsed = parse_benchmarks({"benchmarks": "one"}, source=REPOSITORY_SOURCE)

    lines = declarations.preview_lines(parsed)

    assert parsed.error is not None
    assert lines[0] == f"not used: {parsed.error}"
    assert "Benchmarks (0):" in lines


def test_an_approval_refuses_a_file_whose_benchmarks_section_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _repo(
        tmp_path,
        {
            ".agimaestro.toml": (
                'benchmarks = "one"\n\n'
                '[[rubrics]]\nid = "arch-1"\ntext = "Keep the layers apart."\n'
            )
        },
    )
    db = _cli(tmp_path, monkeypatch, ["rubrics", "approve", "--project", "svc", "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed="approve rubrics svc")

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 1
    error = json.loads(capsys.readouterr().out)
    assert "must be an array" in error["error"]
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_rubric_hash FROM projects WHERE project_key='svc'"
        ).fetchone()
    assert row["repo_rubric_hash"] is None


def test_the_pin_refuses_a_file_whose_benchmarks_section_is_an_error(tmp_path: Path) -> None:
    from agi_maestro import rubrics

    repo = _repo(
        tmp_path,
        {
            ".agimaestro.toml": (
                'benchmarks = "one"\n\n'
                '[[rubrics]]\nid = "arch-1"\ntext = "Keep the layers apart."\n'
            )
        },
    )
    db = _db(tmp_path)
    _project(db, repo)
    source = rubrics.load_repository_rubrics(repo, approved_hash=None)
    bench_source = load_repository_benchmarks(repo, approved_hash=None)

    assert source.error is None
    assert bench_source.error is not None
    with connect(db) as conn:
        with pytest.raises(rubrics.RubricError):
            rubrics.approve(conn, "svc", source, benchmarks=bench_source)


def test_a_file_with_only_refused_entries_is_not_approvable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(
        tmp_path,
        {".agimaestro.toml": '[[benchmarks]]\nname = "bad name"\nargv = ["python", "b.py"]\n'},
    )
    db = _cli(tmp_path, monkeypatch, ["rubrics", "approve", "--project", "svc", "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed="approve rubrics svc")

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 1
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_rubric_hash FROM projects WHERE project_key='svc'"
        ).fetchone()
    assert row["repo_rubric_hash"] is None


def test_an_approval_without_a_terminal_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": BENCHMARKS_ONLY})
    db = _cli(tmp_path, monkeypatch, ["rubrics", "approve", "--project", "svc", "--json"])
    _project(db, repo)
    _no_tty(monkeypatch)

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_rubric_hash FROM projects WHERE project_key='svc'"
        ).fetchone()
    assert row["repo_rubric_hash"] is None


def test_a_repository_file_with_nothing_to_approve_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": "# nothing here\n"})
    db = _cli(tmp_path, monkeypatch, ["rubrics", "approve", "--project", "svc", "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed="approve rubrics svc")

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 1


def test_the_repository_file_still_refuses_an_unknown_top_level_key(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {".agimaestro.toml": 'benchmarks = []\nseverity = "LOW"\n'})

    from agi_maestro import rubrics

    source = rubrics.load_repository_rubrics(repo, approved_hash=None)

    assert any("severity" in str(entry["reason"]) for entry in source.refused)


# --- the parsers -----------------------------------------------------------------------------------------------------

def test_the_pytest_benchmark_report_is_read() -> None:
    sample = parse_result(
        "pytest-benchmark",
        metric="tests/test_parser.py::test_parse_document",
        unit="ms",
        stdout="",
        result_file=json.dumps(PYTEST_BENCHMARK_REPORT).encode("utf-8"),
    )

    assert sample.value == pytest.approx(0.115)
    assert sample.raw == pytest.approx((0.102, 0.108, 0.115, 0.119, 0.131))


def test_the_pytest_benchmark_report_is_read_by_name_too() -> None:
    sample = parse_result(
        "pytest-benchmark",
        metric="test_serialize",
        unit="us",
        stdout="",
        result_file=json.dumps(PYTEST_BENCHMARK_REPORT).encode("utf-8"),
    )

    assert sample.value == pytest.approx(250.0)
    assert sample.raw == pytest.approx((240.0, 250.0, 260.0))


def test_the_hyperfine_export_is_read() -> None:
    sample = parse_result(
        "hyperfine",
        metric="python bench.py --fast",
        unit="ms",
        stdout="",
        result_file=json.dumps(HYPERFINE_EXPORT).encode("utf-8"),
    )

    assert sample.value == pytest.approx(51.8)
    assert sample.raw == pytest.approx((50.1, 51.8, 55.2))


def test_the_line_parser_reads_the_last_matching_line() -> None:
    stdout = "warmup\nparse_document 115 us\nparse_document 118 us\nother 1 ms\n"

    sample = parse_result("line", metric="parse_document", unit="us", stdout=stdout, result_file=None)

    assert sample.value == pytest.approx(118.0)
    assert sample.raw == ()


def test_the_line_parser_accepts_a_metric_with_regex_characters() -> None:
    stdout = "bench[0]/a.b 12.5 ms\n"

    sample = parse_result("line", metric="bench[0]/a.b", unit="ms", stdout=stdout, result_file=None)

    assert sample.value == pytest.approx(12.5)


def test_the_line_parser_refuses_a_line_in_another_unit() -> None:
    with pytest.raises(BenchmarkParseError):
        parse_result("line", metric="m", unit="ms", stdout="m 12 us\n", result_file=None)


def test_unit_conversion_between_time_units() -> None:
    report = json.dumps(PYTEST_BENCHMARK_REPORT).encode("utf-8")

    seconds = parse_result(
        "pytest-benchmark", metric="test_serialize", unit="s", stdout="", result_file=report
    )
    nanoseconds = parse_result(
        "pytest-benchmark", metric="test_serialize", unit="ns", stdout="", result_file=report
    )

    assert seconds.value == pytest.approx(0.00025)
    assert nanoseconds.value == pytest.approx(250000.0)


def test_a_non_time_unit_is_refused_by_the_seconds_parsers() -> None:
    with pytest.raises(BenchmarkParseError) as raised:
        parse_result(
            "pytest-benchmark",
            metric="test_serialize",
            unit="count",
            stdout="",
            result_file=json.dumps(PYTEST_BENCHMARK_REPORT).encode("utf-8"),
        )

    assert "not a time unit" in str(raised.value)


def test_an_ambiguous_metric_names_the_count() -> None:
    report = {
        "benchmarks": [
            {"name": "same", "stats": {"median": 0.1}},
            {"name": "same", "stats": {"median": 0.2}},
        ]
    }

    with pytest.raises(BenchmarkParseError) as raised:
        parse_result(
            "pytest-benchmark",
            metric="same",
            unit="s",
            stdout="",
            result_file=json.dumps(report).encode("utf-8"),
        )

    assert "2 benchmarks" in str(raised.value)


def test_a_metric_that_matches_nothing_is_an_error() -> None:
    with pytest.raises(BenchmarkParseError) as raised:
        parse_result(
            "hyperfine",
            metric="python other.py",
            unit="s",
            stdout="",
            result_file=json.dumps(HYPERFINE_EXPORT).encode("utf-8"),
        )

    assert "0 results" in str(raised.value)


@pytest.mark.parametrize(
    "result_file, fragment",
    [
        (None, "needs the result file"),
        (b"not json", "not JSON"),
        (b"[]", "not a JSON object"),
        (b'{"benchmarks": {}}', "no 'benchmarks' array"),
        (b'{"benchmarks": [{"name": "m", "stats": {"median": "fast"}}]}', "not a number"),
        (b'{"benchmarks": [{"name": "m", "stats": {"median": NaN}}]}', "not a finite number"),
        (b'{"benchmarks": [{"name": "m", "stats": {"median": Infinity}}]}', "not a finite number"),
        (b'{"benchmarks": [{"name": "m"}]}', "no 'stats' object"),
    ],
)
def test_malformed_pytest_benchmark_input_is_an_error(result_file: bytes | None, fragment: str) -> None:
    with pytest.raises(BenchmarkParseError) as raised:
        parse_result(
            "pytest-benchmark", metric="m", unit="s", stdout="", result_file=result_file
        )

    assert fragment in str(raised.value)


def test_an_oversized_result_file_is_refused() -> None:
    oversized = b'{"benchmarks": []}' + b" " * (parsers.MAX_RESULT_BYTES + 1)

    with pytest.raises(BenchmarkParseError) as raised:
        parse_result("pytest-benchmark", metric="m", unit="s", stdout="", result_file=oversized)

    assert "larger than" in str(raised.value)


def test_zero_and_negative_values_are_returned_as_they_are() -> None:
    report = {"benchmarks": [{"name": "m", "stats": {"median": 0.0, "data": [-1.0, 0.0]}}]}

    sample = parse_result(
        "pytest-benchmark",
        metric="m",
        unit="s",
        stdout="",
        result_file=json.dumps(report).encode("utf-8"),
    )

    assert sample.value == 0.0
    assert sample.raw == (-1.0, 0.0)


def test_an_unknown_parser_is_refused() -> None:
    with pytest.raises(BenchmarkParseError):
        parse_result("jmh", metric="m", unit="s", stdout="", result_file=None)


# --- the base --------------------------------------------------------------------------------------------------------

def test_the_base_of_a_feature_branch_is_the_merge_base(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)
    _commit(repo, "b.txt", "two\n")
    _git(repo, "checkout", "-b", "feature")
    head = _commit(repo, "c.txt", "three\n")

    selected = base_module.select_base(
        repo, default_branch="main", last_audit_commit=None
    )

    assert selected["head"] == head
    assert selected["base"] == _git(repo, "merge-base", "HEAD", "main")
    assert "feature" in selected["reason"]


def test_the_base_of_the_default_branch_is_the_last_completed_audit(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)
    audited = _git(repo, "rev-parse", "HEAD")
    head = _commit(repo, "b.txt", "two\n")

    selected = base_module.select_base(
        repo, default_branch="main", last_audit_commit=audited
    )

    assert selected["head"] == head
    assert selected["base"] == audited
    assert "last completed audit" in selected["reason"]


def test_the_default_branch_without_an_audit_has_no_base(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)

    selected = base_module.select_base(repo, default_branch="main", last_audit_commit=None)

    assert selected["base"] is None
    assert "no completed audit" in selected["reason"]


def test_a_detached_head_uses_the_last_completed_audit(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)
    audited = _git(repo, "rev-parse", "HEAD")
    _commit(repo, "b.txt", "two\n")
    _git(repo, "checkout", "--detach", "HEAD")

    selected = base_module.select_base(
        repo, default_branch="main", last_audit_commit=audited
    )

    assert selected["base"] == audited
    assert "detached HEAD" in selected["reason"]


def test_a_recorded_base_missing_from_git_gives_no_base(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)

    selected = base_module.select_base(
        repo, default_branch="main", last_audit_commit="a" * 40
    )

    assert selected["base"] is None
    assert "missing from git" in selected["reason"]


def test_a_repository_without_a_commit_has_no_base(tmp_path: Path) -> None:
    repo = tmp_path / "empty"
    repo.mkdir()
    _git(repo, "init", "-b", "main")

    selected = base_module.select_base(repo, default_branch="main", last_audit_commit=None)

    assert selected == {"base": None, "head": None, "reason": "the repository has no commit"}


def test_a_non_hex_recorded_base_is_ignored(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)

    selected = base_module.select_base(
        repo, default_branch="main", last_audit_commit="not-a-commit"
    )

    assert selected["base"] is None


def test_a_default_branch_is_required(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)

    with pytest.raises(ValueError):
        base_module.select_base(repo, default_branch="", last_audit_commit=None)


def test_last_completed_audit_commit_reads_the_newest_finished_run(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, None)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, started_at) "
            "VALUES('R1', 'svc', 'COMPLETED', ?, '2030-01-01 00:00:00')",
            ("a" * 40,),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, started_at) "
            "VALUES('R2', 'svc', 'COMPLETED', ?, '2030-01-02 00:00:00')",
            ("b" * 40,),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, started_at) "
            "VALUES('R3', 'svc', 'PRIMARY_AUDIT_RUNNING', ?, '2030-01-03 00:00:00')",
            ("c" * 40,),
        )
        conn.commit()
        assert base_module.last_completed_audit_commit(conn, "svc") == "b" * 40
        assert base_module.last_completed_audit_commit(conn, "other") is None


# --- the storage -----------------------------------------------------------------------------------------------------

def test_migration_39_applies_on_a_fresh_and_an_existing_database(tmp_path: Path) -> None:
    fresh = tmp_path / "fresh" / "agi-maestro.db"
    initialize(fresh)

    assert SCHEMA_VERSION >= 39
    assert schema_version(fresh) == SCHEMA_VERSION
    with connect(fresh) as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(benchmark_measurements)")}
        lock_columns = {row["name"] for row in conn.execute("PRAGMA table_info(engine_measurement_lock)")}
    assert {"benchmark_measurements", "engine_measurement_lock"} <= tables
    assert columns == set(store.MEASUREMENT_COLUMNS)
    assert lock_columns == {
        "lock_id", "holder_kind", "job_id", "pid", "process_start", "acquired_at", "lease_expires_at",
    }

    older = tmp_path / "older" / "agi-maestro.db"
    initialize(older)
    with connect(older) as conn:
        conn.execute("DROP TABLE benchmark_measurements")
        conn.execute("DROP TABLE engine_measurement_lock")
        conn.execute("PRAGMA user_version = 38")
        conn.commit()
    assert schema_version(older) == 38

    result = initialize(older, backup=False)

    assert [migration["version"] for migration in result["applied"]] == list(
        range(39, SCHEMA_VERSION + 1)
    )
    assert schema_version(older) == SCHEMA_VERSION
    with connect(older) as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"benchmark_measurements", "engine_measurement_lock"} <= tables


def test_the_lock_table_holds_one_row_and_two_holder_kinds(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO engine_measurement_lock(lock_id, holder_kind, job_id, acquired_at, lease_expires_at) "
            "VALUES(1, 'job', 'J1', '2030-01-01 00:00:00', '2030-01-01 00:02:00')"
        )
        conn.commit()
        with pytest.raises(Exception):
            conn.execute(
                "INSERT INTO engine_measurement_lock(lock_id, holder_kind, job_id, acquired_at, "
                "lease_expires_at) VALUES(2, 'job', 'J2', '2030-01-01 00:00:00', '2030-01-01 00:02:00')"
            )
        with pytest.raises(Exception):
            conn.execute(
                "INSERT INTO engine_measurement_lock(lock_id, holder_kind, job_id, acquired_at, "
                "lease_expires_at) VALUES(1, 'robot', 'J3', '2030-01-01 00:00:00', '2030-01-01 00:02:00')"
            )


def test_a_measurement_round_trips(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, None)
    with connect(db) as conn:
        written = store.save_measurement(
            conn,
            {
                "project_key": "svc",
                "name": "parse-document",
                "metric": "parse_document",
                "unit": "ms",
                "direction": "lower",
                "argv_sha256": "f" * 64,
                "base_commit": "a" * 40,
                "head_commit": "b" * 40,
                "seed": 7,
                "base_samples": [1.0, 2.0],
                "head_samples": [1.5, 2.5],
                "head_raw": [1.5, 2.5],
                "base_median": 1.5,
                "head_median": 2.0,
                "ratio_median": 1.33,
                "ratio_mad": 0.01,
                "budget": {"stat": "median", "value": 5.0, "unit": "ms"},
                "status": "ok",
                "exclusive": True,
            },
        )
        conn.commit()
        rows = store.latest_measurements(conn, "svc")

    assert len(rows) == 1
    row = rows[0]
    assert row["measurement_id"] == written["measurement_id"]
    assert row["base_samples"] == [1.0, 2.0]
    assert row["head_raw"] == [1.5, 2.5]
    assert row["budget"] == {"stat": "median", "value": 5.0, "unit": "ms"}
    assert row["exclusive"] is True
    assert row["seed"] == 7


def test_a_measurement_needs_a_project_a_name_and_a_metric(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        with pytest.raises(store.BenchmarksError):
            store.save_measurement(conn, {"project_key": "svc", "name": "b"})


def test_a_measurement_goes_with_its_run(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, None)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES('R1', 'svc', 'COMPLETED')"
        )
        store.save_measurement(
            conn, {"project_key": "svc", "name": "b", "metric": "m", "run_id": "R1"}
        )
        conn.commit()
        conn.execute("DELETE FROM audit_runs WHERE run_id='R1'")
        conn.commit()
        assert store.latest_measurements(conn, "svc") == []


def test_the_latest_measurements_are_capped_at_twenty(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, None)
    with connect(db) as conn:
        for index in range(25):
            store.save_measurement(
                conn,
                {
                    "project_key": "svc",
                    "name": f"b{index}",
                    "metric": "m",
                    "created_at": f"2030-01-01 00:00:{index:02d}",
                },
            )
        conn.commit()
        rows = store.latest_measurements(conn, "svc")

    assert len(rows) == store.MAX_MEASUREMENTS == 20
    assert rows[0]["name"] == "b24"


def test_the_latest_measurements_are_capped_at_twenty_per_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, _repo(tmp_path / "one"), key="one")
    _project(db, _repo(tmp_path / "two"), key="two")
    with connect(db) as conn:
        for key in ("one", "two"):
            for index in range(25):
                store.save_measurement(
                    conn,
                    {
                        "project_key": key,
                        "name": f"{key}-{index}",
                        "metric": "m",
                        "created_at": f"2030-01-01 00:00:{index:02d}",
                    },
                )
        conn.commit()
        rows = store.latest_measurements(conn)

    assert len(rows) == 2 * store.MAX_MEASUREMENTS
    for key in ("one", "two"):
        names = [row["name"] for row in rows if row["project_key"] == key]
        assert len(names) == store.MAX_MEASUREMENTS
        assert names[0] == f"{key}-24"


def test_the_document_carries_twenty_measurements_per_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, _repo(tmp_path / "one"), key="one")
    _project(db, _repo(tmp_path / "two"), key="two")
    with connect(db) as conn:
        for key in ("one", "two"):
            for index in range(25):
                store.save_measurement(
                    conn,
                    {
                        "project_key": key,
                        "name": f"{key}-{index}",
                        "metric": "m",
                        "created_at": f"2030-01-01 00:00:{index:02d}",
                    },
                )
        conn.commit()

    document = store.benchmarks_document(db, None, config={})

    assert [entry["project_key"] for entry in document["projects"]] == ["one", "two"]
    for entry in document["projects"]:
        assert len(entry["measurements"]) == store.MAX_MEASUREMENTS
        assert entry["measurements"][0]["name"] == f"{entry['project_key']}-24"


# --- the read surfaces -----------------------------------------------------------------------------------------------

def test_the_cli_the_mcp_tool_and_the_api_return_the_same_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {".agimaestro.toml": REPOSITORY_BENCHMARK})
    _project(db, repo)
    with connect(db) as conn:
        conn.execute(
            "UPDATE projects SET repo_rubric_hash=? WHERE project_key='svc'", (_digest(repo),)
        )
        store.save_measurement(
            conn, {"project_key": "svc", "name": "repo-bench", "metric": "parse_document"}
        )
        conn.commit()

    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "bench", "list", "--json"])
    cli.main()
    from_cli = json.loads(capsys.readouterr().out)

    from_mcp = AuditorMCPDispatcher(db_path=db, app_home=tmp_path).call_tool(
        "agimaestro_benchmarks", {}
    )

    api.ensure_token(tmp_path)
    server = api.start_server(
        home=tmp_path, db_path=db, dispatcher=_FakeDispatcher(), ensure=lambda *args, **kwargs: {}
    )
    try:
        status, from_api = _request(server, "GET", "/api/v1/benchmarks", api.read_token(tmp_path))
    finally:
        server.stop()

    assert status == 200
    assert _without_the_clock(from_cli) == _without_the_clock(from_mcp) == _without_the_clock(from_api)
    entry = from_cli["projects"][0]
    assert entry["repository_state"] == "approved"
    assert [benchmark["name"] for benchmark in entry["benchmarks"]] == ["repo-bench"]
    assert entry["measurements"][0]["name"] == "repo-bench"


def test_the_mcp_tool_is_declared_with_the_document_shape() -> None:
    tool = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_benchmarks")

    assert tool["outputSchema"]["required"] == ["generated_at", "project_key", "count", "projects"]
    assert tool["inputSchema"]["properties"]["project_key"]["nullable"] is True


def test_the_mcp_schemas_accept_a_sixty_four_character_project_key(tmp_path: Path) -> None:
    key = "k" * 64
    db = _db(tmp_path)
    _project(db, None, key=key)
    with connect(db) as conn:
        store.save_measurement(conn, {"project_key": key, "name": "b", "metric": "m"})
        conn.commit()

    document = store.benchmarks_document(db, key, config={})

    tool = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_benchmarks")
    assert tool["inputSchema"]["properties"]["project_key"]["maxLength"] == 64
    validate_strict_schema(document, tool["outputSchema"])


def test_bench_list_is_read_only_without_a_tty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {".agimaestro.toml": REPOSITORY_BENCHMARK})
    _project(db, repo)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "bench", "list"])
    _no_tty(monkeypatch)

    cli.main()

    out = capsys.readouterr().out
    assert "Project: svc" in out
    assert "repository: pending" in out
    assert "not used; approve it with: agimaestro rubrics approve --project svc" in out


def test_bench_list_prints_the_owner_benchmarks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    _project(db, _repo(tmp_path))
    _config(
        monkeypatch,
        {
            "benchmarks": [
                {
                    "name": "owner-bench",
                    "project": "svc",
                    "argv": ["python", "bench.py"],
                    "parser": "line",
                    "metric": "parse_document",
                    "unit": "us",
                    "budget": {"value": 100.0, "unit": "us"},
                }
            ]
        },
    )
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "bench", "list"])
    _no_tty(monkeypatch)

    cli.main()

    out = capsys.readouterr().out
    assert "owner-bench [user]" in out
    assert "budget median 100.0 us" in out
    assert "argv: python bench.py" in out


def test_an_unknown_project_is_refused(tmp_path: Path) -> None:
    db = _db(tmp_path)

    with pytest.raises(store.BenchmarksError):
        store.benchmarks_document(db, "nope", config={})


def test_the_document_lists_every_project(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _project(db, _repo(tmp_path), key="one")
    _project(db, None, key="two")

    document = store.benchmarks_document(db, None, config={})

    assert document["count"] == 2
    assert [entry["project_key"] for entry in document["projects"]] == ["one", "two"]
    assert document["projects"][1]["repository_state"] == "absent"


def test_a_broken_configuration_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _project(db, None)

    def refuse(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise paths.ConfigError("config.toml: broken")

    monkeypatch.setattr(paths, "load_config", refuse)

    with pytest.raises(store.BenchmarksError):
        store.benchmarks_document(db, None)


# --- the settings ----------------------------------------------------------------------------------------------------

def test_the_benchmark_section_defaults_and_validates() -> None:
    assert benchmarks.benchmark_settings({}) == {"lock_wait_seconds": 600}
    assert benchmarks.benchmark_settings({"benchmark": {"lock_wait_seconds": 30}}) == {
        "lock_wait_seconds": 30
    }
    assert benchmarks.benchmark_settings({"benchmark": {"lock_wait_seconds": 3600}}) == {
        "lock_wait_seconds": 3600
    }
    for bad in (
        {"benchmark": {"lock_wait_seconds": 29}},
        {"benchmark": {"lock_wait_seconds": 3601}},
        {"benchmark": {"lock_wait_seconds": "600"}},
        {"benchmark": {"lock_wait_seconds": True}},
        {"benchmark": {"lock_wait": 600}},
        {"benchmark": 600},
    ):
        with pytest.raises(ValueError):
            benchmarks.benchmark_settings(bad)


def test_bench_list_refuses_a_bad_benchmark_section(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _project(db, None)
    _config(monkeypatch, {"benchmark": {"lock_wait": 600}})
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "bench", "list", "--json"])

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 2


# --- the statistics the declaration feeds ----------------------------------------------------------------------------

def test_a_declaration_feeds_the_statistics() -> None:
    parsed = _document(
        '[[benchmarks]]\nname = "b"\nargv = ["python", "b.py"]\nparser = "line"\nmetric = "m"\n'
        'unit = "ms"\ndirection = "lower"\nbudget = { value = 50.0, unit = "ms" }\n'
    )
    benchmark = parsed.benchmarks[0]

    result = stats.evaluate(
        unit=benchmark.unit,
        direction=benchmark.direction,
        budget=benchmark.budget,
        head_samples=[100.0] * 7,
    )

    assert result["status"] == stats.BUDGET_VIOLATION
    assert result["severity"] == stats.HIGH


def _owner_entry(project: str, name: str) -> dict:
    return {"project": project, "name": name, "argv": ["cat", "/work/bench.txt"], "parser": "line",
            "metric": "latency", "unit": "ms"}


def test_owner_names_are_unique_per_project_not_per_file() -> None:
    """Found live: two projects measuring a benchmark of the same name is legitimate; twice in one project is not."""
    from agi_maestro.benchmarks.declarations import load_user_benchmarks

    source = load_user_benchmarks({"benchmarks": [_owner_entry("a", "latency"), _owner_entry("b", "latency"),
                                                  _owner_entry("a", "latency")]})

    assert [(one.project, one.name) for one in source.benchmarks] == [("a", "latency"), ("b", "latency")]
    assert len(source.refused) == 1
    assert "used twice for project 'a'" in source.refused[0]["reason"]


def test_the_owner_limit_is_per_project() -> None:
    from agi_maestro.benchmarks.declarations import MAX_BENCHMARKS, load_user_benchmarks

    spread = [_owner_entry(f"p{index % 2}", f"n{index}") for index in range(2 * MAX_BENCHMARKS)]
    source = load_user_benchmarks({"benchmarks": spread})
    assert source.error is None
    assert len(source.benchmarks) == 2 * MAX_BENCHMARKS

    crowded = [_owner_entry("p0", f"n{index}") for index in range(MAX_BENCHMARKS + 1)]
    source = load_user_benchmarks({"benchmarks": crowded})
    assert source.error is not None and "per project" in source.error
    assert source.benchmarks == []
