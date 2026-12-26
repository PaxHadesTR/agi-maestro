"""The built-in and user audit profiles, choosing one, and what a run records (ADR 0014 §1, §2, §5 and §7).

The catalog is package data, validated on load and failing closed. These tests patch the catalog's JSON reader (never
the files on disk) and the configuration reader (never the user's ``config.toml``), and drop the module cache between
tests that change the data. No test starts a real agent CLI: the pipeline tests use the shared dispatcher fakes.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import audit_catalog, cli, paths  # noqa: E402
from agi_maestro.audit_catalog import (  # noqa: E402
    CatalogError,
    ChecksSpecError,
    agent_checks,
    apply_checks_spec,
    canonical_profile_json,
    chosen_profile_name,
    load_profile,
    profile_choices,
    profile_names,
    resolve_profile,
    user_profiles,
)
from agi_maestro.db import connect, initialize, run_check_ids, schema_version  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from agi_maestro.model_policy import ModelRoutingRequest, TaskType, route_model  # noqa: E402
from agi_maestro.model_registry import RoutingTable, RoutingTier, current_host_app  # noqa: E402
from agi_maestro.review import _scope_section  # noqa: E402
from dispatch_fakes import agy_backend, install_dispatcher, vibe_backend  # noqa: E402

# The exact passes of the four built-in profiles (ADR 0014 §5).
STANDARD_PASSES = [
    ("security", ["SEC-INJECTION", "SEC-AUTHZ", "SEC-SECRETS", "SEC-EXPOSURE", "SEC-DEPS"]),
    ("reliability", ["BUG-CONCURRENCY", "BUG-RESOURCE", "BUG-ERRORS"]),
    ("correctness", ["BUG-LOGIC", "BUG-DATA", "ARCH-CONTRACTS", "UI-STATES", "TEST-GAP", "TEST-VACUOUS",
                     "TEST-REAL-SERVICES"]),
]
QUICK_PR_PASSES = [
    ("security-and-bugs", ["SEC-SECRETS", "SEC-INJECTION", "SEC-EXPOSURE", "BUG-LOGIC", "BUG-ERRORS",
                           "BUG-CONCURRENCY", "BUG-RESOURCE", "BUG-DATA"]),
]
PRE_RELEASE_PASSES = [
    *STANDARD_PASSES,
    ("advisory", ["ARCH-STRUCTURE", "PERF-HOTPATH", "UI-A11Y-STATIC", "INFRA-CONFIG"]),
]
SECURITY_DEEP_PASSES = [
    ("injection", ["SEC-INJECTION"]),
    ("authorization", ["SEC-AUTHZ"]),
    ("secrets-and-exposure", ["SEC-SECRETS", "SEC-EXPOSURE", "SEC-DEPS", "INFRA-CONTAINER", "BUG-ERRORS"]),
]

# The routing table the discovery-tier tests route with (the same refs tests/test_model_router.py uses).
TABLE_ASSIGNMENTS = {
    "ENTRY": ["agy:gemini-4-hydrogen-medium"],
    "STANDARD": ["agy:gemini-4-hydrogen-high"],
    "CRITICAL": ["agy:gemini-4-argon-medium"],
    "CATASTROPHIC": ["agy:gemini-4-argon-high"],
}
TABLE = RoutingTable(
    host=current_host_app(), version="test", source="TEST",
    assignments=MappingProxyType({RoutingTier[tier]: refs for tier, refs in TABLE_ASSIGNMENTS.items()}),
)


@pytest.fixture(autouse=True)
def _fresh_catalog() -> Any:
    """The catalog is cached in the module: every test starts and ends with an empty cache."""
    audit_catalog.clear_cache()
    yield
    audit_catalog.clear_cache()


@pytest.fixture(autouse=True)
def _reset_cli_state() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- helpers ----------------------------------------------------------------------------------------------------


def _patched_catalog(monkeypatch: pytest.MonkeyPatch, mutate: Callable[[str, Any], Any]) -> None:
    """Patch the catalog's JSON reader (never the files on disk) and drop the cache."""
    real = audit_catalog._read_json

    def fake(relative: str) -> Any:
        return mutate(relative, json.loads(json.dumps(real(relative))))

    monkeypatch.setattr(audit_catalog, "_read_json", fake)
    audit_catalog.clear_cache()


def _with_profile(name: str, mutate: Callable[[dict[str, Any]], None]) -> Callable[[str, Any], Any]:
    """A mutation of one built-in profile file only; the checks and the other profiles are left as they are."""

    def apply(relative: str, data: Any) -> Any:
        if relative == f"{audit_catalog._PROFILES_DIR}/{name}.json":
            mutate(data)
        return data

    return apply


def _with_config(monkeypatch: pytest.MonkeyPatch, config: dict[str, Any]) -> None:
    """The user's ``config.toml`` as ``paths.load_config`` would return it (never a real file)."""
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: config)
    audit_catalog.clear_cache()


def _passes(profile: dict[str, Any]) -> list[tuple[str, list[str]]]:
    return [(str(one_pass["key"]), [str(check) for check in one_pass["checks"]])
            for one_pass in profile["passes"]]


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    if argv[0] == "audit-now":  # it refuses a project nobody registered before it looks at anything else
        with connect(db) as conn:
            conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                         "VALUES('p2', 'P2', ?, 'ag-p2')", (str(tmp_path / "p2"),))
            conn.commit()
    return db


def _dispatch_case(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    case: str,
    project_profile: str | None = None,
    config: dict[str, Any] | None = None,
    profile: str | None = None,
    checks: str | None = None,
) -> dict[str, Any]:
    """Seed a fresh project, dispatch one audit with the given choice, and return the new run row."""
    from test_model_router_phase2 import _seed_db

    db_path, _repo = _seed_db(tmp_path / case, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / case)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / case / "logs" / "events.jsonl")
    if project_profile is not None:
        with connect(db_path) as conn:
            conn.execute("UPDATE projects SET audit_profile=? WHERE project_key='p2'", (project_profile,))
            conn.commit()
    if config is not None:
        _with_config(monkeypatch, config)
    install_dispatcher(
        db_path, monkeypatch,
        backends={"agy": agy_backend([{"findings": []}], repeat_last=True),
                  "vibe": vibe_backend([{"findings": []}], repeat_last=True)},
    )
    cli.dispatch("p2", profile=profile, checks=checks)
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM audit_runs WHERE run_id != 'RUN-OLD'").fetchone()
    assert row is not None
    return dict(row)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture()
def mcp_env(tmp_path: Path) -> dict[str, Any]:
    """An MCP dispatcher over a throw-away project, with an `ensure_engine` seam that records its calls."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "T")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    db = tmp_path / "database" / "auditor.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p', 'P', ?, 'ag')", (str(repo),))
        conn.commit()
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)
    spawned: list[dict[str, Any]] = []

    def fake_ensure(home: Path, **kwargs: Any) -> dict[str, Any]:
        spawned.append({"home": home, **kwargs})
        return {"pid": os.getpid(), "started": True}

    dispatcher.engine_ensure = fake_ensure
    return {"d": dispatcher, "db": db, "spawned": spawned}


def _job_payload(db_path: Path) -> dict[str, Any]:
    """The payload of the one `audit` job the tool queued."""
    with connect(db_path) as conn:
        row = conn.execute("SELECT payload_json FROM engine_jobs ORDER BY rowid DESC LIMIT 1").fetchone()
    assert row is not None
    return json.loads(str(row["payload_json"]))


def _routed(tier: str | None, task: TaskType = TaskType.PRIMARY_AUDIT, **kwargs: Any) -> Any:
    return route_model(
        ModelRoutingRequest(task_type=task, discovery_tier=tier, **kwargs), routing_table=TABLE
    )


# --- the built-in profiles --------------------------------------------------------------------------------------


def test_the_four_built_in_profiles_load_with_their_passes_and_checks() -> None:
    assert profile_names() == ["pre-release", "quick-pr", "security-deep", "standard"]

    standard = load_profile("standard")
    assert _passes(standard) == STANDARD_PASSES
    assert standard["scope"] == "full"
    assert standard["discovery_tier"] == "default"
    assert standard["evidence"] == ["E1", "E2"]
    assert standard["time_target_minutes"] == 30
    assert standard["program_checks"] == ["TEST-CI"]
    assert standard["tool_checks"] == ["SEC-SECRETS", "SEC-INJECTION", "SEC-EXPOSURE", "SEC-DEPS",
                                      "BUG-STATIC", "INFRA-CI-SECURITY"]

    quick = load_profile("quick-pr")
    assert _passes(quick) == QUICK_PR_PASSES
    assert quick["scope"] == "diff"
    assert quick["discovery_tier"] == "entry"
    assert quick["evidence"] == ["E1", "E2"]
    assert quick["time_target_minutes"] == 10
    assert quick["program_checks"] == []
    assert quick["tool_checks"] == ["SEC-SECRETS", "SEC-INJECTION", "SEC-EXPOSURE", "SEC-DEPS", "BUG-STATIC"]

    pre = load_profile("pre-release")
    assert _passes(pre) == PRE_RELEASE_PASSES
    assert pre["scope"] == "full"
    assert pre["discovery_tier"] == "default"
    assert pre["evidence"] == ["E1", "E2", "E3", "E4"]
    assert pre["time_target_minutes"] == 90
    # ADR 0017 §4: `pre-release` is the one built-in profile that measures the project's benchmarks and the one
    # that runs the browser.
    assert pre["program_checks"] == ["TEST-CI", "PERF-BENCH", "UI-RUNTIME"]
    assert pre["tool_checks"] == ["SEC-SECRETS", "SEC-INJECTION", "SEC-EXPOSURE", "SEC-DEPS", "BUG-STATIC",
                                  "INFRA-CI-SECURITY", "INFRA-CONTAINER"]
    # TEST-GAP stays in the correctness pass, as in `standard`.
    assert "TEST-GAP" in dict(_passes(pre))["correctness"]

    deep = load_profile("security-deep")
    assert _passes(deep) == SECURITY_DEEP_PASSES
    assert deep["scope"] == "full"
    assert deep["discovery_tier"] == "frontier"
    assert deep["evidence"] == ["E1", "E2", "E3"]
    assert deep["time_target_minutes"] == 60
    assert deep["program_checks"] == []
    assert deep["tool_checks"] == ["SEC-SECRETS", "SEC-INJECTION", "SEC-EXPOSURE", "SEC-DEPS",
                                   "INFRA-CI-SECURITY", "INFRA-CONTAINER"]


def test_a_pass_check_without_an_agent_source_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def tool_only(profile: dict[str, Any]) -> None:
        profile["passes"][0]["checks"].append("BUG-STATIC")  # ruff's check: no agent source

    _patched_catalog(monkeypatch, _with_profile("standard", tool_only))
    with pytest.raises(CatalogError, match="no agent source"):
        load_profile("standard")


def test_a_tool_check_without_a_tool_source_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def agent_only(profile: dict[str, Any]) -> None:
        profile["tool_checks"].append("BUG-LOGIC")  # an agent's check: no tool source

    _patched_catalog(monkeypatch, _with_profile("standard", agent_only))
    with pytest.raises(CatalogError, match="no tool source"):
        load_profile("standard")


def test_a_program_check_without_the_program_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def agent_only(profile: dict[str, Any]) -> None:
        profile["program_checks"].append("BUG-LOGIC")

    _patched_catalog(monkeypatch, _with_profile("standard", agent_only))
    with pytest.raises(CatalogError, match="no program source"):
        load_profile("standard")


def test_an_unknown_discovery_tier_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def unknown(profile: dict[str, Any]) -> None:
        profile["discovery_tier"] = "deep"

    _patched_catalog(monkeypatch, _with_profile("standard", unknown))
    with pytest.raises(CatalogError, match="unknown discovery_tier"):
        load_profile("standard")


def test_a_non_integer_time_target_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def bad(profile: dict[str, Any]) -> None:
        profile["time_target_minutes"] = "30"

    _patched_catalog(monkeypatch, _with_profile("standard", bad))
    with pytest.raises(CatalogError, match="time_target_minutes"):
        load_profile("standard")


# --- user profiles ----------------------------------------------------------------------------------------------


def test_a_user_profile_extends_a_built_in_one_and_an_override_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_config(monkeypatch, {"profiles": {"mine": {
        "extends": "standard",
        "purpose": "my own weekly run",
        "time_target_minutes": 5,
        "passes": [{"key": "only", "title": "Only pass", "checks": ["BUG-LOGIC"]}],
    }}})

    profile = load_profile("mine")
    assert profile["name"] == "mine"
    assert profile["purpose"] == "my own weekly run"
    assert profile["time_target_minutes"] == 5
    assert _passes(profile) == [("only", ["BUG-LOGIC"])]
    # The fields the table does not give stay the base's.
    assert profile["scope"] == "full"
    assert profile["discovery_tier"] == "default"
    assert profile["evidence"] == ["E1", "E2"]
    assert profile["program_checks"] == ["TEST-CI"]
    assert profile["tool_checks"] == ["SEC-SECRETS", "SEC-INJECTION", "SEC-EXPOSURE", "SEC-DEPS",
                                      "BUG-STATIC", "INFRA-CI-SECURITY"]
    assert "mine" in profile_names()


def test_a_user_profile_extends_another_user_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_config(monkeypatch, {"profiles": {
        "base": {"extends": "quick-pr", "time_target_minutes": 7},
        "child": {"extends": "base", "purpose": "a child profile"},
    }})

    assert load_profile("child")["time_target_minutes"] == 7
    assert load_profile("child")["scope"] == "diff"
    assert load_profile("child")["purpose"] == "a child profile"


def test_a_user_profile_may_not_reuse_a_built_in_name(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_config(monkeypatch, {"profiles": {"standard": {"extends": "quick-pr"}}})
    with pytest.raises(CatalogError, match="reuses a built-in profile's name"):
        user_profiles()


def test_a_user_profile_with_an_unknown_base_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_config(monkeypatch, {"profiles": {"mine": {"extends": "nope"}}})
    with pytest.raises(CatalogError, match="extends the unknown profile 'nope'"):
        user_profiles()


def test_a_user_profile_is_validated_like_a_built_in_one(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_config(monkeypatch, {"profiles": {"mine": {
        "extends": "standard",
        "passes": [{"key": "only", "title": "Only pass", "checks": ["BUG-STATIC"]}],
    }}})
    with pytest.raises(CatalogError, match="no agent source"):
        user_profiles()


def test_a_user_profile_that_extends_itself_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_config(monkeypatch, {"profiles": {"mine": {"extends": "mine"}}})
    with pytest.raises(CatalogError, match="extends itself"):
        user_profiles()


def test_the_picker_lists_every_profile_with_its_purpose_and_time_target(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_config(monkeypatch, {"profiles": {"mine": {"extends": "quick-pr", "purpose": "mine"}}})
    choices = profile_choices()
    assert [name for name, _purpose, _minutes in choices] == ["mine", "pre-release", "quick-pr", "security-deep",
                                                              "standard"]
    assert ("quick-pr", "a quick look at a branch's change", 10) in choices
    assert ("mine", "mine", 10) in choices


# --- the default order ------------------------------------------------------------------------------------------


def test_the_default_order_is_explicit_then_project_then_config_then_standard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_config(monkeypatch, {"audit": {"default_profile": "security-deep"}})
    assert chosen_profile_name("pre-release", "quick-pr") == "pre-release"
    assert chosen_profile_name(None, "quick-pr") == "quick-pr"
    assert chosen_profile_name(None, None) == "security-deep"
    _with_config(monkeypatch, {})
    assert chosen_profile_name(None, None) == "standard"


@pytest.mark.parametrize("case, project_profile, config, profile, expected", [
    ("explicit", "quick-pr", {"audit": {"default_profile": "security-deep"}}, "pre-release", "pre-release"),
    ("project", "quick-pr", {"audit": {"default_profile": "security-deep"}}, None, "quick-pr"),
    ("config", None, {"audit": {"default_profile": "security-deep"}}, None, "security-deep"),
    ("standard", None, {}, None, "standard"),
])
def test_a_run_uses_the_first_profile_of_the_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, project_profile: str | None,
    config: dict[str, Any], profile: str | None, expected: str,
) -> None:
    row = _dispatch_case(tmp_path, monkeypatch, case=case, project_profile=project_profile, config=config,
                         profile=profile)
    assert row["profile"] == expected
    assert json.loads(row["profile_json"])["name"] == expected


# --- the checks spec --------------------------------------------------------------------------------------------


def test_adding_a_check_lands_it_in_the_pass_of_its_category() -> None:
    resolved = apply_checks_spec(resolve_profile("standard"), "+PERF-HOTPATH")
    # No pass of `standard` has a performance check, so the last pass takes it.
    assert [check["id"] for check in resolved["passes"][-1]["checks"]][-1] == "PERF-HOTPATH"
    assert resolved["profile_hash"] != resolve_profile("standard")["profile_hash"]


def test_adding_a_check_lands_it_in_the_pass_that_shares_its_category() -> None:
    resolved = apply_checks_spec(resolve_profile("standard"), "+ARCH-RUBRIC")
    # `ARCH-CONTRACTS` is in the correctness pass, so the architecture check joins it there.
    assert "ARCH-RUBRIC" in [check["id"] for check in resolved["passes"][2]["checks"]]
    assert "ARCH-RUBRIC" not in [check["id"] for check in resolved["passes"][0]["checks"]]


def test_removing_a_check_removes_it_and_drops_a_pass_left_empty() -> None:
    resolved = apply_checks_spec(resolve_profile("security-deep"), "-SEC-INJECTION")
    assert [one_pass["key"] for one_pass in resolved["passes"]] == ["authorization", "secrets-and-exposure"]
    assert "SEC-INJECTION" not in [check["id"] for one_pass in resolved["passes"] for check in one_pass["checks"]]


def test_removing_a_check_from_every_pass_removes_it_everywhere() -> None:
    resolved = apply_checks_spec(resolve_profile("standard"), "-SEC-SECRETS")
    assert "SEC-SECRETS" not in [check["id"] for one_pass in resolved["passes"] for check in one_pass["checks"]]
    assert len(resolved["passes"]) == 3  # the security pass keeps its other checks


def test_removing_ui_states_removes_it_from_the_correctness_pass() -> None:
    resolved = apply_checks_spec(resolve_profile("standard"), "-UI-STATES")
    correctness = [one_pass for one_pass in resolved["passes"] if one_pass["key"] == "correctness"][0]
    assert "UI-STATES" not in [check["id"] for check in correctness["checks"]]
    assert "BUG-LOGIC" in [check["id"] for check in correctness["checks"]]  # the pass is not empty
    assert len(resolved["passes"]) == 3


def test_an_unknown_check_id_in_the_spec_is_a_usage_error() -> None:
    with pytest.raises(ChecksSpecError, match="Unknown audit check 'SEC-NOPE'"):
        apply_checks_spec(resolve_profile("standard"), "+SEC-NOPE")


def test_adding_a_tool_only_check_is_a_usage_error() -> None:
    with pytest.raises(ChecksSpecError, match="no agent source"):
        apply_checks_spec(resolve_profile("standard"), "+BUG-STATIC")


def test_a_spec_without_a_sign_is_a_usage_error() -> None:
    with pytest.raises(ChecksSpecError, match="must start with"):
        apply_checks_spec(resolve_profile("standard"), "BUG-LOGIC")


def test_a_spec_that_removes_every_check_of_every_pass_is_a_usage_error() -> None:
    with pytest.raises(ChecksSpecError, match="needs at least one pass"):
        apply_checks_spec(resolve_profile("quick-pr"), "-" + ",-".join(
            check["id"] for check in resolve_profile("quick-pr")["passes"][0]["checks"]
        ))


# --- the CLI ----------------------------------------------------------------------------------------------------


def test_audit_now_passes_the_profile_and_checks_to_the_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _cli(tmp_path, monkeypatch, ["audit-now", "--project", "p2", "--profile", "quick-pr",
                                 "--checks", "+PERF-HOTPATH", "--json"])
    seen: dict[str, Any] = {}

    def fake_scheduled(project_key: str, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs, project_key=project_key)
        return {"project_key": project_key, "result": "SKIPPED_AWAITING_REVIEW"}

    monkeypatch.setattr(cli, "scheduled_audit", fake_scheduled)
    cli.main()
    assert seen["project_key"] == "p2"
    assert seen["profile"] == "quick-pr"
    assert seen["checks"] == "+PERF-HOTPATH"


def test_an_unknown_profile_on_the_command_line_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _cli(tmp_path, monkeypatch, ["audit-now", "--project", "p2", "--profile", "nope", "--json"])
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 2


def test_scheduled_audit_passes_the_profile_and_checks_to_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from test_model_router_phase2 import _seed_db

    db_path, _repo = _seed_db(tmp_path / "chain", run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "chain")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "chain" / "logs" / "events.jsonl")
    seen: dict[str, Any] = {}

    def fake_dispatch(project_key: str, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs, project_key=project_key)
        return {"status": "SKIPPED", "reason": "ACTIVE_RUN"}  # the chain stops before verification

    monkeypatch.setattr(cli, "dispatch", fake_dispatch)
    cli.scheduled_audit("p2", manual=True, profile="quick-pr", checks="+PERF-HOTPATH")
    assert seen["project_key"] == "p2"
    assert seen["profile"] == "quick-pr"
    assert seen["checks"] == "+PERF-HOTPATH"


def test_a_bad_checks_spec_on_the_command_line_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _cli(tmp_path, monkeypatch, ["audit-now", "--project", "p2", "--checks", "+SEC-NOPE", "--json"])
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 2


def test_the_picker_refuses_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["audit-now", "--project", "p2", "--choose", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 3


def test_the_picker_returns_the_chosen_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["audit-now", "--project", "p2", "--choose", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    names = [name for name, _purpose, _minutes in profile_choices()]
    monkeypatch.setattr("builtins.input", lambda: str(names.index("quick-pr") + 1))
    assert cli.choose_audit_profile() == "quick-pr"


def test_choose_and_profile_cannot_be_combined(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["audit-now", "--project", "p2", "--choose", "--profile", "quick-pr", "--json"])
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 2


def test_project_settings_set_accepts_the_audit_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _cli(tmp_path, monkeypatch, ["project-settings", "set", "--project", "p2",
                                      "--audit-profile", "quick-pr", "--json"])
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p2', 'P2', '/repo/p2', 'ag-p2')")
        conn.commit()
    monkeypatch.setattr(cli, "_require_interactive_yes", lambda question: "tester")
    cli.main()
    with connect(db) as conn:
        row = conn.execute("SELECT audit_profile FROM projects WHERE project_key='p2'").fetchone()
    assert row["audit_profile"] == "quick-pr"


def test_project_settings_set_refuses_an_unknown_audit_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _cli(tmp_path, monkeypatch, ["project-settings", "set", "--project", "p2",
                                      "--audit-profile", "nope", "--json"])
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('p2', 'P2', '/repo/p2', 'ag-p2')")
        conn.commit()
    monkeypatch.setattr(cli, "_require_interactive_yes", lambda question: "tester")
    with pytest.raises(ValueError, match="known audit profile"):
        cli.main()


# --- the MCP tool -----------------------------------------------------------------------------------------------


def test_the_mcp_profile_and_checks_reach_the_job_payload(mcp_env: dict[str, Any]) -> None:
    result = mcp_env["d"].call_tool(
        "agimaestro_audit_now",
        {"project_key": "p", "profile": "quick-pr", "checks": "+PERF-HOTPATH"},
    )
    assert result["status"] == "STARTED"
    assert result["profile"] == "quick-pr"
    payload = _job_payload(mcp_env["db"])
    assert payload["profile"] == "quick-pr"
    assert payload["checks"] == "+PERF-HOTPATH"


def test_the_mcp_launch_without_a_profile_keeps_the_payload_unchanged(mcp_env: dict[str, Any]) -> None:
    assert mcp_env["d"].call_tool("agimaestro_audit_now", {"project_key": "p"})["status"] == "STARTED"
    payload = _job_payload(mcp_env["db"])
    assert payload["project_key"] == "p"
    assert payload["profile"] is None and payload["checks"] is None


def test_an_unknown_profile_over_mcp_is_an_error_and_starts_nothing(mcp_env: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="Unknown audit profile"):
        mcp_env["d"].call_tool("agimaestro_audit_now", {"project_key": "p", "profile": "nope"})
    assert mcp_env["spawned"] == []


def test_a_bad_checks_spec_over_mcp_is_an_error_and_starts_nothing(mcp_env: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="no agent source"):
        mcp_env["d"].call_tool("agimaestro_audit_now", {"project_key": "p", "checks": "+BUG-STATIC"})
    assert mcp_env["spawned"] == []


def test_the_mcp_project_settings_tool_reads_the_audit_profile(mcp_env: dict[str, Any]) -> None:
    with connect(mcp_env["db"]) as conn:
        conn.execute("UPDATE projects SET audit_profile='quick-pr' WHERE project_key='p'")
        conn.commit()
    settings = mcp_env["d"].call_tool("agimaestro_project_settings", {"project_key": "p"})
    assert settings["audit_profile"] == "quick-pr"


# --- what a run records -----------------------------------------------------------------------------------------


def test_a_run_records_the_profile_its_hash_and_the_resolved_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = _dispatch_case(tmp_path, monkeypatch, case="record")
    assert row["profile"] == "standard"
    assert len(str(row["profile_hash"])) == 64
    stored = json.loads(row["profile_json"])
    assert stored["name"] == "standard"
    assert stored["profile_hash"] == row["profile_hash"]
    assert [one_pass["key"] for one_pass in stored["passes"]] == ["security", "reliability", "correctness"]
    assert stored["passes"][0]["checks"][0]["id"] == "SEC-INJECTION"
    assert stored["discovery_tier"] == "default"
    assert stored["tool_checks"] == ["SEC-SECRETS", "SEC-INJECTION", "SEC-EXPOSURE", "SEC-DEPS",
                                     "BUG-STATIC", "INFRA-CI-SECURITY"]
    assert run_check_ids(row) == {check["id"] for check in agent_checks(resolve_profile())}


def test_a_checks_spec_changes_the_hash_and_the_allowed_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    plain = _dispatch_case(tmp_path, monkeypatch, case="plain")
    changed = _dispatch_case(tmp_path, monkeypatch, case="changed", checks="+PERF-HOTPATH")
    assert changed["profile"] == "standard"
    assert changed["profile_hash"] != plain["profile_hash"]
    assert "PERF-HOTPATH" in run_check_ids(changed)
    assert "PERF-HOTPATH" not in run_check_ids(plain)
    assert "PERF-HOTPATH" in [check["id"] for check in json.loads(changed["profile_json"])["passes"][-1]["checks"]]


def test_run_check_ids_follows_the_stored_profile() -> None:
    stored = canonical_profile_json(resolve_profile("quick-pr"))
    row = {"profile": "standard", "profile_hash": "x", "profile_json": stored}
    ids = run_check_ids(row)
    assert ids is not None
    assert "SEC-INJECTION" in ids and "ARCH-CONTRACTS" not in ids
    # A run recorded before the column is resolved by its name, as before.
    by_name = run_check_ids({"profile": "standard", "profile_hash": "x"})
    assert by_name is not None and "ARCH-CONTRACTS" in by_name
    # NULL still means a legacy run.
    assert run_check_ids({"profile": None, "profile_hash": None}) is None


def test_migration_16_adds_the_resolved_profile_to_a_version_15_database(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute("ALTER TABLE audit_runs DROP COLUMN profile_json")
        conn.execute("ALTER TABLE projects DROP COLUMN audit_profile")
        conn.execute("PRAGMA user_version = 15")
        conn.commit()
    assert schema_version(db_path) == 15

    out = initialize(db_path, backup=False)

    # Every later migration runs on the same upgrade.
    from agi_maestro.db import SCHEMA_VERSION

    assert [migration["version"] for migration in out["applied"]] == list(range(16, SCHEMA_VERSION + 1))
    with connect(db_path) as conn:
        run_columns = {row["name"] for row in conn.execute("PRAGMA table_info(audit_runs)")}
        project_columns = {row["name"] for row in conn.execute("PRAGMA table_info(projects)")}
    assert "profile_json" in run_columns
    assert "audit_profile" in project_columns


# --- the Scope section ------------------------------------------------------------------------------------------


def test_the_scope_section_shows_the_tier_the_evidence_the_time_target_and_the_tool_checks() -> None:
    text = "\n".join(_scope_section({"profile": "standard", "profile_hash": "abc"}))
    assert "## 4. Scope" in text
    assert "`standard`" in text and "`abc`" in text
    assert "`security`" in text and "`SEC-INJECTION`" in text
    assert "`TEST-CI`" in text
    assert "**Scope:** `full`" in text
    assert "**Discovery Tier:** `default`" in text
    assert "**Evidence Classes:** `E1`, `E2`" in text
    assert "**Time Target:** `30 min`" in text
    assert (
        "**Tool Checks:** `SEC-SECRETS`, `SEC-INJECTION`, `SEC-EXPOSURE`, `SEC-DEPS`, `BUG-STATIC`, "
        "`INFRA-CI-SECURITY`"
    ) in text
    # The tools are listed with their status; a run without a tool record says so instead of implying coverage.
    assert "**Tools:**" in text
    assert "`gitleaks` (`SEC-SECRETS`): `not run` — no record for this run" in text
    assert "**Tool Findings:**" not in text
    # `standard` lists E1 and E2 only, so its E3 line is the "not in this profile" one and nothing more: the two
    # lines are exclusive (a report that said both contradicted itself).
    assert "not in this profile; use pre-release or security-deep for repro-first fixes" in text
    assert "repro test first" not in text


def test_the_scope_section_reads_the_stored_profile() -> None:
    stored = canonical_profile_json(resolve_profile("quick-pr"))
    text = "\n".join(_scope_section({"profile": "standard", "profile_hash": "abc", "profile_json": stored}))
    assert "`security-and-bugs`" in text
    assert "`ARCH-CONTRACTS`" not in text
    assert "**Discovery Tier:** `entry`" in text
    assert "**Time Target:** `10 min`" in text


def test_the_scope_section_reads_a_run_recorded_before_profiles() -> None:
    text = "\n".join(_scope_section({"profile": None, "profile_hash": None}))
    assert "standard (recorded before profiles)" in text
    assert "**Scope:** `full`" in text


# --- the discovery tier -----------------------------------------------------------------------------------------


def test_the_default_discovery_tier_keeps_todays_routing() -> None:
    decision = _routed("default")
    assert decision.routing_tier is RoutingTier.STANDARD
    assert decision.decision_reason == "PRIMARY_AUDIT routes to the STANDARD tier (gemini-4-hydrogen-high)."
    assert _routed(None).routing_tier is RoutingTier.STANDARD


def test_entry_and_frontier_move_the_primary_audit_only() -> None:
    entry = _routed("entry")
    assert entry.routing_tier is RoutingTier.ENTRY
    assert entry.selected_model is not None and entry.selected_model.value == "gemini-4-hydrogen-medium"
    frontier = _routed("frontier")
    assert frontier.routing_tier is RoutingTier.CRITICAL
    assert frontier.selected_model is not None and frontier.selected_model.value == "gemini-4-argon-medium"
    assert "discovery tier" in frontier.decision_reason


def test_verification_routing_ignores_the_discovery_tier() -> None:
    routine = _routed("frontier", task=TaskType.ROUTINE_VERIFICATION)
    assert routine.routing_tier is RoutingTier.STANDARD
    critical = _routed("entry", task=TaskType.CRITICAL_VERIFICATION, severity="HIGH",
                       evidence_gate_status="PASSED")
    assert critical.routing_tier is RoutingTier.CRITICAL


def test_dispatch_asks_for_the_profiles_discovery_tier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str | None] = []
    real = cli.route_model

    def spy(request: Any, **kwargs: Any) -> Any:
        seen.append(request.discovery_tier)
        return real(request, **kwargs)

    monkeypatch.setattr(cli, "route_model", spy)
    row = _dispatch_case(tmp_path, monkeypatch, case="frontier", profile="security-deep")
    assert seen == ["frontier"]
    assert json.loads(row["profile_json"])["discovery_tier"] == "frontier"


# --- review fixes (Gemini, step 4a) -----------------------------------------------------------------------------


def test_a_removing_checks_spec_travels_as_one_token_and_parses(mcp_env: dict[str, Any]) -> None:
    result = mcp_env["d"].call_tool("agimaestro_audit_now", {"project_key": "p", "checks": "-UI-STATES"})
    assert result["status"] == "STARTED"
    assert _job_payload(mcp_env["db"])["checks"] == "-UI-STATES"


def test_a_user_table_with_a_built_in_name_fails_even_when_the_built_in_is_asked_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_config(monkeypatch, {"profiles": {"standard": {"extends": "quick-pr"}}})
    with pytest.raises(audit_catalog.CatalogError):
        audit_catalog.load_profile("standard")


def test_blank_choices_are_errors_not_fallbacks() -> None:
    with pytest.raises(audit_catalog.CatalogError):
        audit_catalog.chosen_profile_name("   ", "quick-pr")
    with pytest.raises(audit_catalog.CatalogError):
        audit_catalog.resolve_profile("standard", checks="")


def test_removing_a_program_or_tool_check_takes_it_out_of_the_profile() -> None:
    base = audit_catalog.resolve_profile("standard")
    changed = audit_catalog.resolve_profile("standard", checks="-TEST-CI,-BUG-STATIC")
    assert "TEST-CI" not in changed["program_checks"]
    assert "BUG-STATIC" not in changed["tool_checks"]
    assert changed["profile_hash"] != base["profile_hash"]


@pytest.mark.parametrize("config", [
    {"profiles": "custom"},
    {"audit": "security-deep"},
    {"audit": {"default_profile": False}},
])
def test_a_malformed_config_fails_closed(monkeypatch: pytest.MonkeyPatch, config: dict[str, Any]) -> None:
    _with_config(monkeypatch, config)
    with pytest.raises(audit_catalog.CatalogError):
        audit_catalog.chosen_profile_name(None, None)
        audit_catalog.load_profile("quick-pr")


def test_the_ci_check_follows_the_runs_program_checks() -> None:
    from agi_maestro.verification import _run_runs_program_check

    quick = audit_catalog.canonical_profile_json(audit_catalog.resolve_profile("quick-pr"))
    standard = audit_catalog.canonical_profile_json(audit_catalog.resolve_profile("standard"))
    assert _run_runs_program_check({"profile": "quick-pr", "profile_json": quick}, "TEST-CI") is False
    assert _run_runs_program_check({"profile": "standard", "profile_json": standard}, "TEST-CI") is True
    assert _run_runs_program_check({"profile": None, "profile_json": None}, "TEST-CI") is True
    assert _run_runs_program_check({"profile": "security-deep", "profile_json": None}, "TEST-CI") is False
