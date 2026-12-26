"""Repository suppression files the user may approve (ADR 0014 §4, step 8b).

A repository's suppression files (``.gitleaksignore``, ``.semgrepignore`` and ruff per-file ignores) are
repository content, so their entries are used only after the user approved them, pinned by hash exactly like a
repository rubric. These tests cover the parsing and its refusals, the hash and the states, the commands, the
effect on ``run_tool``, the dispatch resolution, the recheck (which never reads them) and the report.

No test starts a real tool: every tool call is faked through ``ci_check.RUN`` (the seam ``tests/test_tool_runner.py``
uses). No test starts a real agent CLI: the dispatch tests use the shared dispatcher fakes.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import audit_catalog, cli, mcp_server, repo_suppressions  # noqa: E402
from agi_maestro.audit_catalog import (  # noqa: E402
    canonical_profile_json,
    resolve_profile,
    with_profile_hash,
)
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher  # noqa: E402
from agi_maestro.repair import TOOL_RECHECK_STILL_FINDS, tool_recheck  # noqa: E402
from agi_maestro.review import _scope_section  # noqa: E402
from agi_maestro.repo_suppressions import (  # noqa: E402
    GITLEAKSIGNORE_FILE,
    MAX_ENTRIES,
    MAX_FILE_BYTES,
    NOT_APPROVABLE_REASON,
    SEMGREPIGNORE_FILE,
    load_repo_suppressions,
    resolve_run_suppressions,
    suppression_source,
)
from agi_maestro.tool_runner import ToolResult, load_tools, run_tool  # noqa: E402
from dispatch_fakes import agy_backend, install_dispatcher, vibe_backend  # noqa: E402
from test_model_router_phase2 import _seed_db  # noqa: E402
from test_rubrics import _cli, _no_tty, _project, _tty  # noqa: E402
from test_tool_fix_acceptance import SECRET, _gitleaks_json, _recheck_db  # noqa: E402
from test_tool_runner import (  # noqa: E402
    APP_PY,
    GITLEAKS_JSON,
    _db,
    _record,
    _repo,
    _run_row,
    no_binaries,  # noqa: F401 (a fixture)
    use_tools,  # noqa: F401 (a fixture)
)
from test_tool_runner_osv_semgrep import _semgrep_document, _semgrep_hit  # noqa: E402

PROJECT_KEY = "p2"
SECRET = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
OTHER_SECRET = "sk_live_9zYx8WvU7tSr6QpO5nMl4KjI"
GITLEAKS_TWO_HITS = json.dumps([
    {
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "StartLine": 3,
        "EndLine": 3,
        "StartColumn": 15,
        "EndColumn": 55,
        "Match": f'api_key = "{SECRET}"',
        "Secret": SECRET,
        "File": "src/app.py",
        "Fingerprint": "src/app.py:generic-api-key:3",
    },
    {
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "StartLine": 4,
        "EndLine": 4,
        "StartColumn": 15,
        "EndColumn": 55,
        "Match": f'api_key = "{OTHER_SECRET}"',
        "Secret": OTHER_SECRET,
        "File": "src/app.py",
        "Fingerprint": "src/app.py:generic-api-key:4",
    },
])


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


def _files_repo(tmp_path: Path, files: dict[str, str], name: str = "repo") -> Path:
    """A throw-away repository root with the given files, as the suppression loader reads it."""
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    for relative, text in files.items():
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return repo


def _gitleaks_entry(*, file: str = "src/app.py", rule: str = "generic-api-key", line: int = 3) -> dict[str, Any]:
    return {"file": file, "rule": rule, "line": line}


def _record_for(tool: str, entries: list[dict[str, Any]], *, files: list[str] | None = None) -> dict[str, Any]:
    """The ``repo_suppressions`` record a run's resolved profile carries, as ``run_tool`` reads it."""
    by_tool: dict[str, list[dict[str, Any]]] = {"gitleaks": [], "semgrep": [], "ruff": []}
    by_tool[tool] = entries
    return {
        "state": "approved",
        "hash": "deadbeef",
        "files": files if files is not None else [GITLEAKSIGNORE_FILE],
        "entries": by_tool,
        "refused": [],
    }


def _dispatch_with_suppressions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    files: dict[str, str],
    approved: bool = False,
) -> tuple[dict[str, Any], Path]:
    """Seed a project, dispatch one audit with the given suppression files, and return the new run row."""
    db_path, repo = _seed_db(tmp_path, run_id="RUN-OLD", status="COMPLETED")
    monkeypatch.setattr(cli, "DB_PATH", db_path)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "3")
    for relative, text in files.items():
        (repo / relative).write_text(text, encoding="utf-8")
    if approved:
        digest = load_repo_suppressions(repo).hash
        with connect(db_path) as conn:
            conn.execute("UPDATE projects SET repo_suppression_hash=? WHERE project_key='p2'", (digest,))
            conn.commit()
    backend = agy_backend([{"findings": []}], repeat_last=True)
    install_dispatcher(
        db_path,
        monkeypatch,
        backends={"agy": backend, "vibe": vibe_backend([{"findings": []}], repeat_last=True)},
    )
    cli.dispatch("p2")
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM audit_runs WHERE run_id != 'RUN-OLD'").fetchone()
    assert row is not None
    return dict(row), repo


# --- parsing ----------------------------------------------------------------------------------------------------


def test_a_gitleaksignore_parses_with_comments_blank_lines_and_leading_commits(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        GITLEAKSIGNORE_FILE: (
            "# a comment\n"
            "\n"
            "abc123:src/app.py:generic-api-key:3\n"
            "src\\other.py:rule-b:7\n"
            "not-a-fingerprint\n"
        ),
    })
    loaded = load_repo_suppressions(repo)
    assert loaded.state == "pending"
    assert loaded.entries_by_tool()["gitleaks"] == [
        {"file": "src/app.py", "rule": "generic-api-key", "line": 3},
        {"file": "src/other.py", "rule": "rule-b", "line": 7},
    ]
    refused = loaded.all_refused()
    assert len(refused) == 1
    assert "not a gitleaks fingerprint" in refused[0]["reason"]
    assert refused[0]["line"] == 5


def test_a_semgrepignore_parses_and_refuses_negations_and_includes(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        SEMGREPIGNORE_FILE: "# comment\ntests/\n!keep.py\n:include other\ntemplates/*.jinja\n",
    })
    loaded = load_repo_suppressions(repo)
    assert loaded.entries_by_tool()["semgrep"] == [
        {"pattern": "tests/"},
        {"pattern": "templates/*.jinja"},
    ]
    reasons = [one["reason"] for one in loaded.all_refused()]
    assert len(reasons) == 2
    assert any("negation" in one for one in reasons)
    assert any(":include" in one for one in reasons)


def test_semgrep_directory_patterns_cover_hits_under_them_only() -> None:
    entries = [{"pattern": "tests/"}, {"pattern": "/src/anchored.py"}]
    hit = {"file": "tests/unit/test_a.py", "rule": "agimaestro.python-subprocess-shell-true"}
    assert suppression_source("semgrep", entries, hit) == SEMGREPIGNORE_FILE
    assert suppression_source("semgrep", entries, {"file": "src/anchored.py"}) == SEMGREPIGNORE_FILE
    assert suppression_source("semgrep", entries, {"file": "lib/src/anchored.py"}) is None
    # A pattern that names no directory above the hit and not the hit itself covers nothing.
    assert suppression_source("semgrep", entries, {"file": "src/tests/deep/test_b.py"}) == SEMGREPIGNORE_FILE
    # A directory-only pattern never matches a file of that name.
    assert suppression_source("semgrep", [{"pattern": "tests/"}], {"file": "src/tests"}) is None
    # A pattern with a slash in its middle is anchored at the root.
    assert suppression_source("semgrep", [{"pattern": "src/gen"}], {"file": "lib/src/gen/a.py"}) is None
    assert suppression_source("semgrep", [{"pattern": "src/gen"}], {"file": "src/gen/a.py"}) == SEMGREPIGNORE_FILE
    assert suppression_source("semgrep", entries, {"file": "src/other.py"}) is None


def test_repository_wide_semgrep_patterns_are_refused(tmp_path: Path) -> None:
    broad = ["*", "**", "/*", "/**", "*/", "**/", "**/*", "*.py", "**/*.py", "*/*", "/"]
    repo = _files_repo(tmp_path, {SEMGREPIGNORE_FILE: "\n".join(broad) + "\n"})
    loaded = load_repo_suppressions(repo)
    assert loaded.entries_by_tool()["semgrep"] == []
    refused = loaded.all_refused()
    assert len(refused) == len(broad)
    assert all(one["reason"] == repo_suppressions.BROAD_PATTERN_REASON for one in refused)
    assert [one["line"] for one in refused] == list(range(1, len(broad) + 1))


def test_scoped_semgrep_patterns_stay_allowed(tmp_path: Path) -> None:
    scoped = ["tests/", "src/*.py", "*_test.py", "/src/gen", "docs/**"]
    repo = _files_repo(tmp_path, {SEMGREPIGNORE_FILE: "\n".join(scoped) + "\n"})
    loaded = load_repo_suppressions(repo)
    assert loaded.entries_by_tool()["semgrep"] == [{"pattern": one} for one in scoped]
    assert loaded.all_refused() == []


def test_a_broad_semgrep_pattern_is_never_honored_from_a_record() -> None:
    entries = [{"pattern": "*"}, {"pattern": "**/*.py"}]
    assert suppression_source("semgrep", entries, {"file": "src/app.py"}) is None


def test_ruff_per_file_ignores_parse_from_every_table_and_global_keys_are_refused(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        "pyproject.toml": (
            "[tool.ruff]\n"
            'ignore = ["E501"]\n'
            "\n"
            "[tool.ruff.lint.per-file-ignores]\n"
            '"src/*" = ["E", "F401"]\n'
        ),
        "ruff.toml": (
            "[lint]\n"
            'select = ["E"]\n'
            "\n"
            "[per-file-ignores]\n"
            '"*_legacy.py" = ["E501"]\n'
        ),
    })
    loaded = load_repo_suppressions(repo)
    entries = loaded.entries_by_tool()["ruff"]
    assert entries == [
        {"config": "pyproject.toml", "glob": "src/*", "code": "E"},
        {"config": "pyproject.toml", "glob": "src/*", "code": "F401"},
        {"config": "ruff.toml", "glob": "*_legacy.py", "code": "E501"},
    ]
    refused = loaded.all_refused()
    assert len(refused) == 2
    assert all("switches a rule off for the whole repository" in one["reason"] for one in refused)
    assert {one["entry"] for one in refused} == {"ignore", "select"}


def test_repository_wide_ruff_globs_and_codes_are_refused(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        "pyproject.toml": (
            "[tool.ruff.lint.per-file-ignores]\n"
            '"*" = ["E"]\n'
            '"**/*.py" = ["F"]\n'
            '"" = ["E"]\n'
            '" " = ["E"]\n'
            '"src/*.py" = ["ALL", "all", "All", ""]\n'
            '"tests/*.py" = ["E501"]\n'
        ),
    })
    loaded = load_repo_suppressions(repo)
    assert loaded.entries_by_tool()["ruff"] == [
        {"config": "pyproject.toml", "glob": "tests/*.py", "code": "E501"},
    ]
    reasons = [one["reason"] for one in loaded.all_refused()]
    assert reasons.count(repo_suppressions.BROAD_PATTERN_REASON) == 8


def test_a_ruff_linter_prefix_covers_its_own_rules_only() -> None:
    def _source(code: str, rule: str) -> str | None:
        entries = [{"config": "pyproject.toml", "glob": "src/*.py", "code": code}]
        return suppression_source("ruff", entries, {"file": "src/app.py", "rule": rule})

    assert _source("E", "E501") == "pyproject.toml"
    assert _source("E", "EM101") is None
    assert _source("E", "ERA001") is None
    assert _source("E", "EXE001") is None
    assert _source("B", "B006") == "pyproject.toml"
    assert _source("B", "BLE001") is None
    assert _source("F", "F401") == "pyproject.toml"
    assert _source("F", "FBT001") is None
    assert _source("S", "S101") == "pyproject.toml"
    assert _source("S", "SIM101") is None
    # Any other code still matches by prefix, and ALL is never honored.
    assert _source("E5", "E501") == "pyproject.toml"
    assert _source("ALL", "E501") is None


def test_a_file_over_sixty_four_kilobytes_is_not_used_and_is_reported(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n" + "#" + "x" * MAX_FILE_BYTES + "\n",
    })
    loaded = load_repo_suppressions(repo)
    assert len(loaded.files) == 1
    assert loaded.files[0].entries == []
    assert "is too large" in str(loaded.files[0].error)
    assert loaded.files[0].error is not None and str(MAX_FILE_BYTES) in loaded.files[0].error
    # The file is still part of the approved set: shrinking it under the limit is a change the user re-approves.
    assert loaded.hash is not None


def test_an_oversized_file_is_reported_without_being_read_whole(tmp_path: Path) -> None:
    head = "src/app.py:generic-api-key:3\n"
    padding = "#" * (MAX_FILE_BYTES - len(head))
    tail = "src/other.py:rule-b:7\n"
    repo = _files_repo(tmp_path, {})
    # Written as bytes, so the line endings are exactly the ones the hash is computed over.
    (repo / GITLEAKSIGNORE_FILE).write_bytes((head + padding + tail).encode("utf-8"))
    loaded = load_repo_suppressions(repo)
    assert len(loaded.files) == 1
    assert loaded.files[0].entries == []
    assert loaded.files[0].error is not None
    assert "is too large" in loaded.files[0].error
    # Only the first MAX_FILE_BYTES bytes were read: the hash is over that prefix, not over the whole file.
    assert loaded.files[0].sha256 == hashlib.sha256((head + padding).encode("utf-8")).hexdigest()


def test_a_symlinked_suppression_file_outside_the_repository_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _files_repo(tmp_path, {})
    target = tmp_path / "outside.gitleaksignore"
    target.write_text("src/app.py:OUTSIDE_SECRET_RULE:3\n", encoding="utf-8")
    link = repo / GITLEAKSIGNORE_FILE
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation privilege is unavailable on this host")
    loaded = load_repo_suppressions(repo)
    assert len(loaded.files) == 1
    assert loaded.files[0].entries == []
    assert loaded.files[0].refused == []
    assert loaded.files[0].sha256 == ""
    assert loaded.files[0].error is not None
    assert "not a symlink" in loaded.files[0].error
    document = repo_suppressions.describe(project_key=PROJECT_KEY, repo=repo, approved_hash=None)
    assert "OUTSIDE_SECRET_RULE" not in json.dumps(document)
    db = _cli(tmp_path, monkeypatch, ["suppressions", "show", "--project", PROJECT_KEY])
    _project(db, repo)
    cli.main()
    out = capsys.readouterr().out
    assert "OUTSIDE_SECRET_RULE" not in out
    assert "not a symlink" in out


def test_entries_beyond_five_hundred_are_refused_and_reported(tmp_path: Path) -> None:
    lines = "\n".join(f"src/f{i}.py:rule:{i + 1}" for i in range(MAX_ENTRIES + 1))
    repo = _files_repo(tmp_path, {GITLEAKSIGNORE_FILE: lines + "\n"})
    loaded = load_repo_suppressions(repo)
    assert len(loaded.entries_by_tool()["gitleaks"]) == MAX_ENTRIES
    refused = loaded.all_refused()
    assert len(refused) == 1
    assert f"beyond the {MAX_ENTRIES}-entry limit" in refused[0]["reason"]


def test_not_approvable_repository_configs_are_reported(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        ".gitleaks.toml": "[allowlist]\n",
        ".semgrep.yml": "rules: []\n",
        "zizmor.yml": "templates: []\n",
    })
    loaded = load_repo_suppressions(repo)
    assert loaded.files == []
    assert loaded.state == "absent"
    assert loaded.hash is None
    assert {one["path"] for one in loaded.not_approvable} == {".gitleaks.toml", ".semgrep.yml", "zizmor.yml"}
    assert all(one["reason"] == NOT_APPROVABLE_REASON for one in loaded.not_approvable)


# --- the hash ---------------------------------------------------------------------------------------------------


def test_the_hash_changes_when_any_approvable_file_changes(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n"})
    first = load_repo_suppressions(repo).hash
    (repo / SEMGREPIGNORE_FILE).write_text("tests/\n", encoding="utf-8")
    second = load_repo_suppressions(repo).hash
    assert second is not None and second != first
    (repo / GITLEAKSIGNORE_FILE).write_text("src/app.py:generic-api-key:4\n", encoding="utf-8")
    third = load_repo_suppressions(repo).hash
    assert third is not None and third != second


def test_a_pyproject_without_ruff_per_file_ignores_is_not_counted(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {"pyproject.toml": "[tool.ruff]\nline-length = 100\n"})
    assert load_repo_suppressions(repo).state == "absent"
    # A ruff table without per-file-ignores is not an approvable file either, whatever else it holds.
    (repo / "pyproject.toml").write_text(
        '[tool.ruff]\nignore = ["E501"]\n[tool.ruff.lint]\nextend-select = ["E"]\n', encoding="utf-8"
    )
    loaded = load_repo_suppressions(repo)
    assert loaded.state == "absent"
    assert loaded.hash is None
    (repo / "pyproject.toml").write_text(
        '[tool.ruff.lint.per-file-ignores]\n"src/*" = ["E"]\n', encoding="utf-8"
    )
    assert load_repo_suppressions(repo).state == "pending"


def test_an_unrelated_pyproject_is_not_a_suppression_file(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        "pyproject.toml": "[project]\nname = 'unrelated'\n" + "#" * (70 * 1024) + "\n",
    })
    loaded = load_repo_suppressions(repo)
    assert loaded.state == "absent"
    assert loaded.files == []
    assert loaded.hash is None
    # A non-UTF-8 or unparseable pyproject.toml without a ruff table is not a suppression file either.
    (repo / "pyproject.toml").write_bytes(b"[project]\nname = '\xff'\n")
    assert load_repo_suppressions(repo).state == "absent"
    (repo / "pyproject.toml").write_text("[project\nname = 'broken'\n", encoding="utf-8")
    assert load_repo_suppressions(repo).state == "absent"


# --- the states and the commands ---------------------------------------------------------------------------------


def test_pending_then_approve_then_approved_then_changed_and_revoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _files_repo(tmp_path, {GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n"})
    db = _cli(tmp_path, monkeypatch, ["suppressions", "approve", "--project", PROJECT_KEY, "--json"])
    _project(db, repo)
    assert load_repo_suppressions(repo).state == "pending"
    _tty(monkeypatch, typed=f"approve suppressions {PROJECT_KEY}")
    cli.main()
    digest = load_repo_suppressions(repo).hash
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_suppression_hash FROM projects WHERE project_key=?", (PROJECT_KEY,)
        ).fetchone()
    assert row["repo_suppression_hash"] == digest
    assert load_repo_suppressions(repo, approved_hash=digest).state == "approved"
    # An edit makes the set changed: the stored hash no longer matches the files.
    (repo / GITLEAKSIGNORE_FILE).write_text("src/app.py:generic-api-key:4\n", encoding="utf-8")
    assert load_repo_suppressions(repo, approved_hash=digest).state == "changed"
    monkeypatch.setattr(sys, "argv", ["cli.py", "suppressions", "revoke", "--project", PROJECT_KEY, "--json"])
    cli.main()
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_suppression_hash FROM projects WHERE project_key=?", (PROJECT_KEY,)
        ).fetchone()
    assert row["repo_suppression_hash"] is None


def test_suppressions_show_prints_the_files_the_entries_and_the_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _files_repo(tmp_path, {
        GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\nbad line\n",
        ".gitleaks.toml": "[allowlist]\n",
    })
    db = _cli(tmp_path, monkeypatch, ["suppressions", "show", "--project", PROJECT_KEY, "--json"])
    _project(db, repo)
    cli.main()
    document = json.loads(capsys.readouterr().out)
    assert document["project_key"] == PROJECT_KEY
    assert document["state"] == "pending"
    assert [one["path"] for one in document["files"]] == [GITLEAKSIGNORE_FILE]
    assert document["entries"]["gitleaks"] == [_gitleaks_entry()]
    assert "not a gitleaks fingerprint" in document["refused"][0]["reason"]
    assert document["not_approvable"] == [{"path": ".gitleaks.toml", "reason": NOT_APPROVABLE_REASON}]
    assert document["approve_command"] == f"agimaestro suppressions approve --project {PROJECT_KEY}"


def test_suppressions_approve_refuses_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _files_repo(tmp_path, {GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n"})
    db = _cli(tmp_path, monkeypatch, ["suppressions", "approve", "--project", PROJECT_KEY, "--json"])
    _project(db, repo)
    _no_tty(monkeypatch)
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 3
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_suppression_hash FROM projects WHERE project_key=?", (PROJECT_KEY,)
        ).fetchone()
    assert row["repo_suppression_hash"] is None


def test_suppressions_approve_refuses_under_the_advisor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _files_repo(tmp_path, {GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n"})
    db = _cli(tmp_path, monkeypatch, ["suppressions", "approve", "--project", PROJECT_KEY, "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed=f"approve suppressions {PROJECT_KEY}")
    monkeypatch.setenv(cli.ENV_ROLE, cli.ROLE_ADVISOR)
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 3
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_suppression_hash FROM projects WHERE project_key=?", (PROJECT_KEY,)
        ).fetchone()
    assert row["repo_suppression_hash"] is None


def test_suppressions_approve_refuses_a_repository_without_approvable_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _files_repo(tmp_path, {".gitleaks.toml": "[allowlist]\n"})
    db = _cli(tmp_path, monkeypatch, ["suppressions", "approve", "--project", PROJECT_KEY, "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed=f"approve suppressions {PROJECT_KEY}")
    with pytest.raises(SystemExit) as raised:
        cli.main()
    assert raised.value.code == 1


def test_approve_pins_the_set_it_showed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The preview and the stored hash come from one load: `approve` never reads the files a second time."""
    repo = _files_repo(tmp_path, {GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n"})
    db = _cli(tmp_path, monkeypatch, ["suppressions", "approve", "--project", PROJECT_KEY, "--json"])
    _project(db, repo)
    _tty(monkeypatch, typed=f"approve suppressions {PROJECT_KEY}")
    real = repo_suppressions.load_repo_suppressions
    hashes: list[str | None] = []

    def _counted(*args: Any, **kwargs: Any) -> Any:
        loaded = real(*args, **kwargs)
        hashes.append(loaded.hash)
        return loaded

    monkeypatch.setattr(repo_suppressions, "load_repo_suppressions", _counted)
    cli.main()
    err = capsys.readouterr().err
    with connect(db) as conn:
        row = conn.execute(
            "SELECT repo_suppression_hash FROM projects WHERE project_key=?", (PROJECT_KEY,)
        ).fetchone()
    # One load for the preview, one for approve's own change check: never a third for the preview.
    assert len(hashes) == 2
    assert row["repo_suppression_hash"] == hashes[0]
    assert str(hashes[0])[:16] in err


# --- MCP --------------------------------------------------------------------------------------------------------


def test_mcp_has_no_suppressions_approval_tool() -> None:
    names = {str(tool["name"]) for tool in mcp_server.TOOL_DEFINITIONS}
    assert [name for name in names if "suppression" in name] == []
    assert "agimaestro_approve_suppressions" not in names


def test_get_status_reports_a_pending_suppression_set(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n"})
    db = tmp_path / "database" / "auditor.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p', 'P', ?, 'ag')",
            (str(repo),),
        )
        conn.commit()
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)
    result = dispatcher.call_tool("agimaestro_get_status", {"project_key": "p"})
    assert result["projects"][0]["repo_suppressions"] == {
        "state": "pending",
        "approve_command": "agimaestro suppressions approve --project p",
    }


def test_get_status_reports_an_approved_suppression_set(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n"})
    digest = load_repo_suppressions(repo).hash
    db = tmp_path / "database" / "auditor.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p', 'P', ?, 'ag')",
            (str(repo),),
        )
        conn.execute("UPDATE projects SET repo_suppression_hash=? WHERE project_key='p'", (digest,))
        conn.commit()
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)
    result = dispatcher.call_tool("agimaestro_get_status", {"project_key": "p"})
    assert result["projects"][0]["repo_suppressions"]["state"] == "approved"


# --- run_tool ---------------------------------------------------------------------------------------------------


def test_an_approved_gitleaksignore_entry_suppresses_exactly_that_hit(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_TWO_HITS})
    repo = _repo(tmp_path, {"src/app.py": APP_PY + "extra = True\n"})
    result = run_tool(
        load_tools()["gitleaks"],
        repo,
        project_key="p",
        suppressions=_record_for("gitleaks", [_gitleaks_entry(line=3)]),
    )
    assert result.status == "RAN"
    assert result.suppressed == [{
        "file": "src/app.py",
        "line": 3,
        "rule": "generic-api-key",
        "by": GITLEAKSIGNORE_FILE,
    }]
    assert [hit["line_start"] for hit in result.hits] == [4]
    # The base set is unchanged: it holds every hit the tool reported, before any filter.
    assert sorted(hit["line_start"] for hit in result.base_hits) == [3, 4]


def test_a_semgrepignore_directory_pattern_suppresses_only_semgrep_hits_under_it(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    document = _semgrep_document([
        _semgrep_hit("agimaestro.python-subprocess-shell-true", path="/src/src/tests/helper.py", line=2),
        _semgrep_hit("agimaestro.python-subprocess-shell-true", path="/src/src/app.py", line=4),
    ])
    use_tools(outputs={"semgrep": document})
    repo = _repo(tmp_path, {"src/app.py": APP_PY, "src/tests/helper.py": "import os\n"})
    record = _record_for("semgrep", [{"pattern": "tests/"}], files=[SEMGREPIGNORE_FILE])
    result = run_tool(load_tools()["semgrep"], repo, project_key="p", suppressions=record)
    assert [hit["file"] for hit in result.hits] == ["src/app.py"]
    assert result.suppressed == [{
        "file": "src/tests/helper.py",
        "line": 2,
        "rule": "agimaestro.python-subprocess-shell-true",
        "by": SEMGREPIGNORE_FILE,
    }]
    # The approved file was used, so it is no longer an ignored repository config.
    assert SEMGREPIGNORE_FILE not in result.ignored_configs


def test_other_tools_hits_are_not_suppressed_by_a_semgrepignore_entry(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY, ".semgrepignore": "src/\n"})
    record = _record_for("semgrep", [{"pattern": "src/"}], files=[SEMGREPIGNORE_FILE])
    result = run_tool(load_tools()["gitleaks"], repo, project_key="p", suppressions=record)
    assert result.status == "RAN"
    assert result.suppressed == []
    assert len(result.hits) == 1


def test_a_ruff_per_file_code_e_suppresses_e501_in_a_matching_file_only(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    ruff_json = json.dumps([
        {"code": "E501", "filename": "/src/src/app.py", "location": {"row": 3, "column": 1},
         "end_location": {"row": 3, "column": 90}, "message": "Line too long"},
        {"code": "E501", "filename": "/src/other.py", "location": {"row": 2, "column": 1},
         "end_location": {"row": 2, "column": 90}, "message": "Line too long"},
        {"code": "F821", "filename": "/src/src/app.py", "location": {"row": 4, "column": 5},
         "end_location": {"row": 4, "column": 17}, "message": "Undefined name"},
    ])
    use_tools(outputs={"ruff": ruff_json})
    repo = _repo(tmp_path, {
        "src/app.py": APP_PY,
        "other.py": "import os\n",
        "pyproject.toml": '[tool.ruff.lint.per-file-ignores]\n"src/*" = ["E"]\n',
    })
    record = _record_for("ruff", [{"config": "pyproject.toml", "glob": "src/*.py", "code": "E"}],
                         files=["pyproject.toml"])
    result = run_tool(load_tools()["ruff"], repo, project_key="p", suppressions=record)
    assert [(hit["rule"], hit["file"]) for hit in result.hits] == [("E501", "other.py"), ("F821", "src/app.py")]
    assert result.suppressed == [{
        "file": "src/app.py", "line": 3, "rule": "E501", "by": "pyproject.toml",
    }]
    # An approved pyproject.toml was used, not ignored.
    assert "pyproject.toml" not in result.ignored_configs


def test_without_entries_the_marker_behaviour_is_unchanged(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY.replace("    api_key", '    api_key  # gitleaks:allow')})
    for suppressions in (None, {"state": "pending", "entries": {}}):
        result = run_tool(
            load_tools()["gitleaks"], repo, project_key="p", suppressions=suppressions
        )
        assert result.hits == []
        assert result.suppressed == [{
            "file": "src/app.py", "line": 3, "rule": "generic-api-key", "by": "marker",
        }]


# --- dispatch ---------------------------------------------------------------------------------------------------


def test_dispatch_does_not_use_an_unapproved_suppression_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    row, _repo_dir = _dispatch_with_suppressions(
        tmp_path / "case",
        monkeypatch,
        files={GITLEAKSIGNORE_FILE: "src/payment.py:generic-api-key:3\n"},
    )
    stored = json.loads(row["profile_json"])["repo_suppressions"]
    assert stored["state"] == "pending"
    assert stored["files"] == [GITLEAKSIGNORE_FILE]
    assert stored["entries"]["gitleaks"] == []


def test_dispatch_uses_an_approved_suppression_file_and_the_profile_hash_covers_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = {GITLEAKSIGNORE_FILE: "src/payment.py:generic-api-key:3\n"}
    pending_row, _pending_repo = _dispatch_with_suppressions(
        tmp_path / "pending", monkeypatch, files=files, approved=False
    )
    approved_row, _approved_repo = _dispatch_with_suppressions(
        tmp_path / "approved", monkeypatch, files=files, approved=True
    )
    stored = json.loads(approved_row["profile_json"])["repo_suppressions"]
    assert stored["state"] == "approved"
    assert stored["hash"] == load_repo_suppressions(_approved_repo).hash
    assert stored["entries"]["gitleaks"] == [{"file": "src/payment.py", "rule": "generic-api-key", "line": 3}]
    assert approved_row["profile_hash"] == json.loads(approved_row["profile_json"])["profile_hash"]
    assert approved_row["profile_hash"] != pending_row["profile_hash"]


# --- the recheck ------------------------------------------------------------------------------------------------


def test_a_fix_that_adds_a_gitleaksignore_line_for_its_own_hit_is_still_rejected(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": _gitleaks_json(line=4, secret=SECRET)})
    repo, db, finding = _recheck_db(tmp_path)
    # The "fix" did not remove the secret: it added a .gitleaksignore line that names its own hit.
    (repo / GITLEAKSIGNORE_FILE).write_text("calculator.py:generic-api-key:4\n", encoding="utf-8")
    result = tool_recheck(repo, finding, db_path=db)
    assert result["status"] == TOOL_RECHECK_STILL_FINDS


# --- migration 24 ------------------------------------------------------------------------------------------------


def test_migration_24_adds_the_repo_suppression_hash(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute("ALTER TABLE projects DROP COLUMN repo_suppression_hash")
        conn.execute("PRAGMA user_version = 23")
        conn.commit()
    assert schema_version(db_path) == 23

    out = initialize(db_path, backup=False)

    # Every later migration runs too.
    assert [migration["version"] for migration in out["applied"]] == list(range(24, SCHEMA_VERSION + 1))
    with connect(db_path) as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(projects)")}
    assert "repo_suppression_hash" in columns


def test_a_project_without_an_approval_has_a_null_suppression_hash(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p', 'P', '/repo/p', 'ag')"
        )
        conn.commit()
        row = conn.execute("SELECT repo_suppression_hash FROM projects WHERE project_key='p'").fetchone()
    assert row["repo_suppression_hash"] is None


# --- the Scope section -------------------------------------------------------------------------------------------


def test_the_scope_section_splits_the_suppressed_hits_by_source(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        "src/app.py": APP_PY,
        GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n",
    })
    digest = load_repo_suppressions(repo).hash
    resolved = resolve_run_suppressions(
        resolve_profile("standard"), project_key="p", repo=repo, approved_hash=digest
    )
    db = _db(tmp_path, repo, name="db")
    _run_row(db, run_id="RUN-1")
    _record(db, "RUN-1", [
        ToolResult(
            tool="gitleaks",
            check_id="SEC-SECRETS",
            status="RAN",
            mode="container",
            version="8.30.1",
            hits=[{"rule": "generic-api-key", "file": "src/app.py", "line_start": 4}],
            suppressed=[
                {"file": "src/app.py", "line": 3, "rule": "generic-api-key", "by": GITLEAKSIGNORE_FILE},
                {"file": "src/app.py", "line": 2, "rule": "generic-api-key", "by": "marker"},
            ],
        )
    ])
    text = "\n".join(_scope_section({
        "profile": "standard",
        "profile_hash": "abc",
        "project_key": "p",
        "run_id": "RUN-1",
        "profile_json": canonical_profile_json(resolved),
    }, db_path=db))
    assert "repository-suppressed: 1 by inline markers, 1 by .gitleaksignore (approved)" in text
    assert "used approved suppression file: `.gitleaksignore`" in text
    assert "**Repository Suppressions:** `approved` (sha256" in text
    assert "(by .gitleaksignore)" in text


def test_the_scope_section_names_the_command_the_refused_and_the_not_approvable(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\nbad line\n",
        ".gitleaks.toml": "[allowlist]\n",
    })
    resolved = resolve_run_suppressions(
        resolve_profile("standard"), project_key="p", repo=repo, approved_hash=None
    )
    text = "\n".join(_scope_section({
        "profile": "standard",
        "profile_hash": "abc",
        "project_key": "p",
        "profile_json": canonical_profile_json(resolved),
    }))
    assert "**Repository Suppressions:** `pending` — not used" in text
    assert "`agimaestro suppressions approve --project p`" in text
    assert "**Refused Suppression Entries:** 1" in text
    assert "not a gitleaks fingerprint" in text
    assert "**Repository Configs Not Approvable:** 1" in text
    assert "`.gitleaks.toml`: not approvable: switches checks off repository-wide" in text


def test_the_scope_section_of_a_run_recorded_before_suppressions_shows_nothing() -> None:
    text = "\n".join(_scope_section({"profile": "standard", "profile_hash": "abc"}))
    assert "**Repository Suppressions:**" not in text


def test_an_errored_suppression_file_is_not_used_and_the_report_says_so(tmp_path: Path) -> None:
    repo = _files_repo(tmp_path, {
        GITLEAKSIGNORE_FILE: "src/app.py:generic-api-key:3\n",
        SEMGREPIGNORE_FILE: "tests/\n" + "#" * MAX_FILE_BYTES + "\n",
    })
    digest = load_repo_suppressions(repo).hash
    resolved = resolve_run_suppressions(
        resolve_profile("standard"), project_key="p", repo=repo, approved_hash=digest
    )
    record = resolved["repo_suppressions"]
    assert record["state"] == "approved"
    assert record["files"] == [GITLEAKSIGNORE_FILE, SEMGREPIGNORE_FILE]
    assert record["file_errors"] == [{
        "path": SEMGREPIGNORE_FILE,
        "error": f"{SEMGREPIGNORE_FILE} is too large; at most {MAX_FILE_BYTES} are allowed",
    }]
    # Only the file with no error is used; the errored one stays an ignored repository config.
    assert repo_suppressions.used_suppression_files(record, "gitleaks") == {GITLEAKSIGNORE_FILE}
    assert repo_suppressions.used_suppression_files(record, "semgrep") == set()
    # The error is part of the record the profile hash covers.
    changed = json.loads(json.dumps(resolved))
    changed["repo_suppressions"]["file_errors"][0]["error"] = "a different error"
    assert with_profile_hash(changed)["profile_hash"] != resolved["profile_hash"]
    text = "\n".join(_scope_section({
        "profile": "standard",
        "profile_hash": "abc",
        "project_key": "p",
        "profile_json": canonical_profile_json(resolved),
    }))
    assert "**Suppression File Not Used:**" in text
    assert SEMGREPIGNORE_FILE in text
    assert "is too large" in text


def test_entries_with_control_characters_are_refused_and_never_shown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    newline_glob = "src/\\napp.py"
    bidi_glob = "src/\u202eapp.py"
    repo = _files_repo(tmp_path, {
        "pyproject.toml": (
            "[tool.ruff.lint.per-file-ignores]\n"
            f'"{newline_glob}" = ["E"]\n'
            f'"{bidi_glob}" = ["F"]\n'
        ),
    })
    loaded = load_repo_suppressions(repo)
    assert loaded.entries_by_tool()["ruff"] == []
    refused = loaded.all_refused()
    assert len(refused) == 2
    assert all(one["entry"] == "" for one in refused)
    assert all(one["reason"] == repo_suppressions.CONTROL_CHARACTER_REASON for one in refused)
    document = repo_suppressions.describe(project_key=PROJECT_KEY, repo=repo, approved_hash=None)
    assert "\u202e" not in json.dumps(document, ensure_ascii=False)
    assert "src/" not in json.dumps(document, ensure_ascii=False)
    db = _cli(tmp_path, monkeypatch, ["suppressions", "show", "--project", PROJECT_KEY])
    _project(db, repo)
    cli.main()
    out = capsys.readouterr().out
    assert "\u202e" not in out
    assert "src/" not in out
    monkeypatch.setattr(sys, "argv", ["cli.py", "suppressions", "show", "--project", PROJECT_KEY, "--json"])
    cli.main()
    json_out = capsys.readouterr().out
    assert "\u202e" not in json_out
    assert "src/" not in json_out
    resolved = resolve_run_suppressions(
        resolve_profile("standard"), project_key="p", repo=repo, approved_hash=None
    )
    text = "\n".join(_scope_section({
        "profile": "standard",
        "profile_hash": "abc",
        "project_key": "p",
        "profile_json": canonical_profile_json(resolved),
    }))
    assert "\u202e" not in text
    assert "src/" not in text


def test_a_ruff_glob_without_a_slash_matches_the_file_name_at_any_depth() -> None:
    entries = [{"glob": "__init__.py", "code": "F401", "config": "pyproject.toml"}]
    assert suppression_source("ruff", entries, {"file": "src/pkg/__init__.py", "rule": "F401"}) == "pyproject.toml"
    assert suppression_source("ruff", entries, {"file": "src/pkg/init.py", "rule": "F401"}) is None
    anchored = [{"glob": "tests/*.py", "code": "S", "config": "ruff.toml"}]
    assert suppression_source("ruff", anchored, {"file": "tests/test_a.py", "rule": "S101"}) == "ruff.toml"
    assert suppression_source("ruff", anchored, {"file": "src/tests/test_a.py", "rule": "S101"}) is None