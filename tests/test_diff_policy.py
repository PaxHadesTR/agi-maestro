"""The diff policy before commit (ADR 0012 §3): the ``[repair]`` settings, the size limits, the auto-apply policy of
an auto-approved execution, and the rules that keep a test from passing because it no longer runs.

The checks run inside ``executor.verify_red_team_diff``, so a bad diff is refused before the finding is committed, for
the chat-agent flow and the coming repair loop alike.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import apply_policy as ap  # noqa: E402
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.executor import execute_approved_findings, verify_red_team_diff  # noqa: E402
from agi_maestro.repair_settings import (  # noqa: E402
    RepairConfigError,
    RepairSettings,
    repair_settings,
)
from test_executor_and_recovery import (  # noqa: E402
    _create_isolated_git_repo,
    _setup_project_with_findings,
)

FINDING: dict[str, Any] = {
    "finding_id": "F-CALC-1",
    "fingerprint": "fp-calc-zero-div",
    "title": "ZeroDivisionError in divide",
    "category": "V3",
    "severity": "CRITICAL",
    "confidence": "CONFIRMED",
    "file_path": "calculator.py",
    "symbol": "divide",
    "line_start": 4,
    "line_end": 5,
    "evidence": "return a / b",
    "impact": "Unhandled ZeroDivisionError crash",
    "recommendation": "Raise ValueError when b == 0",
}

FIXED_CALCULATOR = (
    "import logging\n"
    "logger = logging.getLogger(__name__)\n"
    "\n"
    "def divide(a: float, b: float) -> float:\n"
    "    if b == 0:\n"
    "        raise ValueError('divisor cannot be zero')\n"
    "    return a / b\n"
)


# --- helpers ---------------------------------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)


def _commit(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


def _snapshot(root: Path) -> dict[str, bytes]:
    """Every file of a worktree, the way the executor's own snapshots hold them."""
    out: dict[str, bytes] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if path.is_file() and ".git" not in rel.parts:
            out[rel.as_posix()] = path.read_bytes()
    return out


def _worktree(tmp_path: Path) -> Path:
    """The executor tests' git repo, plus a test file, a binary fixture and the runner configuration."""
    repo = tmp_path / "repo"
    _create_isolated_git_repo(repo)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_calculator.py").write_text(
        "from calculator import divide\n\n\ndef test_divide():\n    assert divide(10, 2) == 5.0\n", encoding="utf-8"
    )
    (repo / "tests" / "fixtures").mkdir()
    (repo / "tests" / "fixtures" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    (repo / "pytest.ini").write_text("[pytest]\ntestpaths = tests\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "calc"\n\n[tool.pytest.ini_options]\ntestpaths = ["tests"]\n', encoding="utf-8"
    )
    (repo / "package.json").write_text(
        '{\n  "scripts": {\n    "test": "jest"\n  },\n  "jest": {\n    "testEnvironment": "node"\n  }\n}\n',
        encoding="utf-8",
    )
    _commit(repo, "tests and runner configuration")
    return repo


def _check(repo: Path, before: dict[str, bytes], **kwargs: Any) -> dict[str, Any]:
    """Run the red-team check on the worktree as it is now."""
    return verify_red_team_diff(
        repo, before_snapshot=before, after_snapshot=_snapshot(repo), finding=FINDING, **kwargs
    )


def _append_lines(path: Path, count: int) -> None:
    path.write_text(
        path.read_text(encoding="utf-8") + "".join(f"# note {i}\n" for i in range(count)), encoding="utf-8"
    )


# --- the [repair] settings -------------------------------------------------------------------------------------


def test_repair_settings_defaults() -> None:
    assert RepairSettings.from_config({}) == RepairSettings()
    assert repair_settings({}) == RepairSettings(
        max_attempts=2, max_changed_files=5, max_diff_lines=400, escalate="ask", repro_max_candidates=2
    )


def test_repair_settings_accept_valid_values() -> None:
    settings = repair_settings(
        {
            "repair": {
                "max_attempts": 3,
                "max_changed_files": 8,
                "max_diff_lines": 900,
                "escalate": "AUTO",
                "repro_max_candidates": 5,
            }
        }
    )
    assert settings == RepairSettings(
        max_attempts=3, max_changed_files=8, max_diff_lines=900, escalate="auto", repro_max_candidates=5
    )


def test_repair_settings_read_config_toml_when_no_config_is_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "config.toml"
    cfg.write_text("[repair]\nmax_changed_files = 2\nmax_diff_lines = 50\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(cfg))
    assert repair_settings() == RepairSettings(max_changed_files=2, max_diff_lines=50)


@pytest.mark.parametrize(
    "table, message",
    [
        ({"max_attempt": 3}, "Unknown \\[repair\\] keys"),
        ({"max_changed_files": "5"}, "must be an integer"),
        ({"max_changed_files": True}, "must be an integer"),
        ({"max_diff_lines": 0}, "must be positive"),
        ({"max_attempts": -1}, "must be positive"),
        ({"escalate": "sometimes"}, "must be one of"),
        ({"escalate": 3}, "must be one of"),
        ({"repro_max_candidates": 0}, "must be between 1 and 5"),
        ({"repro_max_candidates": 6}, "must be between 1 and 5"),
        ({"repro_max_candidates": True}, "must be an integer"),
        ({"repro_max_candidates": "2"}, "must be an integer"),
    ],
)
def test_repair_settings_reject_a_malformed_table(table: dict[str, Any], message: str) -> None:
    with pytest.raises(RepairConfigError, match=message):
        repair_settings({"repair": table})


def test_repair_settings_reject_a_table_that_is_not_a_table() -> None:
    with pytest.raises(ValueError, match="must be a table"):
        repair_settings({"repair": 3})


# --- size limits -----------------------------------------------------------------------------------------------


def test_more_changed_files_than_the_limit_is_refused(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "calculator.py").write_text(FIXED_CALCULATOR, encoding="utf-8")
    for name in ("a", "b", "c", "d", "e"):
        (repo / "tests" / f"test_{name}.py").write_text(f"def test_{name}():\n    assert True\n", encoding="utf-8")

    result = _check(repo, before)

    assert result["passed"] is False
    assert "6 changed files" in result["notes"] and "max_changed_files=5" in result["notes"]


def test_five_changed_files_are_allowed(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "calculator.py").write_text(FIXED_CALCULATOR, encoding="utf-8")
    for name in ("a", "b", "c", "d"):
        (repo / "tests" / f"test_{name}.py").write_text(f"def test_{name}():\n    assert True\n", encoding="utf-8")

    result = _check(repo, before)

    assert result["passed"] is True, result


def test_more_diff_lines_than_the_limit_is_refused(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    _append_lines(repo / "calculator.py", 401)

    result = _check(repo, before)

    assert result["passed"] is False
    assert "max_diff_lines=400" in result["notes"]


def test_a_diff_at_the_line_limit_is_allowed(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    _append_lines(repo / "calculator.py", 400)

    result = _check(repo, before, repair=RepairSettings(max_changed_files=1, max_diff_lines=400))

    assert result["passed"] is True, result


def test_a_binary_file_counts_as_one_file_and_no_lines(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    _append_lines(repo / "calculator.py", 1)
    (repo / "tests" / "fixtures" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x01IEND")

    allowed = _check(repo, before, repair=RepairSettings(max_changed_files=2, max_diff_lines=1))
    refused = _check(repo, before, repair=RepairSettings(max_changed_files=1, max_diff_lines=1))

    assert allowed["passed"] is True, allowed
    assert refused["passed"] is False and "max_changed_files=1" in refused["notes"]


# --- the auto-apply policy before commit -----------------------------------------------------------------------


def _auto_approved_token(db_path: Path, **policy: Any) -> str:
    """Authorize the run under an enabled auto-apply policy (not the human approval of the executor tests)."""
    with connect(db_path) as conn:
        base = {
            **ap.DEFAULT_POLICY,
            "enabled": True,
            "allow_single_model_verification": True,
            "severities": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            "max_findings": 5,
        }
        ap.set_policy(conn, "calc", {**base, **policy}, updated_by="test")
        conn.commit()
    return str(ap.auto_authorize(db_path, project_key="calc", run_id="RUN-EXEC-1")["approval_token"])


def _fix_and_add_a_test(wt_path: Path, finding: dict[str, Any], attempt: int) -> None:
    """A fix of the target file plus a new test: two changed files, both allowed by the red-team scope check."""
    (wt_path / "calculator.py").write_text(FIXED_CALCULATOR, encoding="utf-8")
    (wt_path / "tests").mkdir(exist_ok=True)
    (wt_path / "tests" / "test_calculator.py").write_text(
        "from calculator import divide\n\n\ndef test_divide():\n    assert divide(10, 2) == 5.0\n", encoding="utf-8"
    )


def _execute(db_path: Path, token: str, tmp_path: Path) -> dict[str, Any]:
    return execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_fn=_fix_and_add_a_test,
        happy_test_fn=lambda wt, f, a: (True, "ok"),
        adversarial_test_fn=lambda wt, f, a: (True, "ok"),
        integration_test_fn=lambda wt: (True, "ok"),
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )


def _finding_execution(db_path: Path) -> Any:
    with connect(db_path) as conn:
        return conn.execute(
            "SELECT status, commit_sha, red_team_notes FROM finding_executions WHERE finding_id='F-CALC-1'"
        ).fetchone()


def test_paths_deny_is_refused_before_commit_for_an_auto_approved_execution(tmp_path: Path) -> None:
    repo_dir = tmp_path / "sample_repo"
    head_commit = _create_isolated_git_repo(repo_dir)
    db_path, _ = _setup_project_with_findings(tmp_path, repo_dir, head_commit, [dict(FINDING)])
    token = _auto_approved_token(db_path, paths_deny=["tests/**"])

    result = _execute(db_path, token, tmp_path)

    assert result["verified_finding_ids"] == []
    assert result["rolled_back_finding_ids"] == ["F-CALC-1"]
    worktree = Path(result["worktree_path"])
    assert _git(worktree, "rev-parse", "HEAD").stdout.strip() == head_commit  # nothing was committed
    row = _finding_execution(db_path)
    assert row["status"] == "ROLLED_BACK" and row["commit_sha"] is None
    assert "paths_deny" in str(row["red_team_notes"])
    assert "tests/test_calculator.py" in str(row["red_team_notes"])


def test_policy_max_changed_files_is_refused_before_commit_for_an_auto_approved_execution(tmp_path: Path) -> None:
    repo_dir = tmp_path / "sample_repo"
    head_commit = _create_isolated_git_repo(repo_dir)
    db_path, _ = _setup_project_with_findings(tmp_path, repo_dir, head_commit, [dict(FINDING)])
    token = _auto_approved_token(db_path, max_changed_files=1)

    result = _execute(db_path, token, tmp_path)

    assert result["verified_finding_ids"] == []
    assert result["rolled_back_finding_ids"] == ["F-CALC-1"]
    row = _finding_execution(db_path)
    assert row["status"] == "ROLLED_BACK" and row["commit_sha"] is None
    assert "max_changed_files=1" in str(row["red_team_notes"])


def test_a_human_approved_execution_is_not_held_to_the_auto_apply_policy(tmp_path: Path) -> None:
    repo_dir = tmp_path / "sample_repo"
    head_commit = _create_isolated_git_repo(repo_dir)
    db_path, token = _setup_project_with_findings(tmp_path, repo_dir, head_commit, [dict(FINDING)])

    result = _execute(db_path, token, tmp_path)

    assert result["verified_finding_ids"] == ["F-CALC-1"]
    row = _finding_execution(db_path)
    # The headless flow delivers the verified change on a local review branch (ADR 0012 §8); what matters here is
    # that the auto-apply policy did not turn the human-approved fix into a rollback.
    assert row["status"] == "VERIFIED"


# --- no test skipping ------------------------------------------------------------------------------------------


def test_deleting_a_test_file_is_refused(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "tests" / "test_calculator.py").unlink()

    result = _check(repo, before)

    assert result["passed"] is False
    assert "test file 'tests/test_calculator.py' was deleted" in result["notes"]


@pytest.mark.parametrize(
    "marker, body",
    [
        (
            "@pytest.mark.skip",
            "import pytest\n\n\n@pytest.mark.skip(reason='later')\ndef test_divide():\n    assert True\n",
        ),
        ("pytest.skip(", "import pytest\n\n\ndef test_divide():\n    pytest.skip('later')\n"),
        ("@unittest.skip", "import unittest\n\n\n@unittest.skip('later')\ndef test_divide():\n    assert True\n"),
    ],
)
def test_adding_a_python_skip_marker_is_refused(tmp_path: Path, marker: str, body: str) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "tests" / "test_calculator.py").write_text(body, encoding="utf-8")

    result = _check(repo, before)

    assert result["passed"] is False
    assert marker in result["notes"] and "tests/test_calculator.py" in result["notes"]


@pytest.mark.parametrize(
    "marker, body",
    [
        ("it.skip", "it.skip('divides', () => {\n  expect(divide(10, 2)).toBe(5);\n});\n"),
        ("describe.skip", "describe.skip('calculator', () => {\n  it('divides', () => {});\n});\n"),
        ("test.skip", "test.skip('divides', () => {\n  expect(divide(10, 2)).toBe(5);\n});\n"),
        (".skip(", "context.skip('divides', () => {});\n"),
        ("xit(", "xit('divides', () => {});\n"),
        ("xdescribe(", "xdescribe('calculator', () => {});\n"),
    ],
)
def test_adding_a_javascript_skip_marker_is_refused(tmp_path: Path, marker: str, body: str) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "tests" / "calculator.test.js").write_text(body, encoding="utf-8")

    result = _check(repo, before)

    assert result["passed"] is False
    assert marker in result["notes"] and "tests/calculator.test.js" in result["notes"]


@pytest.mark.parametrize(
    "rel, content",
    [
        ("pytest.ini", "[pytest]\ntestpaths = tests\naddopts = -k nothing\n"),
        ("tox.ini", "[tox]\nenvlist = py311\n"),
        ("setup.cfg", "[tool:pytest]\ntestpaths = tests\n"),
        ("conftest.py", "collect_ignore = ['tests/test_calculator.py']\n"),
        ("jest.config.js", "module.exports = {testPathIgnorePatterns: ['calculator']};\n"),
        ("vitest.config.ts", "export default {test: {include: []}};\n"),
        (".mocharc.json", '{"spec": []}\n'),
    ],
)
def test_changing_a_test_runner_configuration_is_refused(tmp_path: Path, rel: str, content: str) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / rel).write_text(content, encoding="utf-8")

    # The file is inside the scope the fix was given: the runner-configuration rule is what refuses it.
    result = _check(repo, before, allowed_files={"calculator.py", rel})

    assert result["passed"] is False
    assert "test runner configuration" in result["notes"] and rel in result["notes"]


def test_changing_the_pytest_section_of_pyproject_is_refused(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "calc"\n\n[tool.pytest.ini_options]\ntestpaths = ["tests"]\naddopts = "-k nothing"\n',
        encoding="utf-8",
    )

    result = _check(repo, before, allowed_files={"calculator.py", "pyproject.toml"})

    assert result["passed"] is False
    assert "[tool.pytest]" in result["notes"] and "pyproject.toml" in result["notes"]


def test_changing_another_section_of_pyproject_is_allowed(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "calc"\nversion = "1.0"\n\n[tool.pytest.ini_options]\ntestpaths = ["tests"]\n',
        encoding="utf-8",
    )

    result = _check(repo, before, allowed_files={"calculator.py", "pyproject.toml"})

    assert result["passed"] is True, result


def test_changing_the_test_script_of_package_json_is_refused(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "package.json").write_text(
        '{\n  "scripts": {\n    "test": "jest --passWithNoTests"\n  },\n  "jest": {\n'
        '    "testEnvironment": "node"\n  }\n}\n',
        encoding="utf-8",
    )

    result = _check(repo, before, allowed_files={"calculator.py", "package.json"})

    assert result["passed"] is False
    assert '"test"' in result["notes"] and "package.json" in result["notes"]


def test_changing_the_jest_section_of_package_json_is_refused(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "package.json").write_text(
        '{\n  "scripts": {\n    "test": "jest"\n  },\n  "jest": {\n    "testEnvironment": "node",\n'
        '    "testPathIgnorePatterns": ["calculator"]\n  }\n}\n',
        encoding="utf-8",
    )

    result = _check(repo, before, allowed_files={"calculator.py", "package.json"})

    assert result["passed"] is False
    assert '"jest"' in result["notes"] and "package.json" in result["notes"]


def test_changing_another_field_of_package_json_is_allowed(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "package.json").write_text(
        '{\n  "private": true,\n  "scripts": {\n    "test": "jest"\n  },\n  "jest": {\n'
        '    "testEnvironment": "node"\n  }\n}\n',
        encoding="utf-8",
    )

    result = _check(repo, before, allowed_files={"calculator.py", "package.json"})

    assert result["passed"] is True, result


def test_adding_a_test_is_allowed(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "tests" / "test_new.py").write_text("def test_new():\n    assert True\n", encoding="utf-8")

    result = _check(repo, before)

    assert result["passed"] is True, result


def test_changing_an_assertion_is_allowed(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)
    (repo / "tests" / "test_calculator.py").write_text(
        "from calculator import divide\n\n\ndef test_divide():\n    assert divide(9, 3) == 3.0\n", encoding="utf-8"
    )

    result = _check(repo, before)

    assert result["passed"] is True, result


# --- the existing red-team checks ------------------------------------------------------------------------------


def test_existing_red_team_checks_are_unchanged(tmp_path: Path) -> None:
    repo = _worktree(tmp_path)
    before = _snapshot(repo)

    empty = _check(repo, before)
    assert empty["passed"] is False
    assert empty["notes"] == "Red-team check failed: no files were modified for this finding."

    (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
    secret = _check(repo, before)
    assert secret["passed"] is False and "forbidden secret or database file" in secret["notes"]
    (repo / ".env").unlink()

    (repo / "formatter.py").write_text("def greet(name):\n    print('hi')\n    return name\n", encoding="utf-8")
    printed = _check(repo, before, allowed_files={"calculator.py", "formatter.py"})
    assert printed["passed"] is False and "raw print()" in printed["notes"]
    (repo / "formatter.py").write_text("def greet(name: str) -> str:\n    return f'Hello, {name}'\n", encoding="utf-8")

    (repo / "other.py").write_text("x = 1\n", encoding="utf-8")
    scope = _check(repo, before)
    assert scope["passed"] is False and "scope violation" in scope["notes"]
