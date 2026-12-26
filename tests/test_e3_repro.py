"""The E3 repro phase of the repair loop (ADR 0014 §3 E3, step 7).

An eligible finding (E2, its check lists E3, the run's profile lists E3, HIGH or CRITICAL, pytest, a container
runtime, not ``process`` isolation) gets a repro phase before the fix cycle: a writer dispatch adds exactly one new
test file, the program runs it in the container twice (both runs red through their own assertions), another family
reviews that the test checks the claimed defect, and the file's sha256 is pinned. The fix cycle then gains an
acceptance step — green twice, strictly, and the hash unchanged — and the repro test is committed with the fix. When
the phase cannot establish E3, the finding is repaired exactly as today (E2), with the reason recorded.

The repro never runs on the host: a worktree that holds one runs the project's tests with ``require_container``, and
a container that cannot run is an ``ERROR`` result, never a process run. A failed phase attempt rolls back with the
finding's checkpoint, as the fix cycle does. The finding's row becomes ``E3`` with its red and green runs only after
the fix is committed: a finding that gives up stays ``E2`` with no ``repro_json``.

Every model call, test run and container run is faked: the writer and tests through the repair-loop fixtures
(``test_repair_loop``), the container's pytest runs through a fake ``ci_check.RUN`` that writes the prepared JUnit
XML into the worktree, and the repro review through a stand-in for ``RepairWorker._dispatch_repro_review``. No test
starts Docker, pytest or an agent CLI.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import ci_check, executor, repair  # noqa: E402
from agi_maestro.ci_check import DockerRuntime  # noqa: E402
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version  # noqa: E402
from agi_maestro.executor import (  # noqa: E402
    execute_approved_findings,
    start_isolated_execution,
    update_finding_execution_step,
    verify_red_team_diff,
)
from agi_maestro.project_settings import set_settings  # noqa: E402
from agi_maestro.repair import (  # noqa: E402
    REPRO_JUNIT_PREFIX,
    REPRO_JUNIT_SUFFIX,
    REPRO_STILL_RED,
    RepairWorker,
    repro_acceptance,
    repro_file_rel,
    repro_green,
    repro_red,
)
from agi_maestro.repair_settings import RepairSettings  # noqa: E402
from agi_maestro.review import generate_review_report  # noqa: E402
from test_repair_loop import (  # noqa: E402
    FakeTests,
    FakeWriter,
    _approving_review,
    _branch_file,
    _finding,
    _fix_calculator,
    _one,
    _passed,
    _prepare,
    _run,
)

FINDING_ID = "F-CALC-1"
REPRO_REL = repro_file_rel(FINDING_ID)  # tests/test_agimaestro_repro_f-calc-1.py
PYTEST_COMMAND = ["python", "-m", "pytest", "-q"]
REPRO_CLASS = "tests.test_agimaestro_repro_f-calc-1"
REPRO_TEST_NAME = "test_divide_by_zero_raises_value_error"
REPRO_FULL_NAME = f"{REPRO_CLASS}::{REPRO_TEST_NAME}"

REPRO_TEST = (
    "from calculator import divide\n"
    "\n"
    "\n"
    "def test_divide_by_zero_raises_value_error() -> None:\n"
    "    try:\n"
    "        divide(1, 0)\n"
    "    except ValueError:\n"
    "        return\n"
    "    raise AssertionError('divide by zero must raise ValueError')\n"
)

REVIEWER = "fake:reviewer-1"


# --- fakes -----------------------------------------------------------------------------------------


def _case(name: str, kind: str = "passed") -> str:
    """One testcase of the repro's own module, with the prepared outcome."""
    body = {
        "passed": "",
        "failure": '<failure message="AssertionError">assert 1 == 2</failure>',
        "error": '<error message="ImportError">No module named \'missing\'</error>',
        "skipped": '<skipped message="skipped" />',
    }[kind]
    return f'<testcase classname="{REPRO_CLASS}" name="{name}">{body}</testcase>'


def _junit(
    *,
    names: list[tuple[str, str]] | None = None,
    passed: int = 1,
    failures: int = 0,
    errors: int = 0,
    skipped: int = 0,
    root: str = "testsuite",
) -> str:
    """A pytest JUnit XML report with the prepared testcases.

    ``names`` replaces the default set: a list of ``(name, kind)`` pairs, where ``kind`` is ``passed``, ``failure``,
    ``error`` or ``skipped``. The default is one passed repro test plus the prepared counts.
    """
    if names is None:
        names = [(REPRO_TEST_NAME, "passed")] * passed
        names += [(f"test_repro_defect_{index}", "failure") for index in range(failures)]
        names += [(f"test_repro_error_{index}", "error") for index in range(errors)]
        names += [(f"test_repro_skipped_{index}", "skipped") for index in range(skipped)]
    cases = "".join(_case(name, kind) for name, kind in names)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<{root} name="pytest" tests="{len(names)}">{cases}</{root}>'
    )


# The repro test fails on the unfixed code and passes on the fixed one: the same test name in both reports.
RED_JUNIT = _junit(names=[(REPRO_TEST_NAME, "failure")])
GREEN_JUNIT = _junit(names=[(REPRO_TEST_NAME, "passed")])
ERROR_JUNIT = _junit(names=[(REPRO_TEST_NAME, "error")])
SKIPPED_JUNIT = _junit(names=[(REPRO_TEST_NAME, "skipped")])
EMPTY_JUNIT = _junit(names=[])
WRONG_ROOT_JUNIT = _junit(names=[(REPRO_TEST_NAME, "passed")], root="ok")


class FakeContainerPytest:
    """A stand-in for ``ci_check.RUN`` that answers the container's pytest runs.

    Each scripted item is ``(exit_code, junit_text)`` or ``(exit_code, junit_text, age_seconds)``; ``junit_text`` of
    ``None`` writes no report at all, and ``age_seconds`` backdates the report's mtime (a stale report). A ``docker
    run`` writes the prepared JUnit XML into the worktree it is given through the ``-v <worktree>:/work`` mount (as
    pytest would) under the ``--junitxml`` name the command asks for, and answers with the prepared exit code. When
    the script is exhausted it answers green, so a test that only needs the phase to be red scripts exactly the red
    runs. Every other call fails closed.
    """

    def __init__(self, script: list[tuple[Any, ...]]) -> None:
        self.script = list(script)
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], *, timeout: float = 60, cwd: str | None = None,
                 env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        if cmd[1:2] == ["run"] and not any(arg.startswith("--junitxml=") for arg in cmd):
            # The project's full test run (the control plane's run at delivery): it is not a repro run, so it takes
            # nothing from the repro script and passes.
            return subprocess.CompletedProcess(cmd, 0, stdout="1 passed")
        if cmd[1:2] == ["run"]:
            item = self.script.pop(0) if self.script else (0, GREEN_JUNIT)
            exit_code, junit = item[0], item[1]
            age = item[2] if len(item) > 2 else None
            if junit is not None:
                path = self._worktree(cmd) / self._junit_name(cmd)
                path.write_text(junit, encoding="utf-8")
                if age is not None:
                    stamp = time.time() - age
                    os.utime(path, (stamp, stamp))
            return subprocess.CompletedProcess(cmd, exit_code, stdout="1 failed" if exit_code else "1 passed")
        if cmd[1:2] == ["kill"]:
            return subprocess.CompletedProcess(cmd, 0)
        if cmd[1:3] == ["image", "inspect"] or cmd[1:2] == ["build"]:
            # The container runner first makes sure the project's dependency image exists: it does here.
            return subprocess.CompletedProcess(cmd, 0, stdout="sha256:fake-image\n")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=f"unexpected call: {cmd}")

    def repro_runs(self) -> list[list[str]]:
        """The repro's own ``docker run`` calls; the image check and the delivery's full test run are left out."""
        return [call for call in self.calls if call[1:2] == ["run"] and REPRO_REL in call]

    @staticmethod
    def _junit_name(cmd: list[str]) -> str:
        """The report name the run asks pytest for (``--junitxml=<name>``)."""
        for arg in cmd:
            if arg.startswith("--junitxml="):
                return arg.split("=", 1)[1]
        raise AssertionError(f"the repro run has no --junitxml argument: {cmd}")

    @staticmethod
    def _worktree(cmd: list[str]) -> Path:
        """The host worktree the run mounts at /work (``-v C:\\x\\y:/work`` -> ``C:\\x\\y``)."""
        mount = cmd[cmd.index("-v") + 1]
        return Path(mount.rsplit(":", 1)[0])


def _fake_reviewer(script: list[dict[str, Any]] | None = None) -> Any:
    """A stand-in for the repro review: records the findings and paths it judged, answers from the script."""
    calls: list[dict[str, Any]] = []

    def review(self: Any, finding: dict[str, Any], repro_rel: str, *, outcome: Any) -> dict[str, Any]:
        calls.append({"finding_id": finding["finding_id"], "path": repro_rel})
        if script:
            return dict(script.pop(0))
        return {"approved": True, "verdict": "approve", "reviewer": REVIEWER, "reason": "checks the claimed defect"}

    review.calls = calls  # type: ignore[attr-defined]
    return review


def _symlinks_supported(tmp_path: Path) -> bool:
    """Whether this platform lets the test create a symlink (Windows needs developer mode or admin)."""
    target = tmp_path / "link-probe-target"
    target.write_text("probe", encoding="utf-8")
    link = tmp_path / "link-probe"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        return False
    finally:
        try:
            link.unlink()
        except OSError:
            pass
    return True


# --- fixtures -----------------------------------------------------------------------------------------


def _e3_finding(**overrides: Any) -> dict[str, Any]:
    """The finding the E3 tests repair: an E2 agent finding of a check whose catalog evidence lists E3."""
    finding = _finding(FINDING_ID, "calculator.py", severity="HIGH")
    finding["check_id"] = "BUG-LOGIC"  # BUG-LOGIC: evidence E2, E3; an agent's finding is E2
    finding.update(overrides)
    return finding


def _set_run_profile(db_path: Path, profile: str | None) -> None:
    """The resolved profile the run records (migration 16): what the eligibility gate reads the evidence from."""
    if profile is None:
        with connect(db_path) as conn:
            conn.execute("UPDATE audit_runs SET profile_json=NULL WHERE run_id='RUN-EXEC-1'")
            conn.commit()
        return
    from agi_maestro.audit_catalog import resolve_profile

    with connect(db_path) as conn:
        conn.execute(
            "UPDATE audit_runs SET profile_json=? WHERE run_id='RUN-EXEC-1'",
            (json.dumps(resolve_profile(profile)),),
        )
        conn.commit()


def _configure_project(db_path: Path, *, test_command: list[str] | None = PYTEST_COMMAND,
                       test_isolation: str | None = None) -> None:
    with connect(db_path) as conn:
        if test_command is None:
            set_settings(conn, "calc", clear_test_command=True)
        else:
            set_settings(conn, "calc", test_command=test_command)
        if test_isolation is not None:
            set_settings(conn, "calc", test_isolation=test_isolation)
        conn.commit()


def _fake_container(monkeypatch: pytest.MonkeyPatch, container: FakeContainerPytest) -> None:
    """Make the container runner reachable and answer through ``container``."""
    monkeypatch.delenv(ci_check.SKIP_DOCKER_ENV, raising=False)
    monkeypatch.setattr(ci_check, "RUN", container)
    monkeypatch.setattr(
        ci_check, "docker_runtime",
        lambda *, refresh=False: DockerRuntime(command=["docker"], server_version="27.0.0"),
    )


def _setup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    finding: dict[str, Any],
    *,
    container: FakeContainerPytest | None,
    profile: str | None = "pre-release",
    test_command: list[str] | None = PYTEST_COMMAND,
    test_isolation: str | None = None,
) -> tuple[Path, str, Path]:
    """An E3-shaped run: the project configured for pytest, the run's profile listing E3, and a fake container."""
    db_path, token, repo, _base = _prepare(tmp_path, [finding])
    _configure_project(db_path, test_command=test_command, test_isolation=test_isolation)
    _set_run_profile(db_path, profile)
    if container is not None:
        _fake_container(monkeypatch, container)
    return db_path, token, repo


def _write_repro(worktree: Path) -> None:
    (worktree / "tests").mkdir(exist_ok=True)
    (worktree / REPRO_REL).write_bytes(REPRO_TEST.encode("utf-8"))  # bytes: no newline translation


def _write_repro_and_touch_another_file(worktree: Path) -> None:
    _write_repro(worktree)
    (worktree / "formatter.py").write_text("def greet(name):\n    return 'tampered'\n", encoding="utf-8")


def _fix_calculator_and_edit_repro(worktree: Path) -> None:
    _fix_calculator(worktree)
    (worktree / REPRO_REL).write_bytes((REPRO_TEST + "# edited\n").encode("utf-8"))


def _branch_has(repo: Path, branch: str, rel_path: str) -> bool:
    """Whether the delivered review branch holds a file (the worktree is gone once the branch exists)."""
    proc = subprocess.run(
        ["git", "-C", str(repo), "show", f"{branch}:{rel_path}"], capture_output=True, text=True
    )
    return proc.returncode == 0


def _checkpoints_with(tmp_path: Path, rel: str) -> list[Path]:
    """The checkpoint manifests of the execution that hold ``rel`` among their files."""
    out = []
    for manifest in tmp_path.glob("checkpoints/*/CHK-*/checkpoint.json"):
        if rel in json.loads(manifest.read_text(encoding="utf-8")).get("files", {}):
            out.append(manifest)
    return out


def _run_with_setup(
    tmp_path: Path,
    db_path: Path,
    token: str,
    *,
    writer: FakeWriter,
    tests: FakeTests,
    setup: Any,
    settings: RepairSettings | None = None,
) -> dict[str, Any]:
    """Run the execution with a repair worker whose worktree ``setup`` prepares before the worker is built."""

    def factory(session: dict[str, Any]) -> RepairWorker:
        worktree = Path(str(session["worktree_path"]))
        setup(worktree)
        return RepairWorker(
            db_path,
            run_id=str(session["run_id"]),
            exec_id=str(session["exec_id"]),
            worktree=worktree,
            settings=settings or RepairSettings(),
            dispatch=writer,
            run_tests=tests,
            clock=lambda: 0.0,
            review_fn=_approving_review,
            checkpoints_root=tmp_path / "checkpoints",
        )

    return execute_approved_findings(
        db_path,
        project_key="calc",
        approval_token=token,
        remediation_factory=factory,
        worktrees_root=tmp_path / "worktrees",
        checkpoints_root=tmp_path / "checkpoints",
        quarantine_root=tmp_path / "quarantine",
        min_free_mb=1,
    )


# --- the red and green decisions -----------------------------------------------------------------------


def test_red_requires_exit_one_a_failure_and_no_error() -> None:
    red = {"status": "FAILED", "exit_code": 1}
    assert repro_red(red, {"readable": True, "root": "testsuite", "failures": ["a"], "errors": []})
    assert not repro_red({**red, "exit_code": 2}, {"readable": True, "root": "testsuite", "failures": ["a"],
                                                   "errors": []})
    assert not repro_red(
        {"status": "TIMEOUT", "exit_code": None},
        {"readable": True, "root": "testsuite", "failures": ["a"], "errors": []},
    )
    assert not repro_red(red, {"readable": True, "root": "testsuite", "failures": [], "errors": ["a"]})
    assert not repro_red(red, {"readable": False, "root": "", "failures": [], "errors": []})
    assert not repro_red({**red, "exit_code": 0}, {"readable": True, "root": "testsuite", "failures": ["a"],
                                                   "errors": []})
    # The root element must be a JUnit report's.
    assert not repro_red(red, {"readable": True, "root": "ok", "failures": ["a"], "errors": []})


def test_green_requires_exit_zero_a_passed_testcase_and_no_skip_failure_or_error() -> None:
    green = {"status": "PASSED", "exit_code": 0}
    red_runs = [{"failed_tests": [REPRO_FULL_NAME]}]
    assert repro_green(green, {"readable": True, "root": "testsuite", "failures": [], "errors": [],
                               "skipped": [], "passed": [REPRO_FULL_NAME]}, red_runs)
    assert not repro_green(green, {"readable": True, "root": "testsuite", "failures": ["a"], "errors": [],
                                   "skipped": [], "passed": [REPRO_FULL_NAME]}, red_runs)
    assert not repro_green(green, {"readable": True, "root": "testsuite", "failures": [], "errors": ["a"],
                                   "skipped": [], "passed": [REPRO_FULL_NAME]}, red_runs)
    assert not repro_green(green, {"readable": False, "root": "", "failures": [], "errors": [], "skipped": [],
                                   "passed": []}, red_runs)
    assert not repro_green({**green, "exit_code": 1}, {"readable": True, "root": "testsuite", "failures": [],
                                                       "errors": [], "skipped": [],
                                                       "passed": [REPRO_FULL_NAME]}, red_runs)
    assert not repro_green(
        {"status": "TIMEOUT", "exit_code": None},
        {"readable": True, "root": "testsuite", "failures": [], "errors": [], "skipped": [],
         "passed": [REPRO_FULL_NAME]},
        red_runs,
    )


def test_a_skipped_testcase_is_not_green(tmp_path: Path) -> None:
    path = tmp_path / "skipped.xml"
    path.write_text(SKIPPED_JUNIT, encoding="utf-8")
    report = repair._junit_report(path)
    assert report["skipped"] == [REPRO_FULL_NAME]
    assert not repro_green({"status": "PASSED", "exit_code": 0}, report, [{"failed_tests": [REPRO_FULL_NAME]}])


def test_zero_testcases_are_not_green(tmp_path: Path) -> None:
    path = tmp_path / "empty.xml"
    path.write_text(EMPTY_JUNIT, encoding="utf-8")
    report = repair._junit_report(path)
    assert report["readable"] is True and report["passed"] == []
    assert not repro_green({"status": "PASSED", "exit_code": 0}, report, [{"failed_tests": [REPRO_FULL_NAME]}])


def test_a_wrong_root_tag_is_not_green(tmp_path: Path) -> None:
    path = tmp_path / "wrong-root.xml"
    path.write_text(WRONG_ROOT_JUNIT, encoding="utf-8")
    report = repair._junit_report(path)
    assert report["root"] == "ok"
    assert not repro_green({"status": "PASSED", "exit_code": 0}, report, [{"failed_tests": [REPRO_FULL_NAME]}])


def test_a_red_test_name_missing_from_the_green_run_is_not_green() -> None:
    green = {"status": "PASSED", "exit_code": 0}
    junit = {"readable": True, "root": "testsuite", "failures": [], "errors": [], "skipped": [],
             "passed": ["tests.test_other::test_something_else"]}
    assert not repro_green(green, junit, [{"failed_tests": [REPRO_FULL_NAME]}])


def test_the_junit_report_names_failing_passed_and_skipped_tests(tmp_path: Path) -> None:
    path = tmp_path / "report.xml"
    path.write_text(
        _junit(names=[(REPRO_TEST_NAME, "passed"), ("test_a", "failure"), ("test_b", "error"),
                      ("test_c", "skipped")]),
        encoding="utf-8",
    )
    report = repair._junit_report(path)
    assert report["readable"] is True and report["root"] == "testsuite"
    assert report["failures"] == [f"{REPRO_CLASS}::test_a"]
    assert report["errors"] == [f"{REPRO_CLASS}::test_b"]
    assert report["skipped"] == [f"{REPRO_CLASS}::test_c"]
    assert report["passed"] == [f"{REPRO_CLASS}::{REPRO_TEST_NAME}"]
    path.write_text("not xml at all <", encoding="utf-8")
    assert repair._junit_report(path)["readable"] is False
    assert repair._junit_report(tmp_path / "missing.xml")["readable"] is False


def test_a_skip_element_outside_a_testcase_is_not_green(tmp_path: Path) -> None:
    path = tmp_path / "report.xml"
    path.write_text(
        '<?xml version="1.0" encoding="utf-8"?><testsuite name="pytest"><skipped /></testsuite>',
        encoding="utf-8",
    )
    report = repair._junit_report(path)
    assert report["skipped"] == ["<skipped>"]
    assert not repro_green({"status": "PASSED", "exit_code": 0}, report, [])


# --- eligibility ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("finding_kwargs", "db_evidence_class", "profile", "test_command", "test_isolation", "with_container",
     "reason_part"),
    [
        pytest.param({}, "E1", "pre-release", PYTEST_COMMAND, None, True, "not E2", id="not-e2"),
        pytest.param({"check_id": "SEC-EXPOSURE"}, None, "pre-release", PYTEST_COMMAND, None, True,
                     "does not list E3", id="check-without-e3"),
        pytest.param({}, None, "standard", PYTEST_COMMAND, None, True, "does not list E3 in its evidence",
                     id="profile-without-e3"),
        pytest.param({}, None, None, PYTEST_COMMAND, None, True, "no resolved profile", id="no-profile"),
        pytest.param({"severity": "MEDIUM"}, None, "pre-release", PYTEST_COMMAND, None, True,
                     "the severity is MEDIUM", id="medium"),
        pytest.param({}, None, "pre-release", ["npm", "test"], None, True, "E3 supports pytest only for now",
                     id="no-pytest"),
        pytest.param({}, None, "pre-release", None, None, True, "no test command", id="no-test-command"),
        pytest.param({}, None, "pre-release", PYTEST_COMMAND, None, False, "no container runtime is reachable",
                     id="no-container"),
        pytest.param({}, None, "pre-release", PYTEST_COMMAND, "process", True, "test_isolation is process",
                     id="process-isolation"),
    ],
)
def test_an_ineligible_finding_is_repaired_as_today_with_the_reason_recorded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    finding_kwargs: dict[str, Any],
    db_evidence_class: str | None,
    profile: str | None,
    test_command: list[str] | None,
    test_isolation: str | None,
    with_container: bool,
    reason_part: str,
) -> None:
    container = FakeContainerPytest([]) if with_container else None
    db_path, token, _repo = _setup(
        tmp_path, monkeypatch, _e3_finding(**finding_kwargs),
        container=container, profile=profile, test_command=test_command, test_isolation=test_isolation,
    )
    if db_evidence_class is not None:
        # The evidence class is the program's (the check and the source decide it), so a stored E1 finding is what
        # the gate reads: an E1 finding is not E2, whatever the check lists.
        with connect(db_path) as conn:
            conn.execute(
                "UPDATE findings SET evidence_class=? WHERE finding_id=?", (db_evidence_class, FINDING_ID)
            )
            conn.commit()

    result = _run(tmp_path, db_path, token, writer=FakeWriter([{"edit": _fix_calculator}]),
                  tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == [FINDING_ID]
    # Today's path, with no repro dispatch and no container run: the writer fixed it on the first attempt.
    record = _one(
        db_path,
        "SELECT status, attempts_json, e3_json FROM finding_repair_records WHERE finding_id=?",
        FINDING_ID,
    )
    assert record[0] == "VERIFIED"
    attempts = json.loads(record[1])
    assert [a["outcome"] for a in attempts] == ["VERIFIED"]
    e3 = json.loads(record[2])
    assert e3["eligible"] is False and reason_part in e3["reason"]
    assert "repro" not in e3
    stored_class, stored_repro = _one(
        db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID
    )
    assert stored_class != "E3" and stored_repro is None
    if container is not None:
        # No repro ran: the control plane may still run the project's own tests in the container at delivery,
        # but nothing ran the repro's JUnit command.
        assert not any(REPRO_JUNIT_PREFIX in " ".join(call) for call in container.calls)


# --- the repro phase -----------------------------------------------------------------------------------


def test_an_eligible_finding_gets_a_red_repro_and_becomes_e3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reviewer = _fake_reviewer()
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", reviewer)
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    held: list[bool] = []

    def fix_and_look_at_the_checkpoint(worktree: Path) -> None:
        held.append(bool(_checkpoints_with(tmp_path, REPRO_REL)))
        _fix_calculator(worktree)

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _write_repro}, {"edit": fix_and_look_at_the_checkpoint}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == [FINDING_ID]
    # The red and green runs: two red in the phase, two green in the fix cycle's e3 step.
    assert len(container.repro_runs()) == 4
    for cmd in container.repro_runs():
        assert REPRO_REL in cmd
        name = FakeContainerPytest._junit_name(cmd)
        assert name.startswith(REPRO_JUNIT_PREFIX) and name.endswith(REPRO_JUNIT_SUFFIX)
        assert len(name) == len(REPRO_JUNIT_PREFIX) + 32 + len(REPRO_JUNIT_SUFFIX)
    assert [call["path"] for call in reviewer.calls] == [REPRO_REL]  # the review, before the fix
    # The finding is E3 with the pinned repro evidence, written only once the fix was committed.
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E3"
    repro = json.loads(row[1])
    assert repro["path"] == REPRO_REL
    assert repro["hash"] == hashlib.sha256(REPRO_TEST.encode("utf-8")).hexdigest()
    assert [run["exit_code"] for run in repro["red"]] == [1, 1]
    assert all(run["failed_tests"] for run in repro["red"])
    assert [run["exit_code"] for run in repro["green"]] == [0, 0]
    assert repro["reviewer"] == REVIEWER
    # The eligibility record says established, and carries the repro the phase pinned with its green runs.
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert e3["eligible"] is True and e3["reason"] == ""
    assert e3["repro"]["path"] == REPRO_REL and e3["repro"]["hash"] == repro["hash"]
    assert len(e3["repro"]["red"]) == 2
    assert [run["exit_code"] for run in e3["repro"]["green"]] == [0, 0]
    # The checkpoint the fix cycle would roll back to held the repro file, and it is gone once the execution is over.
    assert held == [True]
    assert not _checkpoints_with(tmp_path, REPRO_REL)
    # The delivered branch carries the repro test, unchanged.
    assert _branch_file(repo, result["review"]["branch"], REPRO_REL) == REPRO_TEST
    # The accepted attempt records the green runs.
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0]
    )
    assert [a["outcome"] for a in attempts] == ["VERIFIED"]
    assert [run["exit_code"] for run in attempts[0]["repro_green"]] == [0, 0]
    # The report says the finding was reproduced.
    report = generate_review_report(db_path, project_key="calc", run_id="RUN-EXEC-1")
    assert f"**Reproduced:** `{REPRO_REL}`: red twice before the fix, green twice after" in report


def test_the_repro_prompt_and_the_fix_prompt_say_what_each_phase_must_do(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer = FakeWriter([{"edit": _write_repro}, {"edit": _fix_calculator}])
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    repro_prompt = writer.calls[0]["prompt"]
    assert REPRO_REL in repro_prompt and "EXACTLY ONE new file" in repro_prompt
    assert "file tools only" in repro_prompt
    assert _finding(FINDING_ID, "calculator.py")["impact"] in repro_prompt  # the finding's claim is data
    fix_prompt = writer.calls[1]["prompt"]
    assert REPRO_REL in fix_prompt and "NEVER change" in fix_prompt


def test_the_repro_phase_must_add_exactly_one_new_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    writer = FakeWriter(
        [{"edit": _write_repro_and_touch_another_file}, {"edit": _write_repro}, {"edit": _fix_calculator}]
    )
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(tmp_path, db_path, token, writer=writer, tests=FakeTests([_passed(), _passed()]))

    assert result["status"] == "COMPLETED"
    assert len(writer.calls) == 3
    assert "must change no other file" in writer.calls[1]["prompt"]
    # The tampered file was rolled back: the delivered branch holds the clean formatter.
    assert "tampered" not in _branch_file(_repo, result["review"]["branch"], "formatter.py")
    # The red runs happened once the diff was exactly the repro file: two red in the phase (attempt 2), then the
    # two green runs of the fix cycle. The tampered attempt never reached the container.
    assert len(container.repro_runs()) == 4


@pytest.mark.parametrize(("exit_code", "junit"), [
    pytest.param(2, ERROR_JUNIT, id="collection-error"),
    pytest.param(1, ERROR_JUNIT, id="error-element"),
])
def test_a_collection_error_or_an_error_element_is_not_red(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exit_code: int, junit: str
) -> None:
    reviewer = _fake_reviewer()
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", reviewer)
    # One run per attempt: the first run is not red, so the attempt stops there. Both candidates' attempts fail, so
    # E3 is not established and the finding is repaired as today (E2).
    container = FakeContainerPytest([(exit_code, junit)] * 4)
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _write_repro}] * 4 + [{"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    assert result["status"] == "COMPLETED"
    record = _one(
        db_path,
        "SELECT status, e3_json FROM finding_repair_records WHERE finding_id=?",
        FINDING_ID,
    )
    assert record[0] == "VERIFIED"
    e3 = json.loads(record[1])
    assert e3["eligible"] is False and "not red" in e3["reason"]
    assert "assertion" in e3["reason"]  # an import, collection or fixture error is not red
    assert _one(db_path, "SELECT evidence_class FROM findings WHERE finding_id=?", FINDING_ID)[0] == "E2"
    assert reviewer.calls == []  # a repro that never ran red is never reviewed


def test_one_red_and_one_green_run_is_not_red(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    # Flaky: each attempt's first run is red, its second green. Both candidates' attempts fail, so the phase gives up.
    container = FakeContainerPytest(
        [(1, RED_JUNIT), (0, GREEN_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT)] * 2
    )
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _write_repro}] * 4 + [{"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    assert result["status"] == "COMPLETED"
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert e3["eligible"] is False and "not red" in e3["reason"]
    assert _one(db_path, "SELECT evidence_class FROM findings WHERE finding_id=?", FINDING_ID)[0] == "E2"


def test_a_rejected_repro_review_is_not_established_and_the_finding_is_still_repaired(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reviewer = _fake_reviewer([
        {"approved": False, "verdict": "reject", "reviewer": REVIEWER, "reason": "the test asserts False"},
    ] * 4)
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", reviewer)
    container = FakeContainerPytest([(1, RED_JUNIT)] * 8)
    db_path, token, repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _write_repro}] * 4 + [{"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == [FINDING_ID]  # the finding is not given up because of the repro
    assert [call["path"] for call in reviewer.calls] == [REPRO_REL] * 4
    e3 = json.loads(_one(db_path, "SELECT e3_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0])
    assert e3["eligible"] is False and "asserts False" in e3["reason"]
    assert _one(db_path, "SELECT evidence_class FROM findings WHERE finding_id=?", FINDING_ID)[0] == "E2"
    # The rejected repro file was rolled back: the delivered branch holds no repro at all.
    assert not _branch_has(repo, result["review"]["branch"], REPRO_REL)


# --- rollback and isolation ----------------------------------------------------------------------------


def test_a_repro_attempt_that_replaces_a_file_with_a_link_outside_the_worktree_is_rolled_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not _symlinks_supported(tmp_path):
        pytest.skip("this platform cannot create symlinks")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")

    def replace_with_link(worktree: Path) -> None:
        (worktree / "calculator.py").unlink()
        os.symlink(outside, worktree / "calculator.py")

    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": replace_with_link}, {"edit": _write_repro}, {"edit": _fix_calculator}]),
        tests=FakeTests([_passed(), _passed()]),
    )

    assert result["status"] == "COMPLETED"
    # The link was removed, never written through: the file outside the worktree is untouched.
    assert outside.read_text(encoding="utf-8") == "outside\n"
    # The checkpoint put the replaced file back, so the delivered fix starts from the original calculator.
    assert "def divide" in _branch_file(repo, result["review"]["branch"], "calculator.py")


def test_a_link_the_worktree_already_holds_survives_a_failed_repro_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not _symlinks_supported(tmp_path):
        pytest.skip("this platform cannot create symlinks")
    seen: dict[str, bool] = {}

    def add_repo_link(worktree: Path) -> None:
        os.symlink("calculator.py", worktree / "calculator_link.py")

    def check_link_then_write_repro(worktree: Path) -> None:
        seen["link"] = (worktree / "calculator_link.py").is_symlink()
        _write_repro(worktree)

    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run_with_setup(
        tmp_path, db_path, token,
        writer=FakeWriter([
            {"edit": _write_repro_and_touch_another_file},  # a failed attempt: the diff is not one new file
            {"edit": check_link_then_write_repro},
            {"edit": _fix_calculator},
        ]),
        tests=FakeTests([_passed(), _passed()]),
        setup=add_repo_link,
    )

    assert result["status"] == "COMPLETED"
    # The isolation check removes every link it finds, the repository's own included; the checkpoint restore puts
    # the recorded link back, so the next attempt still sees it.
    assert seen["link"] is True


# --- persistence ---------------------------------------------------------------------------------------


def test_a_finding_that_gives_up_after_an_established_repro_stays_e2_without_repro_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    # Two red runs establish the repro; then every fix attempt's repro runs are red again: two candidates, two
    # attempts each, two runs per attempt.
    container = FakeContainerPytest([(1, RED_JUNIT)] * 10)
    db_path, token, repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter(
            [{"edit": _write_repro}] + [{"edit": _fix_calculator} for _ in range(4)]
        ),
        tests=FakeTests([_passed() for _ in range(5)]),
        settings=RepairSettings(escalate="never"),
    )

    assert result["status"] == "ROLLED_BACK"
    record = _one(
        db_path,
        "SELECT status, attempts_json, e3_json FROM finding_repair_records WHERE finding_id=?",
        FINDING_ID,
    )
    attempts = json.loads(record[1])
    assert [a["outcome"] for a in attempts] == [REPRO_STILL_RED] * 4
    assert REPRO_REL in attempts[0]["reason"]
    # The finding stays E2 with no repro evidence: the fix never verified, so E3 was never stored.
    row = _one(db_path, "SELECT evidence_class, repro_json FROM findings WHERE finding_id=?", FINDING_ID)
    assert row[0] == "E2" and row[1] is None
    # The repair record keeps the repro the phase established, with its red runs and no green run.
    e3 = json.loads(record[2])
    assert e3["eligible"] is True
    assert e3["repro"]["path"] == REPRO_REL
    assert len(e3["repro"]["red"]) == 2 and "green" not in e3["repro"]
    # The report says nothing about a repro: the finding is not E3.
    report = generate_review_report(db_path, project_key="calc", run_id="RUN-EXEC-1")
    assert "Reproduced" not in report
    # Nothing was committed: no review branch at all, or one that holds no repro and no fix.
    review = result.get("review")
    assert review is None or not _branch_has(repo, review["branch"], REPRO_REL)


def _worker_for_a_started_execution(
    tmp_path: Path, db_path: Path, token: str, *, escalate: str = "never"
) -> tuple[RepairWorker, Path, dict[str, Any]]:
    """A repair worker on a started execution's worktree, with the finding it repairs (no model call is made)."""
    session = start_isolated_execution(
        db_path,
        project_key="calc",
        approval_token=token,
        worktrees_root=tmp_path / "worktrees",
        min_free_mb=1,
    )
    worktree = Path(str(session["worktree_path"]))
    worker = RepairWorker(
        db_path,
        run_id=str(session["run_id"]),
        exec_id=str(session["exec_id"]),
        worktree=worktree,
        settings=RepairSettings(escalate=escalate),
        dispatch=FakeWriter([]),
        run_tests=FakeTests([]),
        clock=lambda: 0.0,
        review_fn=_approving_review,
        checkpoints_root=tmp_path / "checkpoints",
    )
    return worker, worktree, _e3_finding()


def test_a_give_up_after_an_established_repro_rolls_back_to_the_checkpoint_before_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker's own give-up rolls back to the checkpoint from before its repro (ADR 0016 §0).

    The fix cycle's checkpoint holds the repro test, so a give-up that relied on it alone left the repro in the
    worktree. The worker rolls back to ``repro_base_checkpoint`` itself, which is the executor's checkpoint from
    before the phase.
    """
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=None)
    worker, worktree, finding = _worker_for_a_started_execution(tmp_path, db_path, token)
    base = worker._checkpoint(FINDING_ID)  # the executor's checkpoint, taken before the repro phase
    _write_repro(worktree)  # the repro phase's file
    worker._become_e3(
        finding,
        {
            "path": REPRO_REL,
            "hash": "0" * 64,
            "red": [],
            "writer": "fake:writer-1",
            "reviewer": REVIEWER,
            "review_verdict": "approve",
        },
    )
    worker._retake_checkpoint(FINDING_ID)  # the fix cycle's checkpoint, taken after the repro
    assert (worktree / REPRO_REL).is_file()
    assert worker._repro_base_checkpoint(FINDING_ID) == base

    result = worker._give_up(finding, [], "every candidate gave up")

    assert result["status"] == "ROLLED_BACK"
    # The repro test is gone: the worktree is back at the checkpoint from before the phase.
    assert not (worktree / REPRO_REL).exists()


def test_a_needs_escalation_after_an_established_repro_rolls_back_to_the_checkpoint_before_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`escalate = "ask"` leaves the finding for the user and still rolls back past the repro (ADR 0016 §0).

    The finding is not fixed, so the repro test the phase pinned goes with it: the worktree is back at the checkpoint
    from before the phase, and the record says the finding needs escalation.
    """
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=None)
    worker, worktree, finding = _worker_for_a_started_execution(tmp_path, db_path, token, escalate="ask")
    base = worker._checkpoint(FINDING_ID)  # the executor's checkpoint, taken before the repro phase
    _write_repro(worktree)  # the repro phase's file
    worker._become_e3(
        finding,
        {
            "path": REPRO_REL,
            "hash": "0" * 64,
            "red": [],
            "writer": "fake:writer-1",
            "reviewer": REVIEWER,
            "review_verdict": "approve",
        },
    )
    worker._retake_checkpoint(FINDING_ID)  # the fix cycle's checkpoint, taken after the repro
    assert (worktree / REPRO_REL).is_file()
    assert worker._repro_base_checkpoint(FINDING_ID) == base

    result = worker._give_up(finding, [], "every candidate gave up")

    assert result["status"] == "NEEDS_ESCALATION"
    # The repro test is gone: the worktree is back at the checkpoint from before the phase.
    assert not (worktree / REPRO_REL).exists()
    record = _one(db_path, "SELECT status FROM finding_repair_records WHERE finding_id=?", FINDING_ID)
    assert record[0] == "NEEDS_ESCALATION"


def test_a_pending_record_that_failed_to_store_still_rolls_back_to_the_in_memory_base(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row that never got the pending record keeps the base in memory, and the give-up uses it (ADR 0016 §0).

    The write fails, so the row keeps neither ``repro_pending_json`` nor ``repro_base_checkpoint``, and its
    ``checkpoint_path`` names a manifest that is gone: only the worker's own copy of the pre-repro checkpoint is
    left, and the give-up rolls back to it.
    """
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=None)
    worker, worktree, finding = _worker_for_a_started_execution(tmp_path, db_path, token)
    base = worker._checkpoint(FINDING_ID)  # the executor's checkpoint, taken before the repro phase
    _write_repro(worktree)  # the repro phase's file

    def failing_connect(*args: Any, **kwargs: Any) -> Any:
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as patch:
        patch.setattr(repair, "connect", failing_connect)
        worker._become_e3(
            finding,
            {
                "path": REPRO_REL,
                "hash": "0" * 64,
                "red": [],
                "writer": "fake:writer-1",
                "reviewer": REVIEWER,
                "review_verdict": "approve",
            },
        )

    assert worker._pending_stored[FINDING_ID] is False
    assert worker._repro_base[FINDING_ID] == base
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE finding_executions SET checkpoint_path=? WHERE finding_id=?",
            (str(tmp_path / "gone" / "checkpoint.json"), FINDING_ID),
        )
        conn.commit()
    worker._retake_checkpoint(FINDING_ID)  # the fix cycle's checkpoint, taken after the repro
    assert (worktree / REPRO_REL).is_file()
    assert worker._repro_base_checkpoint(FINDING_ID) == base

    result = worker._give_up(finding, [], "every candidate gave up")

    assert result["status"] == "ROLLED_BACK"
    # The repro test is gone: the in-memory base rolled the worktree back past the phase.
    assert not (worktree / REPRO_REL).exists()


def test_a_give_up_without_a_pinned_repro_leaves_the_worktree_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A worker that pinned no repro has no checkpoint from before one, so its give-up behaves as today."""
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=None)
    worker, worktree, finding = _worker_for_a_started_execution(tmp_path, db_path, token)
    worker._checkpoint(FINDING_ID)
    (worktree / "attempt-notes.txt").write_text("an attempt's leftover\n", encoding="utf-8")

    assert worker._repro_base_checkpoint(FINDING_ID) is None
    result = worker._give_up(finding, [], "no repair candidate could be dispatched")

    assert result["status"] == "ROLLED_BACK"
    # Nothing was rolled back: the give-up relies on the attempts' own rollbacks, as it always did.
    assert (worktree / "attempt-notes.txt").is_file()


def test_a_fix_that_edits_the_repro_is_rejected_by_the_diff_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    # Two red runs establish the repro; the first fix is rejected by the diff policy, the second passes.
    container = FakeContainerPytest([(1, RED_JUNIT), (1, RED_JUNIT), (0, GREEN_JUNIT), (0, GREEN_JUNIT)])
    db_path, token, repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([
            {"edit": _write_repro},
            {"edit": _fix_calculator_and_edit_repro},
            {"edit": _fix_calculator},
        ]),
        tests=FakeTests([_passed(), _passed(), _passed()]),
    )

    assert result["status"] == "COMPLETED"
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0]
    )
    assert [a["outcome"] for a in attempts] == ["VIOLATION", "VERIFIED"]
    assert REPRO_REL in attempts[0]["reason"] and "pinned" in attempts[0]["reason"]
    # The repro file on the branch is the pinned content, not the edited one.
    assert _branch_file(repo, result["review"]["branch"], REPRO_REL) == REPRO_TEST


def test_the_diff_policy_rejects_any_change_to_a_pinned_repro_path(tmp_path: Path) -> None:
    repro_rel = "tests/test_agimaestro_repro_f-x.py"
    before = {"calculator.py": b"before\n", repro_rel: b"pinned repro\n"}
    finding = {"finding_id": "F-X", "file_path": "calculator.py", "forbidden_paths": [repro_rel]}

    # The repro file is a test path, which the scope rules would allow; the finding's forbidden path decides.
    check = verify_red_team_diff(
        tmp_path,
        before_snapshot=before,
        after_snapshot={**before, repro_rel: b"tampered repro\n"},
        finding=finding,
        repair=RepairSettings(),
    )
    assert check["passed"] is False and "pinned" in check["notes"]

    check = verify_red_team_diff(
        tmp_path,
        before_snapshot=before,
        after_snapshot={"calculator.py": b"before\n"},  # the repro deleted
        finding=finding,
        repair=RepairSettings(),
    )
    assert check["passed"] is False and "pinned" in check["notes"]

    # Without the pinned path the same change is the test file a fix may add or change.
    check = verify_red_team_diff(
        tmp_path,
        before_snapshot={"calculator.py": b"before\n"},
        after_snapshot={"calculator.py": b"after\n", repro_rel: b"new test\n"},
        finding={"finding_id": "F-X", "file_path": "calculator.py"},
        repair=RepairSettings(),
    )
    assert check["passed"] is True


def test_a_fix_that_edits_an_existing_test_helper_is_a_violation(tmp_path: Path) -> None:
    repro_rel = "tests/test_agimaestro_repro_f-x.py"
    before = {
        "calculator.py": b"before\n",
        repro_rel: b"pinned repro\n",
        "tests/helpers.py": b"def helper():\n    return 1\n",
    }
    finding = {
        "finding_id": "F-X",
        "file_path": "calculator.py",
        "repro_json": json.dumps({"path": repro_rel, "hash": "0" * 64}),
    }

    check = verify_red_team_diff(
        tmp_path,
        before_snapshot=before,
        after_snapshot={**before, "calculator.py": b"after\n", "tests/helpers.py": b"def helper():\n    return 2\n"},
        finding=finding,
        repair=RepairSettings(),
    )

    assert check["passed"] is False
    assert "tests/helpers.py" in check["notes"] and "test directory" in check["notes"]


def test_a_fix_that_edits_tests_init_is_a_violation(tmp_path: Path) -> None:
    repro_rel = "tests/test_agimaestro_repro_f-x.py"
    before = {"calculator.py": b"before\n", repro_rel: b"pinned repro\n", "tests/__init__.py": b""}
    finding = {
        "finding_id": "F-X",
        "file_path": "calculator.py",
        "repro_json": json.dumps({"path": repro_rel, "hash": "0" * 64}),
    }

    check = verify_red_team_diff(
        tmp_path,
        before_snapshot=before,
        after_snapshot={**before, "calculator.py": b"after\n", "tests/__init__.py": b"import pytest\n"},
        finding=finding,
        repair=RepairSettings(),
    )

    assert check["passed"] is False
    assert "tests/__init__.py" in check["notes"] and "test directory" in check["notes"]


def test_a_fix_may_add_a_new_test_file_but_not_a_new_init(tmp_path: Path) -> None:
    repro_rel = "tests/test_agimaestro_repro_f-x.py"
    before = {"calculator.py": b"before\n", repro_rel: b"pinned repro\n"}
    finding = {
        "finding_id": "F-X",
        "file_path": "calculator.py",
        "repro_json": json.dumps({"path": repro_rel, "hash": "0" * 64}),
    }

    allowed = verify_red_team_diff(
        tmp_path,
        before_snapshot=before,
        after_snapshot={**before, "calculator.py": b"after\n", "tests/test_new.py": b"def test_new():\n    pass\n"},
        finding=finding,
        repair=RepairSettings(),
    )
    assert allowed["passed"] is True

    refused = verify_red_team_diff(
        tmp_path,
        before_snapshot=before,
        after_snapshot={**before, "calculator.py": b"after\n", "tests/__init__.py": b""},
        finding=finding,
        repair=RepairSettings(),
    )
    assert refused["passed"] is False and "tests/__init__.py" in refused["notes"]


def test_a_fix_whose_repro_file_is_gone_or_changed_is_repro_changed(tmp_path: Path) -> None:
    worktree = tmp_path / "wt"
    worktree.mkdir()
    (worktree / REPRO_REL).parent.mkdir(parents=True, exist_ok=True)
    (worktree / REPRO_REL).write_bytes(REPRO_TEST.encode("utf-8"))  # bytes: no newline translation
    finding = {
        "finding_id": FINDING_ID,
        "repro_json": json.dumps({"path": REPRO_REL, "hash": "0" * 64, "red": []}),
    }

    def never_runs(_repro_rel: str) -> dict[str, Any]:
        raise AssertionError("a repro that does not match its pin must not run")

    # The pinned content was changed: the hash no longer matches.
    step = repro_acceptance(worktree, finding, runner=never_runs)
    assert step["ok"] is False and step["outcome"] == "REPRO_CHANGED"

    # The repro file is gone.
    (worktree / REPRO_REL).unlink()
    step = repro_acceptance(worktree, finding, runner=never_runs)
    assert step["ok"] is False and step["outcome"] == "REPRO_CHANGED" and "gone" in step["reason"]


def test_a_finding_without_a_pinned_repro_has_nothing_to_accept(tmp_path: Path) -> None:
    def never_runs(_repro_rel: str) -> dict[str, Any]:
        raise AssertionError("a finding with no pinned repro must not run one")

    step = repro_acceptance(tmp_path, {"finding_id": FINDING_ID}, runner=never_runs)
    assert step["ok"] is True and step["outcome"] is None and step["runs"] == []


def test_chat_verify_refuses_a_finding_whose_pinned_repro_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_e3_finding()])
    _configure_project(db_path)
    _fake_container(monkeypatch, FakeContainerPytest([]))
    session = start_isolated_execution(
        db_path, project_key="calc", approval_token=token, worktrees_root=tmp_path / "worktrees", min_free_mb=1,
    )
    exec_id = str(session["exec_id"])
    worktree = Path(str(session["worktree_path"]))
    checkpoints = tmp_path / "checkpoints"
    _write_repro(worktree)
    update_finding_execution_step(
        db_path, project_key="calc", exec_id=exec_id, finding_id=FINDING_ID, action="begin",
        checkpoints_root=checkpoints,
    )
    # The row pins a hash the file does not have: the fix cannot verify it.
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE findings SET repro_json=? WHERE finding_id=?",
            (json.dumps({"path": REPRO_REL, "hash": "0" * 64, "red": []}), FINDING_ID),
        )
        conn.commit()
    _fix_calculator(worktree)

    result = update_finding_execution_step(
        db_path, project_key="calc", exec_id=exec_id, finding_id=FINDING_ID, action="verify",
        happy_test_passed=True, adversarial_test_passed=True, red_team_passed=True,
        checkpoints_root=checkpoints,
    )

    assert result["status"] != "VERIFIED"
    assert "REPRO_CHANGED" in str(result.get("error") or "")
    row = _one(
        db_path,
        "SELECT status, commit_sha FROM finding_executions WHERE exec_id=? AND finding_id=?",
        exec_id,
        FINDING_ID,
    )
    assert row[0] != "VERIFIED" and row[1] is None


def test_chat_verify_refuses_a_finding_whose_pinned_repro_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo, _base = _prepare(tmp_path, [_e3_finding()])
    _configure_project(db_path)
    _fake_container(monkeypatch, FakeContainerPytest([]))
    session = start_isolated_execution(
        db_path, project_key="calc", approval_token=token, worktrees_root=tmp_path / "worktrees", min_free_mb=1,
    )
    exec_id = str(session["exec_id"])
    worktree = Path(str(session["worktree_path"]))
    checkpoints = tmp_path / "checkpoints"
    update_finding_execution_step(
        db_path, project_key="calc", exec_id=exec_id, finding_id=FINDING_ID, action="begin",
        checkpoints_root=checkpoints,
    )
    # The row pins a repro the worktree does not hold at all.
    with connect(db_path) as conn:
        conn.execute(
            "UPDATE findings SET repro_json=? WHERE finding_id=?",
            (json.dumps({"path": REPRO_REL, "hash": "0" * 64, "red": []}), FINDING_ID),
        )
        conn.commit()
    _fix_calculator(worktree)

    result = update_finding_execution_step(
        db_path, project_key="calc", exec_id=exec_id, finding_id=FINDING_ID, action="verify",
        happy_test_passed=True, adversarial_test_passed=True, red_team_passed=True,
        checkpoints_root=checkpoints,
    )

    assert result["status"] != "VERIFIED"
    assert "REPRO_CHANGED" in str(result.get("error") or "") and "gone" in str(result.get("error") or "")
    row = _one(
        db_path,
        "SELECT status, commit_sha FROM finding_executions WHERE exec_id=? AND finding_id=?",
        exec_id,
        FINDING_ID,
    )
    assert row[0] != "VERIFIED" and row[1] is None


# --- container only ------------------------------------------------------------------------------------


def test_a_required_container_run_without_a_container_is_an_error_and_never_the_process_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worktree = tmp_path / "wt"
    (worktree / "tests").mkdir(parents=True)
    (worktree / "tests" / "test_agimaestro_repro_f-x.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
    monkeypatch.setattr(ci_check, "docker_runtime", lambda *, refresh=False: None)
    monkeypatch.setattr(
        ci_check, "_run_in_process",
        lambda *args, **kwargs: pytest.fail("the process runner must never run a repro worktree's tests"),
    )

    result = ci_check.run_project_tests(
        worktree, ["python", "-m", "pytest", "-q"], source="configured", require_container=True,
    )

    assert result["status"] == "ERROR"
    assert result["required_container"] is True
    assert "Docker is not reachable" in result["error"]


def test_the_repair_loop_runs_a_repro_worktrees_tests_in_the_container_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, _token, repo, _base = _prepare(tmp_path, [_e3_finding()])
    _configure_project(db_path)
    worktree = tmp_path / "wt"
    (worktree / "tests").mkdir(parents=True)
    (worktree / "tests" / "test_agimaestro_repro_f-x.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
    monkeypatch.setattr(ci_check, "docker_runtime", lambda *, refresh=False: None)
    monkeypatch.setattr(
        ci_check, "_run_in_process",
        lambda *args, **kwargs: pytest.fail("the process runner must never run a repro worktree's tests"),
    )
    worker = RepairWorker(
        db_path, run_id="RUN-EXEC-1", exec_id="EXEC-1", worktree=worktree, project_key="calc",
        repo_path=repo, settings=RepairSettings(), checkpoints_root=tmp_path / "checkpoints",
    )

    result = worker._run_tests(worktree)

    assert result["status"] == "ERROR" and result["required_container"] is True


def test_a_required_container_error_fails_the_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The finding is not E3-eligible (MEDIUM), so no repro phase runs; the test run itself is the required-container
    # error a worktree holding a repro would produce. It is a failed attempt, never a pass -- even when the baseline
    # could not run either, so the comparison has nothing to blame on the fix.
    finding = _e3_finding(severity="MEDIUM")
    db_path, token, _repo = _setup(tmp_path, monkeypatch, finding, container=None)
    error_run = {
        "status": "ERROR",
        "isolation": "container",
        "source": "configured",
        "required_container": True,
        "error": "the tests must run in a container and it could not run: Docker is not reachable",
    }

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _fix_calculator} for _ in range(4)]),
        tests=FakeTests([error_run] * 5),
        settings=RepairSettings(escalate="never"),
    )

    assert result["status"] == "ROLLED_BACK"
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0]
    )
    # Every attempt fails on the required-container error (how many depends on [repair] max_attempts).
    assert attempts and all(a["outcome"] == "REGRESSION" for a in attempts)
    assert "could not run in the container" in attempts[0]["reason"]


def test_the_delivery_control_plane_run_requires_the_container_when_the_worktree_holds_a_repro(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, _token, repo, _base = _prepare(tmp_path, [_e3_finding()])
    worktree = tmp_path / "wt"
    (worktree / "tests").mkdir(parents=True)
    (worktree / "tests" / "test_agimaestro_repro_f-x.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
    seen: dict[str, Any] = {}

    def fake_run(worktree_path: Path, command: Any, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"status": "PASSED", "isolation": "container", "source": "configured"}

    monkeypatch.setattr(ci_check, "run_project_tests", fake_run)
    with connect(db_path) as conn:
        project_row = conn.execute("SELECT * FROM projects WHERE project_key='calc'").fetchone()

    result = executor._run_control_plane_tests(
        db_path, project_row, repo, worktree, project_key="calc", run_id="RUN-EXEC-1", exec_id="EXEC-1",
        jsonl_path=tmp_path / "events.jsonl",
    )

    assert seen["require_container"] is True
    assert result["status"] == "PASSED"


# --- order ---------------------------------------------------------------------------------------------


def test_a_still_red_repro_is_repro_still_red_before_the_full_suite_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(repair.RepairWorker, "_dispatch_repro_review", _fake_reviewer())
    container = FakeContainerPytest([(1, RED_JUNIT)] * 10)
    db_path, token, _repo = _setup(tmp_path, monkeypatch, _e3_finding(), container=container)
    tests = FakeTests([_passed() for _ in range(5)])

    result = _run(
        tmp_path, db_path, token,
        writer=FakeWriter([{"edit": _write_repro}] + [{"edit": _fix_calculator} for _ in range(4)]),
        tests=tests,
        settings=RepairSettings(escalate="never"),
    )

    assert result["status"] == "ROLLED_BACK"
    attempts = json.loads(
        _one(db_path, "SELECT attempts_json FROM finding_repair_records WHERE finding_id=?", FINDING_ID)[0]
    )
    assert [a["outcome"] for a in attempts] == [REPRO_STILL_RED] * 4
    # Only the baseline ran the project's tests: every attempt stopped at the repro, before the full suite.
    assert len(tests.calls) == 1


# --- the JUnit report cannot be forged in advance --------------------------------------------------------


def _repro_worktree(tmp_path: Path) -> Path:
    worktree = tmp_path / "wt"
    (worktree / REPRO_REL).parent.mkdir(parents=True)
    (worktree / REPRO_REL).write_text(REPRO_TEST, encoding="utf-8")
    return worktree


def test_a_pre_existing_report_is_never_read_as_the_runs_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worktree = _repro_worktree(tmp_path)
    name = f"{REPRO_JUNIT_PREFIX}fixed{REPRO_JUNIT_SUFFIX}"
    (worktree / name).write_text(GREEN_JUNIT, encoding="utf-8")
    monkeypatch.setattr(repair, "repro_junit_name", lambda: name)
    container = FakeContainerPytest([(0, GREEN_JUNIT)])
    _fake_container(monkeypatch, container)

    run = repair.run_repro_once(
        worktree, REPRO_REL, timeout_seconds=60, project_key="calc", test_image=None,
    )

    assert run["result"]["status"] == "ERROR"
    assert "already exists" in run["result"]["reason"]
    assert run["junit"]["readable"] is False
    assert container.repro_runs() == []  # the run never started


def test_a_stale_report_is_ignored_and_deleted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    worktree = _repro_worktree(tmp_path)
    name = f"{REPRO_JUNIT_PREFIX}fixed{REPRO_JUNIT_SUFFIX}"
    monkeypatch.setattr(repair, "repro_junit_name", lambda: name)
    container = FakeContainerPytest([(0, GREEN_JUNIT, 3600)])  # written an hour before the run started
    _fake_container(monkeypatch, container)

    run = repair.run_repro_once(
        worktree, REPRO_REL, timeout_seconds=60, project_key="calc", test_image=None,
    )

    assert run["result"]["exit_code"] == 0
    assert run["junit"]["readable"] is False
    assert not (worktree / name).exists()  # read or not, the report is deleted after the run


def test_a_missing_report_is_neither_red_nor_green(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    worktree = _repro_worktree(tmp_path)
    container = FakeContainerPytest([(1, None), (0, None)])
    _fake_container(monkeypatch, container)

    red_run = repair.run_repro_once(
        worktree, REPRO_REL, timeout_seconds=60, project_key="calc", test_image=None,
    )
    green_run = repair.run_repro_once(
        worktree, REPRO_REL, timeout_seconds=60, project_key="calc", test_image=None,
    )

    assert red_run["junit"]["readable"] is False
    assert not repro_red(red_run["result"], red_run["junit"])
    assert green_run["junit"]["readable"] is False
    assert not repro_green(green_run["result"], green_run["junit"], [{"failed_tests": [REPRO_FULL_NAME]}])


# --- migration 21 --------------------------------------------------------------------------------------


def test_migration_21_adds_the_repro_columns_to_a_version_20_database(tmp_path: Path) -> None:
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute("ALTER TABLE findings DROP COLUMN repro_json")
        conn.execute("ALTER TABLE finding_repair_records DROP COLUMN e3_json")
        conn.execute("PRAGMA user_version = 20")
        conn.commit()
    assert schema_version(db_path) == 20

    out = initialize(db_path, backup=False)

    # Every later migration runs too.
    assert [migration["version"] for migration in out["applied"]] == list(range(21, SCHEMA_VERSION + 1))
    with connect(db_path) as conn:
        finding_columns = {row["name"] for row in conn.execute("PRAGMA table_info(findings)")}
        record_columns = {row["name"] for row in conn.execute("PRAGMA table_info(finding_repair_records)")}
    assert "repro_json" in finding_columns
    assert "e3_json" in record_columns
    assert schema_version(db_path) == SCHEMA_VERSION
