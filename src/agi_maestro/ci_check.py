"""Deterministic CI checks: a "no CI" finding and the control plane's own test run after a fix.

* ``ci_missing`` / ``upsert_ci_finding``: a repository hosted on GitHub with a recognisable project (Python or
  Node) but no CI configuration gets one canonical finding (``CI-MISSING-001``). It is a fact the control plane
  checks itself, so no model is involved and it needs no second-pass verification; APPLY lets the agent add a
  workflow under ``.github/workflows/`` (and tests) in the isolated worktree like any other fix.
* ``detect_test_command`` / ``run_project_tests``: after a fix the control plane runs the project's tests itself
  in the worktree instead of trusting the agent's ``integration_test_passed``.
* ``docker_runtime`` / ``run_project_tests``: the tests are untrusted code (ADR 0007 §3), so they run in a container
  whenever Docker is reachable (ADR 0012 §5): no network, only the worktree mounted, a non-root user, memory, CPU
  and pids limited. Without Docker the process runner below is used and the result says so, unless the caller
  requires the container (``require_container``, a worktree that holds an E3 repro test): then a container that
  cannot run is an ``ERROR`` result, never a host run.
  ``AGI_MAESTRO_SKIP_DOCKER=1`` removes the container runner entirely, without calling any CLI (the tests set it).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

from agi_maestro import osplatform
from agi_maestro.redaction import redact_report_text

CI_FINDING_ID = "CI-MISSING-001"
CI_FINGERPRINT = "ci-missing-github-actions"
# The catalog entry this finding belongs to (ADR 0014 §2): the check's category is the finding's category, and the
# label the finding used to carry as its category is its subcategory.
CI_CHECK_ID = "TEST-CI"
CI_FINDING_CATEGORY = "tests"
CI_CATEGORY = "CI"
CI_VERIFIER = "control-plane:ci-check"
WORKFLOWS_DIR = ".github/workflows/"

_OTHER_CI_FILES = (
    ".gitlab-ci.yml",
    "azure-pipelines.yml",
    ".circleci/config.yml",
    "Jenkinsfile",
    "bitbucket-pipelines.yml",
    ".travis.yml",
)
DEFAULT_TEST_TIMEOUT_SECONDS = 600
_OUTPUT_TAIL_CHARS = 4000
# How the project's tests are isolated: ``auto`` runs them in a container when Docker is reachable, ``process``
# always runs them as the user (a project whose tests cannot run in a container).
TEST_ISOLATION_MODES = ("auto", "process")
# The repro test of an E3 finding (ADR 0014 §3 E3): model-written code produced from untrusted repository context,
# so a worktree that holds one runs its tests in the container only, never through the process runner.
REPRO_TEST_GLOB = "tests/test_agimaestro_repro_*.py"


def worktree_holds_repro(worktree_path: Path) -> bool:
    """Whether the worktree holds an E3 repro test (``tests/test_agimaestro_repro_*.py``).

    A worktree that holds one runs the project's tests with ``require_container=True``: the repro is untrusted code
    and never runs outside the sandbox (ADR 0014 §3 E3, §2b).
    """
    try:
        return any(True for _ in Path(worktree_path).glob(REPRO_TEST_GLOB))
    except OSError:
        return False


def is_ci_finding(finding: dict[str, Any] | Any) -> bool:
    try:
        return str(finding["fingerprint"] or "") == CI_FINGERPRINT
    except (KeyError, IndexError, TypeError):
        return False


def has_ci_config(repo_path: Path) -> bool:
    wf = repo_path / ".github" / "workflows"
    if wf.is_dir() and any(p.suffix.lower() in (".yml", ".yaml") and p.is_file() for p in wf.iterdir()):
        return True
    return any((repo_path / rel).is_file() for rel in _OTHER_CI_FILES)


def _is_github_repo(repo_path: Path) -> bool:
    try:
        res = subprocess.run(["git", "-C", str(repo_path), "remote", "-v"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "github.com" in (res.stdout or "").lower()


# Both of Python's test-file habits: ``test_auth.py`` (what ``unittest discover`` finds by default) and
# ``auth_test.py`` (what pytest's default ``python_files`` collects too).
PYTHON_TEST_PATTERNS = ("test_*.py", "*_test.py")


def _has_python_test_pattern(repo_path: Path, pattern: str) -> bool:
    """Whether a test folder (``tests/``, ``test/``) or the repository root holds a file matching ``pattern``."""
    for d in ("tests", "test"):
        folder = repo_path / d
        try:
            if folder.is_dir() and next((p for p in folder.rglob(pattern) if p.is_file()), None) is not None:
                return True
        except OSError:
            continue
    try:
        return next((p for p in repo_path.glob(pattern) if p.is_file()), None) is not None
    except OSError:
        return False


def _unittest_start_dir(repo_path: Path, pattern: str) -> str | None:
    """The test folder ``unittest discover`` must start in, or ``None`` when discovery from the root reaches it.

    Discovery from the root only enters a folder that is a package: a ``tests/`` without ``__init__.py`` is skipped,
    zero tests run, and Python 3.11 reports that as a pass.
    """
    for name in ("tests", "test"):
        folder = repo_path / name
        try:
            if not (folder / "__init__.py").is_file() and any(p.is_file() for p in folder.rglob(pattern)):
                return name
        except OSError:
            continue
    return None


def _has_python_tests(repo_path: Path) -> bool:
    """Whether the repository has Python tests at all: configured, declared, or a test file under either name.

    ``*_test.py`` counts, because a project that only uses that name has tests the control plane must run: matching
    only ``test_*.py`` gave it the compileall smoke check, and broken tests passed.
    """
    for name in ("pytest.ini", "conftest.py", "tox.ini"):
        if (repo_path / name).is_file():
            return True
    try:
        if "[tool.pytest" in (repo_path / "pyproject.toml").read_text(encoding="utf-8", errors="replace"):
            return True
    except OSError:
        pass
    return any(_has_python_test_pattern(repo_path, pattern) for pattern in PYTHON_TEST_PATTERNS)


_MAVEN_MANIFEST = "pom.xml"
_GRADLE_MANIFESTS = ("build.gradle.kts", "build.gradle", "settings.gradle.kts", "settings.gradle")
_DOTNET_PROJECT_SUFFIXES = (".sln", ".csproj", ".fsproj", ".vbproj")


def _first_manifest(repo_path: Path, names: tuple[str, ...]) -> str | None:
    """The first of ``names`` the repository holds, at its root first and then anywhere under it."""
    for name in names:
        if (repo_path / name).is_file():
            return name
    for name in names:
        try:
            found = next((p for p in repo_path.rglob(name) if p.is_file()), None)
        except OSError:
            found = None
        if found is not None:
            try:
                return found.relative_to(repo_path).as_posix()
            except ValueError:
                return found.name
    return None


def _dotnet_manifest(repo_path: Path) -> str | None:
    """The .NET project or solution the repository holds, if any (``*.sln`` first: it names the projects)."""
    for pattern in ("*.sln", "*.csproj", "*.fsproj", "*.vbproj"):
        try:
            found = next((p for p in repo_path.glob(pattern) if p.is_file()), None)
        except OSError:
            found = None
        if found is not None:
            return found.name
    return _first_manifest(repo_path, ("*.sln", "*.csproj", "*.fsproj", "*.vbproj"))


def _has_go_tests(repo_path: Path) -> bool:
    """Whether the module holds a Go test file (``*_test.go``), the only thing ``go test`` can report on."""
    try:
        return next((p for p in repo_path.rglob("*_test.go") if p.is_file()), None) is not None
    except OSError:
        return False


def _node_package_manager(repo_path: Path) -> str:
    """The package manager a Node project's lockfile names: ``pnpm``, ``yarn``, ``bun``, else ``npm``."""
    for lockfile, manager in (("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"), ("bun.lockb", "bun"),
                              ("bun.lock", "bun")):
        if (repo_path / lockfile).is_file():
            return manager
    return "npm"


def _stack_candidates(repo_path: Path) -> Iterator[dict[str, Any]]:
    """The ecosystems the repository's manifests name, in the fixed order detection uses.

    A generator, so a stack that has tests ends the search before the later ecosystems cost a directory walk.
    """
    if any((repo_path / n).is_file() for n in ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")):
        reqs = [n for n in ("requirements.txt", "requirements-dev.txt") if (repo_path / n).is_file()]
        yield {"stack": "python", "requirements": reqs, "has_tests": _has_python_tests(repo_path),
               "has_pyproject": (repo_path / "pyproject.toml").is_file()}
    pkg = repo_path / "package.json"
    if pkg.is_file():
        try:
            scripts = json.loads(pkg.read_text(encoding="utf-8")).get("scripts") or {}
        except (OSError, ValueError, AttributeError):
            scripts = {}
        test = str((scripts or {}).get("test") or "")
        yield {"stack": "node", "has_tests": bool(test) and "no test specified" not in test,
               "lockfile": (repo_path / "package-lock.json").is_file(),
               "manager": _node_package_manager(repo_path)}
    if (repo_path / "go.mod").is_file():
        yield {"stack": "go", "has_tests": _has_go_tests(repo_path)}
    if (repo_path / "Cargo.toml").is_file():
        yield {"stack": "rust", "has_tests": True}
    dotnet = _dotnet_manifest(repo_path)
    if dotnet is not None:
        yield {"stack": "dotnet", "manifest": dotnet, "has_tests": True}
    if (repo_path / _MAVEN_MANIFEST).is_file():
        yield {"stack": "java", "build": "maven", "manifest": _MAVEN_MANIFEST, "has_tests": True}
    gradle = _first_manifest(repo_path, _GRADLE_MANIFESTS)
    if gradle is not None:
        yield {"stack": "java", "build": "gradle", "manifest": gradle, "has_tests": True}


def detect_stack(repo_path: Path) -> dict[str, Any] | None:
    """The project's ecosystem as far as a CI template and a local test command need it.

    The order is fixed, so a repository with several manifests detects the same stack every time: Python first, then
    Node (today's priority), then Go, Rust, .NET and Java (Maven before Gradle, whichever wrapper the repository
    ships). A stack whose manifest is there but whose tests are not is a fallback: the first ecosystem that has tests
    decides, so a Node project with a real test script is checked by its own tests even when it also ships a
    ``requirements.txt``. With no ecosystem that has tests, the first manifest's stack is answered, as before.
    """
    fallback: dict[str, Any] | None = None
    for stack in _stack_candidates(repo_path):
        if stack["has_tests"]:
            return stack
        fallback = fallback or stack
    return fallback


def detect_stacks(repo_path: Path) -> list[dict[str, Any]]:
    """Every ecosystem the repository's manifests name, in the order :func:`detect_stack` reads them.

    A repository can hold two real stacks (a Python service with a Node toolchain), and the control plane runs one
    test command: the caller reads this to say which stacks that command does not check.
    """
    return list(_stack_candidates(repo_path))


def _other_tested_stacks(repo_path: Path, chosen: dict[str, Any]) -> list[str]:
    """The stacks that have tests of their own besides the one whose test command is run."""
    return sorted({str(one["stack"]) for one in detect_stacks(repo_path)
                   if one["has_tests"] and str(one["stack"]) != str(chosen["stack"])})


def _template(stack: dict[str, Any]) -> str:
    if stack["stack"] == "python":
        install = "\n".join(f"      - run: pip install -r {r}" for r in stack["requirements"]) or (
            "      - run: pip install -e ." if stack.get("has_pyproject") else "      - run: python -m pip --version")
        check = ("      - run: python -m pytest -q" if stack["has_tests"]
                 else "      - run: python -m compileall -q .   # no tests yet: at least everything must compile")
        return (
            "name: CI\non:\n  push:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n"
            "        with:\n          python-version: \"3.12\"\n"
            f"{install}\n{check}\n"
        )
    install = "      - run: npm ci" if stack.get("lockfile") else "      - run: npm install"
    check = "      - run: npm test" if stack["has_tests"] else "      - run: npm run build --if-present"
    return (
        "name: CI\non:\n  push:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n"
        "        with:\n          node-version: 20\n"
        f"{install}\n{check}\n"
    )


def ci_missing(repo_path: Path) -> dict[str, Any] | None:
    """Finding fields when the repository should have CI but has none, else None."""
    if not repo_path.is_dir() or has_ci_config(repo_path) or not _is_github_repo(repo_path):
        return None
    stack = detect_stack(repo_path)
    if stack is None:
        return None
    tests_note = (
        "The repository has tests; the workflow should run them."
        if stack["has_tests"]
        else "The repository has no automated tests yet; add a small smoke test (e.g. importing the main modules "
             "or running the CLI with --help) under tests/ so the workflow checks that the program starts."
    )
    # A second real stack is not checked by the one test command the control plane runs: the finding says so, instead
    # of leaving a repository whose JS tests never ran looking covered.
    other_stacks = _other_tested_stacks(repo_path, stack)
    if other_stacks:
        tests_note += (
            f" The repository also has {', '.join(other_stacks)} tests, which this workflow does not run: add a step "
            "or a second job for them, or they stay unchecked."
        )
    return {
        "title": "Repository has no CI workflow: changes are merged without an automated check",
        "category": CI_FINDING_CATEGORY,
        "check_id": CI_CHECK_ID,
        "subcategory": CI_CATEGORY,
        # The program found it itself, so it is deterministic evidence (ADR 0014 §3).
        "evidence_class": "E1",
        "severity": "MEDIUM",
        "confidence": "CONFIRMED",
        "file_path": WORKFLOWS_DIR + "ci.yml",
        "evidence": (
            "No CI configuration in the repository: .github/workflows/ has no .yml/.yaml file and none of "
            + ", ".join(_OTHER_CI_FILES) + " exists. The remote is on GitHub."
        ),
        "impact": (
            "Pull requests (including the auditor's own fix branches) are merged without anyone checking that the "
            "program still installs, starts and passes its tests."
        ),
        "recommendation": (
            f"Add a GitHub Actions workflow under {WORKFLOWS_DIR} (e.g. ci.yml) that installs the dependencies and "
            f"runs the checks on push and pull_request. {tests_note} Starting point ({stack['stack']}):\n\n"
            + _template(stack)
        ),
        "acceptance_criteria": (
            f"1. A workflow file exists under {WORKFLOWS_DIR} and runs on push and pull_request. "
            "2. It installs the project's dependencies and runs its tests (or a smoke test). "
            "3. The same test command passes locally in the worktree."
        ),
        "technical_rationale": "Deterministic control-plane check of the repository tree; no model involved.",
        "remediation_review": (
            f"Only files under {WORKFLOWS_DIR} and test files may change for this finding. Do not put secrets in "
            "the workflow; use GitHub repository secrets if the tests need any."
        ),
        "stack": stack,
    }


def upsert_ci_finding(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    verification_run_id: str,
    repo_path: Path,
    snapshot_id: str | None,
    base_commit_sha: str | None,
) -> str | None:
    """Create/refresh the CI finding of a run (or resolve an open one once CI exists). Returns its id when OPEN."""
    existing = conn.execute(
        "SELECT * FROM findings WHERE project_key=? AND fingerprint=?", (project_key, CI_FINGERPRINT)
    ).fetchone()
    info = ci_missing(repo_path)

    def history(fid: str, prev: str | None, new: str, reason: str) -> None:
        conn.execute(
            """INSERT INTO finding_history(finding_id, project_key, run_id, from_lifecycle, to_lifecycle, actor, reason)
               VALUES(?, ?, ?, ?, ?, 'control-plane', ?)""",
            (fid, project_key, audit_run_id, prev, new, reason),
        )

    if info is None:
        if existing is not None and str(existing["lifecycle"]) == "OPEN":
            conn.execute("UPDATE findings SET lifecycle='RESOLVED', updated_at=CURRENT_TIMESTAMP WHERE finding_id=?",
                         (existing["finding_id"],))
            history(str(existing["finding_id"]), "OPEN", "RESOLVED",
                    "CI_CONFIGURATION_PRESENT" if has_ci_config(repo_path) else "CI_CHECK_NO_LONGER_APPLICABLE")
        return None

    values = (
        info["title"], info["category"], info["check_id"], info["subcategory"], info["evidence_class"],
        info["severity"],
        info["confidence"], info["file_path"], info["evidence"], info["impact"], info["recommendation"],
        info["acceptance_criteria"], info["remediation_review"], info["technical_rationale"],
    )
    if existing is None:
        fid = CI_FINDING_ID
        if conn.execute("SELECT 1 FROM findings WHERE finding_id=?", (fid,)).fetchone():
            fid = f"{CI_FINDING_ID}-{project_key}"[:96]
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint,
                   title, category, check_id, subcategory, evidence_class, severity, confidence, file_path,
                   evidence, impact,
                   recommendation, acceptance_criteria, remediation_review, technical_rationale,
                   symbol, line_start, line_end, evidence_hash, file_blob_hash,
                   first_seen_run_id, last_seen_run_id, lifecycle,
                   verification_status, execution_eligible, remediation_safe,
                   verification_run_id, verified_by_run_id, verified_at, verifier_conversation_id,
                   evidence_validation_status, snapshot_id, base_commit_sha, model_independent
               ) VALUES(?,?,?,?, ?,?,?,?,?,?,?,?,?,?,?,?,?,?, NULL,NULL,NULL,NULL,NULL, ?,?,'OPEN',
                        'VERIFIED',1,1, ?,?,CURRENT_TIMESTAMP,?, 'PASSED',?,?,1)""",
            (fid, project_key, audit_run_id, CI_FINGERPRINT, *values,
             audit_run_id, audit_run_id, verification_run_id, verification_run_id, CI_VERIFIER,
             snapshot_id, base_commit_sha),
        )
        history(fid, None, "OPEN", "CI_CONFIGURATION_MISSING")
        return fid

    fid = str(existing["finding_id"])
    prev = str(existing["lifecycle"])
    # A dismissed, suppressed or deferred CI finding stays that way (the user decided, or a learning rule
    # suppressed it, ADR 0016 §5); a resolved one that is missing again is a regression.
    new = prev if prev in ("DISMISSED", "SUPPRESSED", "DEFERRED") else "OPEN"
    conn.execute(
        """UPDATE findings SET run_id=?, title=?, category=?, check_id=?, subcategory=?, evidence_class=?,
               severity=?, confidence=?,
               file_path=?, evidence=?, impact=?, recommendation=?, acceptance_criteria=?, remediation_review=?,
               technical_rationale=?,
               last_seen_run_id=?, lifecycle=?, verification_status='VERIFIED', execution_eligible=?,
               remediation_safe=1, verification_run_id=?, verified_by_run_id=?, verified_at=CURRENT_TIMESTAMP,
               verifier_conversation_id=?, evidence_validation_status='PASSED', snapshot_id=?, base_commit_sha=?,
               model_independent=1, updated_at=CURRENT_TIMESTAMP
           WHERE finding_id=?""",
        (audit_run_id, *values, audit_run_id, new, 1 if new == "OPEN" else 0,
         verification_run_id, verification_run_id, CI_VERIFIER, snapshot_id, base_commit_sha, fid),
    )
    if prev != new:
        history(fid, prev, new, "CI_CONFIGURATION_MISSING_AGAIN" if prev == "RESOLVED" else "CI_CONFIGURATION_MISSING")
    return fid if new == "OPEN" else None


# --- the control plane's own test run ---------------------------------------------------------------------------


def _python_for(repo_path: Path) -> str:
    """The project's virtualenv interpreter when there is one (dependencies live there), else this interpreter.

    "This interpreter" is the console one: the Engine runs under ``pythonw.exe`` on Windows (ADR 0015 §9), and a test
    command must name the interpreter that shows its output, never the windowless one.
    """
    for venv in (".venv", "venv", "env"):
        cand = osplatform.venv_python(repo_path / venv)
        if cand is not None:
            return str(cand)
    return osplatform.console_python()


def detect_test_command(
    repo_path: Path, configured: str | None = None, *, venv_root: Path | None = None
) -> tuple[list[str] | None, str]:
    """(command, source). ``configured`` is the project's stored test_command (a JSON list); ``venv_root`` is
    where a (git-ignored) virtualenv lives when ``repo_path`` is a worktree.

    The detected command is the ecosystem's own, from the manifest :func:`detect_stack` found: ``pytest`` (or
    ``unittest`` when the project has tests but no pytest at all), the ``npm``/``pnpm``/``yarn``/``bun`` ``test``
    script, ``go test ./...``, ``cargo test``, ``dotnet test``, and Maven's or Gradle's ``test`` through the wrapper
    the repository ships. A detected tool that is neither installed here nor provided by a container image answers
    ``not-detected`` with a reason the user can read, never a command that is bound to fail.
    """
    if configured:
        try:
            cmd = json.loads(configured)
            if isinstance(cmd, list) and cmd and all(isinstance(x, str) and x for x in cmd):
                return cmd, "configured"
        except ValueError:
            pass
        return None, "invalid-configuration"
    stack = detect_stack(repo_path)
    if stack is None:
        return None, "not-detected"
    command, source = _detected_command(repo_path, stack, venv_root=venv_root)
    if command is None:
        return None, source
    reason = _missing_tool_reason(repo_path, command)
    return (None, reason) if reason else (command, source)


def _detected_command(
    repo_path: Path, stack: dict[str, Any], *, venv_root: Path | None = None
) -> tuple[list[str] | None, str]:
    """The test command of one detected stack, and the source that names how it was found."""
    language = str(stack["stack"])
    if language == "python":
        py = _python_for(venv_root or repo_path)
        if not stack["has_tests"]:
            return [py, "-m", "compileall", "-q", "."], "detected-smoke"
        if _python_uses_pytest(repo_path, venv_root or repo_path):
            return [py, "-m", "pytest", "-q", "-p", "no:cacheprovider"], "detected"
        # A project with tests and no pytest anywhere runs them with the standard library's own runner, with the file
        # name the project actually uses: `unittest discover` only collects `test*.py` by default, so a repository of
        # `*_test.py` files would run zero tests and read as a pass.
        command = [py, "-m", "unittest", "discover", "-v"]
        pattern = "test_*.py"
        if not _has_python_test_pattern(repo_path, pattern) and _has_python_test_pattern(repo_path, "*_test.py"):
            pattern = "*_test.py"
        start = _unittest_start_dir(repo_path, pattern)
        if start is not None:
            command += ["-s", start]
        if pattern != "test_*.py":
            command += ["-p", pattern]
        return command, "detected-unittest"
    if language == "node":
        if not stack["has_tests"]:
            return None, "not-detected"
        manager = str(stack.get("manager") or "npm")
        executable = shutil.which(manager) or shutil.which(f"{manager}.cmd") or manager
        return ([executable, "run", "test"] if manager == "bun" else [executable, "test"]), "detected"
    if language == "go":
        return [shutil.which("go") or "go", "test", "./..."], "detected"
    if language == "rust":
        return [shutil.which("cargo") or "cargo", "test"], "detected"
    if language == "dotnet":
        return [shutil.which("dotnet") or "dotnet", "test"], "detected"
    if language == "java":
        if str(stack.get("build")) == "gradle":
            # The wrapper is what the project's own CI runs, and it pins the Gradle version: wrappers first. Windows
            # runs the project's `.bat` wrapper, which is a working command of its own, not a missing tool.
            if (repo_path / "gradlew").is_file() and not osplatform.IS_WINDOWS:
                return ["./gradlew", "test"], "detected"
            if (repo_path / "gradlew.bat").is_file() and osplatform.IS_WINDOWS:
                return ["cmd", "/c", "gradlew.bat", "test"], "detected"
            return [shutil.which("gradle") or "gradle", "test"], "detected"
        if (repo_path / "mvnw").is_file() and not osplatform.IS_WINDOWS:
            return ["./mvnw", "test"], "detected"
        if (repo_path / "mvnw.cmd").is_file() and osplatform.IS_WINDOWS:
            return ["cmd", "/c", "mvnw.cmd", "test"], "detected"
        return [shutil.which("mvn") or "mvn", "test"], "detected"
    return None, "not-detected"


def _python_uses_pytest(repo_path: Path, venv_root: Path) -> bool:
    """Whether the project's tests are run by pytest: configured, declared, or importable where they run.

    A project whose tests are plain ``unittest`` has none of the three (a ``pytest.ini``, a pytest entry in its
    dependency files, or pytest installed where the tests run), and ``python -m pytest`` there fails with "no
    module named pytest", which the control plane would record as a broken baseline. Its own runner is used instead.

    A virtualenv of the project's own decides alone: the tests run in it, so pytest is looked for there and nowhere
    else. Our own interpreter is what the control plane runs on and always has pytest, so asking it about a project
    that ships its own virtualenv answered yes for a ``unittest`` project.
    """
    for name in ("pytest.ini", "tox.ini", "setup.cfg", "conftest.py"):
        if (repo_path / name).is_file():
            return True
    try:
        if "[tool.pytest" in (repo_path / "pyproject.toml").read_text(encoding="utf-8", errors="replace"):
            return True
    except OSError:
        pass
    for name in ("requirements.txt", "requirements-dev.txt", "requirements-test.txt", "pyproject.toml",
                 "setup.py", "setup.cfg", "Pipfile"):
        try:
            if "pytest" in (repo_path / name).read_text(encoding="utf-8", errors="replace").lower():
                return True
        except OSError:
            continue
    for venv in (".venv", "venv", "env"):
        folder = venv_root / venv
        if not folder.is_dir():
            continue
        for pattern in ("Lib/site-packages/pytest", "lib/python*/site-packages/pytest"):
            try:
                if next((p for p in folder.glob(pattern)), None) is not None:
                    return True
            except OSError:
                continue
        return False  # the project has its own virtualenv, and that is where its tests run
    try:
        return importlib.util.find_spec("pytest") is not None
    except (ImportError, ValueError):
        return False


def _missing_tool_reason(repo_path: Path, command: list[str]) -> str | None:
    """Why a detected command cannot run here, or ``None`` when it can.

    A tool the host does not have is still usable when a container image provides it *and* a container runtime is
    reachable: the tests then run in the container, which has the toolchain. A tool missing on both sides is refused
    with a sentence that names both ways out, because the command would otherwise be recorded as a failing test run.
    """
    executable = str(command[0])
    if _is_path(executable) or executable.startswith("./"):
        return None
    if shutil.which(executable) or shutil.which(f"{executable}.cmd") or shutil.which(f"{executable}.exe"):
        return None
    image = base_test_image(repo_path, command)
    if image is None:
        return f"not-detected: '{executable}' is not installed on this computer and no container image provides it"
    if docker_runtime() is not None:
        return None
    return (
        f"not-detected: '{executable}' is not installed on this computer and no container runtime is reachable to "
        f"run it; install '{executable}', or start Docker so the tests can run in the {image} image"
    )


def _kill_tree(proc: subprocess.Popen) -> None:
    osplatform.kill_tree(proc)


# The audited project's tests are untrusted code. They get only the variables a toolchain needs; anything that
# looks like a credential is dropped even when its name is allowed. This is not a sandbox (the tests still run as
# the user and can read files such as the gh login); it keeps tokens that live in environment variables
# (GH_TOKEN, cloud keys, the auditor's own settings) away from them.
_TEST_ENV_NAMES = {
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES",
    "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432",
    "PUBLIC", "ALLUSERSPROFILE", "OS", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "LANG", "LANGUAGE", "TZ",
    "TERM", "SHELL", "USER", "LOGNAME", "CI", "VIRTUAL_ENV", "CONDA_PREFIX", "JAVA_HOME", "GOROOT", "GOPATH",
    "CARGO_HOME", "RUSTUP_HOME", "NVM_HOME", "NVM_SYMLINK", "DOTNET_ROOT", "DRIVERDATA",
    "PROCESSOR_ARCHITEW6432", "PSMODULEPATH", "MSYSTEM", "MINGW_PREFIX",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE", "GOFLAGS", "GOMODCACHE", "GOCACHE", "GOPROXY", "GOPRIVATE", "GOENV", "GOBIN",
    "PLAYWRIGHT_BROWSERS_PATH",
}
_TEST_ENV_PREFIXES = ("LC_", "PYTHON", "UV_", "PIP_", "POETRY_", "CONDA_", "NODE_", "NPM_CONFIG_", "JAVA_", "GRADLE_",
                      "MAVEN_", "DOTNET_", "GIT_", "NUGET_", "GEM_", "BUNDLE_")
_SECRET_MARKERS = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "KEY", "AUTH", "CREDENTIAL", "COOKIE", "SESSION")
_URL_WITH_PASSWORD = re.compile(r"://[^/\s:@]+:[^/\s@]+@")  # e.g. PIP_INDEX_URL=https://user:token@host


def _with_ci(env: dict[str, str]) -> dict[str, str]:
    """``CI=true`` unless the environment already sets how to behave (ADR 0012 §5).

    Vitest and ``react-scripts test`` watch unless ``CI`` is set, and the tests run with stdin closed and no TTY: a
    watcher never sees the key that ends it and the run times out. An existing value is the caller's and is kept.
    """
    if not any(name.upper() == "CI" for name in env):
        env["CI"] = "true"
    return env


def project_test_environment(base: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for running the audited project's tests: an allow-list of system/toolchain variables, minus
    anything that looks like a credential. Extra names can be passed through with
    AGI_MAESTRO_TEST_ENV_PASSTHROUGH (comma-separated; credentials-looking names are still dropped)."""
    source = dict(os.environ if base is None else base)
    extra = {n.strip().upper() for n in source.get("AGI_MAESTRO_TEST_ENV_PASSTHROUGH", "").split(",")
             if n.strip()}
    env: dict[str, str] = {}
    for name, value in source.items():
        upper = name.upper()
        allowed = upper in _TEST_ENV_NAMES or upper in extra or upper.startswith(_TEST_ENV_PREFIXES)
        if (allowed and not any(marker in upper for marker in _SECRET_MARKERS)
                and not _URL_WITH_PASSWORD.search(value or "")):
            env[name] = value
    return _with_ci(env)


def run_project_tests(
    worktree_path: Path,
    command: list[str] | None,
    *,
    source: str,
    timeout_seconds: int | None = None,
    isolation: str = "auto",
    project_key: str | None = None,
    test_image: str | None = None,
    require_container: bool = False,
) -> dict[str, Any]:
    """Run the project's test command in the isolated worktree. Never raises; the result describes what happened.

    ``isolation`` is the project's ``test_isolation`` setting: ``auto`` runs the tests in a container when Docker is
    reachable and falls back to the process runner otherwise, ``process`` always uses the process runner.
    ``project_key`` names the cached dependency image, so a container run needs it; ``test_image`` is the project's
    own image, which is used as it is (its dependencies are already installed).

    ``require_container`` forbids the process runner: a worktree that holds an E3 repro test runs its tests in the
    container only (ADR 0014 §3 E3, §2b), so a container that cannot run is an ``ERROR`` result with the reason,
    never a host run. A required-container ``ERROR`` is a failed run, never a pass.

    A detected command tests one stack. When the repository has tests in others too, the result's ``note`` names them,
    so a pass is not read as covering them.
    """
    timeout = int(timeout_seconds or DEFAULT_TEST_TIMEOUT_SECONDS)
    if not command:
        return {
            "status": "NOT_CONFIGURED",
            "source": source,
            "isolation": "process",
            "isolation_note": "no test command to run",
            "hint": "Set one with: agimaestro project-settings set --project <key> --test-command \"...\"",
        }
    mode = isolation if isolation in TEST_ISOLATION_MODES else "auto"
    note: str | None = None
    # Read before the run: the tests may leave files behind that look like another stack's manifest.
    stack = detect_stack(worktree_path) if source.startswith("detected") else None
    others = _other_tested_stacks(worktree_path, stack) if stack is not None else []
    covered = {"note": f"The repository also has {', '.join(others)} tests, which this test command does not run."} \
        if others else {}
    if require_container or mode == "auto":
        container, note = _container_attempt(
            worktree_path, command, source=source, timeout=timeout, project_key=project_key,
            test_image=test_image,
        )
        if container is not None:
            return {**container, **covered}
        if require_container:
            reason = str(note or "the container could not run")
            return {
                "status": "ERROR",
                "source": source,
                "command": command,
                "isolation": "container",
                "isolation_note": reason,
                "required_container": True,
                "error": f"the tests must run in a container and it could not run: {reason}",
                **covered,
            }
    return {**_run_in_process(worktree_path, command, source=source, timeout=timeout, isolation_note=note), **covered}


# --- the container runner (ADR 0012 §5) -------------------------------------------------------------------------

CONTAINER_IMAGE_PREFIX = "agimaestro-test"
CONTAINER_WORKDIR = "/work"
CONTAINER_DEPS_DIR = "/deps"
CONTAINER_NODE_MODULES = "/deps/node_modules"
CONTAINER_USER = "1000:1000"
CONTAINER_MEMORY = "2g"
CONTAINER_CPUS = "2"
CONTAINER_PIDS_LIMIT = "512"
DOCKER_PROBE_TIMEOUT_SECONDS = 10
DOCKER_BUILD_TIMEOUT_SECONDS = 1800
DOCKER_KILL_TIMEOUT_SECONDS = 30
DEFAULT_PYTHON_IMAGE_VERSION = "3.12"
DEFAULT_NODE_IMAGE_VERSION = "22"
DEFAULT_GO_IMAGE_VERSION = "1.24"
DEFAULT_RUST_IMAGE_VERSION = "1.85"
DEFAULT_DOTNET_IMAGE_VERSION = "8.0"
DEFAULT_JAVA_IMAGE_VERSION = "21"
# The official base image of each stack's test container, one table for all of them: ``{v}`` is the version the
# project's manifest names, else the default above. Java has one image per build tool, because the image must ship
# the tool the tests run with.
STACK_TEST_IMAGES: dict[str, str] = {
    "python": "python:{v}-slim",
    "node": "node:{v}-slim",
    "go": "golang:{v}-alpine",
    "rust": "rust:{v}-slim-bookworm",
    "dotnet": "mcr.microsoft.com/dotnet/sdk:{v}",
    "java": "eclipse-temurin:{v}-jdk",
    "java-maven": "maven:3.9-eclipse-temurin-{v}",
    "java-gradle": "gradle:8-jdk{v}",
}
DEFAULT_IMAGE_VERSIONS: dict[str, str] = {
    "python": DEFAULT_PYTHON_IMAGE_VERSION,
    "node": DEFAULT_NODE_IMAGE_VERSION,
    "go": DEFAULT_GO_IMAGE_VERSION,
    "rust": DEFAULT_RUST_IMAGE_VERSION,
    "dotnet": DEFAULT_DOTNET_IMAGE_VERSION,
    "java": DEFAULT_JAVA_IMAGE_VERSION,
    "java-maven": DEFAULT_JAVA_IMAGE_VERSION,
    "java-gradle": DEFAULT_JAVA_IMAGE_VERSION,
}
CONTAINER_SOURCE_DIR = f"{CONTAINER_WORKDIR}/src"
# The dependency caches the image prefetches live here, outside the worktree and outside /root: the tests run as
# another user, on a read-only root, so a cache under /root is invisible to them and a cache they must write to is
# unwritable. Every one of them is made readable for every user when the image is built.
CONTAINER_CACHE_ROOT = "/opt/agm-cache"
CONTAINER_CARGO_CACHE = f"{CONTAINER_CACHE_ROOT}/cargo"
CONTAINER_NUGET_CACHE = f"{CONTAINER_CACHE_ROOT}/nuget"
CONTAINER_MAVEN_CACHE = f"{CONTAINER_CACHE_ROOT}/maven"
CONTAINER_GRADLE_CACHE = f"{CONTAINER_CACHE_ROOT}/gradle"
# Cargo and Gradle write beside their cache (a package lock, metadata and journal files), so their copy lives in the
# /tmp tmpfs -- the only place the container may write -- and the tool is pointed at the copy.
CONTAINER_TMP_CACHE_ROOT = "/tmp/agm-cache"
CONTAINER_ENTRYPOINT_FILE = "agm-entrypoint.sh"
CONTAINER_ENTRYPOINT = f"{CONTAINER_DEPS_DIR}/{CONTAINER_ENTRYPOINT_FILE}"

Runner = Callable[..., subprocess.CompletedProcess]


def _default_runner(cmd: list[str], *, timeout: float = 60,
                    cwd: str | None = None,
                    env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Run one CLI call. ``cwd`` is for the tool runner's ``PATH`` mode (ADR 0014 §4): a tool binary runs with the
    repository as its working directory, while every container call keeps the caller's. ``env`` is the same mode's
    environment (osv-scanner's database directory); ``None`` inherits the caller's."""
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, stdin=subprocess.DEVNULL, cwd=cwd, env=env,
                          **osplatform.no_window_kwargs())


RUN: Runner = _default_runner  # test seam: every docker/wsl call goes through it


@dataclass(frozen=True)
class DockerRuntime:
    """How to call Docker on this host, and whether host paths must be translated for it.

    ``command`` is ``["docker"]`` when the host's CLI answers, or ``["wsl.exe", "-e", "docker"]`` when only the
    default WSL distribution's does. ``translate_paths`` says that a host path must be given to that CLI the way
    the distribution sees it (``C:\\x\\y`` -> ``/mnt/c/x/y``).
    """

    command: list[str]
    translate_paths: bool = False
    server_version: str = ""

    def path(self, path: Path) -> str:
        """A host path as this runtime's Docker CLI must receive it."""
        return osplatform.wsl_path(path) if self.translate_paths else str(path)


_UNSET = object()
_DOCKER_RUNTIME: Any = _UNSET
# When the cached answer was taken, on the monotonic clock. The answer is kept for a short while, not for the life
# of the process: a long-running Engine started before Docker Desktop came up would otherwise report Docker as
# unreachable, and skip the container runner and the orphan cleanup, until it is restarted. A positive answer is
# kept longer than a negative one (a missing Docker Desktop is what usually changes minutes after login).
DOCKER_RUNTIME_TTL_SECONDS = 60.0
DOCKER_RUNTIME_MISS_TTL_SECONDS = 15.0
_DOCKER_RUNTIME_AT = 0.0

# Tests set this so that nothing in the suite can reach a real Docker daemon: a container run is slow and, on a
# machine with Docker, would run the audited project's tests for real. Like AGI_MAESTRO_SKIP_BACKENDS, it only ever
# removes capability; a test that needs the container runner clears it and injects a fake CLI through ``RUN``.
SKIP_DOCKER_ENV = "AGI_MAESTRO_SKIP_DOCKER"


def _docker_skipped() -> bool:
    return os.environ.get(SKIP_DOCKER_ENV) == "1"


def _docker_answers(command: list[str]) -> str | None:
    """The Docker server version the CLI reports within the probe timeout, or None when it does not answer."""
    try:
        res = RUN([*command, "version", "--format", "{{.Server.Version}}"], timeout=DOCKER_PROBE_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode != 0:
        return None
    version = (res.stdout or "").strip()
    return version or None


def _detect_docker_runtime() -> DockerRuntime | None:
    version = _docker_answers(["docker"])
    if version:
        return DockerRuntime(command=["docker"], server_version=version)
    if osplatform.IS_WINDOWS:
        # Docker Desktop's CLI is not always on the host's PATH; the default WSL distribution usually has it.
        wsl = ["wsl.exe", "-e", "docker"]
        version = _docker_answers(wsl)
        if version:
            return DockerRuntime(command=wsl, translate_paths=True, server_version=version)
    return None


def docker_runtime(*, refresh: bool = False, clock: Callable[[], float] | None = None) -> DockerRuntime | None:
    """How to reach Docker, or None when it is not reachable, cached for a short while.

    The host's ``docker`` CLI is tried first, then (on Windows) ``wsl.exe -e docker`` in the default distribution.
    ``AGI_MAESTRO_SKIP_DOCKER=1`` answers None without calling any CLI, and without caching that answer, so a test
    that clears the guard still probes.

    The probe starts a CLI, so its answer is reused — but only for :data:`DOCKER_RUNTIME_TTL_SECONDS` when Docker
    answered and :data:`DOCKER_RUNTIME_MISS_TTL_SECONDS` when it did not. The Engine and the local web GUI live for
    days: a process-lifetime cache made them report Docker as unreachable (no container runner, no orphan cleanup)
    after a start that happened before Docker Desktop was up, and report a stopped Docker as usable. ``refresh``
    forces a probe, and ``clock`` (a monotonic clock by default) is the test seam that moves the deadline.
    """
    global _DOCKER_RUNTIME, _DOCKER_RUNTIME_AT
    if _docker_skipped():
        return None
    now = (clock or time.monotonic)()
    ttl = DOCKER_RUNTIME_TTL_SECONDS if _DOCKER_RUNTIME is not _UNSET and _DOCKER_RUNTIME is not None \
        else DOCKER_RUNTIME_MISS_TTL_SECONDS
    if refresh or _DOCKER_RUNTIME is _UNSET or now - _DOCKER_RUNTIME_AT >= ttl:
        _DOCKER_RUNTIME = _detect_docker_runtime()
        _DOCKER_RUNTIME_AT = now
    return _DOCKER_RUNTIME


def reset_docker_runtime() -> None:
    """Forget the cached detection, so the next call probes again (tests replace the CLI runner)."""
    global _DOCKER_RUNTIME, _DOCKER_RUNTIME_AT
    _DOCKER_RUNTIME = _UNSET
    _DOCKER_RUNTIME_AT = 0.0


_VERSION_NUMBER = re.compile(r"(\d+)(?:\.(\d+))?")


def _version_from_text(text: str, *, parts: int) -> str | None:
    """The first version in ``text``, as ``major.minor`` (``parts=2``) or ``major`` (``parts=1``)."""
    match = _VERSION_NUMBER.search(text or "")
    if match is None:
        return None
    if parts == 1 or match.group(2) is None:
        return match.group(1)
    return f"{match.group(1)}.{match.group(2)}"


def _pyproject(repo_path: Path) -> dict[str, Any]:
    try:
        raw = (repo_path / "pyproject.toml").read_bytes()
    except OSError:
        return {}
    try:
        data = tomllib.loads(raw.decode("utf-8-sig"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _python_image_version(repo_path: Path) -> str:
    """The Python version the image uses: ``.python-version``, else ``requires-python``'s lower bound, else 3.12."""
    try:
        text = (repo_path / ".python-version").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    words = text.split()
    version = _version_from_text(words[0], parts=2) if words else None
    if version:
        return version
    project = _pyproject(repo_path).get("project")
    requires = str(project.get("requires-python") or "") if isinstance(project, dict) else ""
    return _version_from_text(requires, parts=2) or DEFAULT_PYTHON_IMAGE_VERSION


def _node_image_version(repo_path: Path) -> str:
    """The Node major version the image uses: ``.nvmrc``, else ``engines.node``, else 22."""
    try:
        text = (repo_path / ".nvmrc").read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    version = _version_from_text(text.strip(), parts=1)
    if version:
        return version
    try:
        pkg = json.loads((repo_path / "package.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pkg = {}
    engines = pkg.get("engines") if isinstance(pkg, dict) else None
    node = str(engines.get("node") or "") if isinstance(engines, dict) else ""
    return _version_from_text(node, parts=1) or DEFAULT_NODE_IMAGE_VERSION


def _executable_name(arg: str) -> str:
    """The bare name of a command's executable, whatever the platform's path separator and extension."""
    name = re.split(r"[\\/]", arg or "")[-1].lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


# A Java wrapper downloads its distribution on first use and the container has no network, so there the image's own
# build tool runs instead of the project's script. A `.bat` could not start there at all.
_WINDOWS_JAVA_WRAPPERS = {"gradlew.bat": "gradle", "mvnw.cmd": "mvn"}
_SHELL_JAVA_WRAPPERS = {"./gradlew": "gradle", "./mvnw": "mvn"}


def _windows_wrapper_command(command: list[str]) -> list[str] | None:
    """``cmd /c gradlew.bat test`` as ``gradle test``, or ``None`` for any other command (ADR 0012 §5)."""
    if len(command) < 3 or _executable_name(command[0]) != "cmd":
        return None
    if str(command[1]).lower() not in ("/c", "/k"):
        return None
    tool = _WINDOWS_JAVA_WRAPPERS.get(str(command[2]).replace("\\", "/").rsplit("/", 1)[-1].lower())
    if tool is None:
        return None
    return [tool, *command[3:]]


def _command_language(command: list[str]) -> str | None:
    """The ecosystem a test command belongs to, from its executable (a venv's ``python.exe``, ``npm.cmd``, ...)."""
    if not command:
        return None
    if _windows_wrapper_command(command) is not None:
        return "java"
    name = _executable_name(command[0])
    if name.startswith("python") or name in ("pytest", "py.test", "uv", "poetry", "pipenv", "tox", "nox"):
        return "python"
    if name in ("npm", "node", "npx", "yarn", "pnpm", "bun", "bunx"):
        return "node"
    if name in ("go", "gotestsum"):
        return "go"
    if name in ("cargo", "rustc", "nextest"):
        return "rust"
    if name in ("dotnet", "msbuild", "vstest"):
        return "dotnet"
    if name in ("mvn", "mvnw", "gradle", "gradlew", "java", "maven", "gradle-wrapper"):
        return "java"
    return None


def _project_language(repo_path: Path, command: list[str]) -> str | None:
    language = _command_language(command)
    if language:
        return language
    stack = detect_stack(repo_path)
    return str(stack["stack"]) if stack else None


def base_test_image(repo_path: Path, command: list[str], *, test_image: str | None = None) -> str | None:
    """The image a container run starts from: the project's own image, else the stack's official one, else None.

    ``STACK_TEST_IMAGES`` holds one entry per stack next to the Python and Node ones; the version inside it is the one
    the project's manifest names, else the current default of ``DEFAULT_IMAGE_VERSIONS``.
    """
    if test_image:
        return test_image
    language = _project_language(repo_path, command)
    if language is None:
        return None
    stack = str(language)
    if stack == "java":
        # Maven and Gradle need an image that ships the build tool the tests run: the command's own wrapper says which
        # (a Windows `cmd /c gradlew.bat` is Gradle), and the project's manifest is the fallback.
        stack = "java-gradle" if _java_build_tool(repo_path, command) == "gradle" else "java-maven"
    template = STACK_TEST_IMAGES.get(stack)
    if template is None:
        return None
    return template.format(v=_stack_image_version(repo_path, stack))


def _java_build_tool(repo_path: Path, command: list[str]) -> str:
    """Which build tool a Java test command runs: the wrapper the command names, else the repository's manifest."""
    wrapper = _windows_wrapper_command(command) or command
    name = _executable_name(wrapper[0]) if wrapper else ""
    if "gradle" in name:
        return "gradle"
    if name.startswith("mvn"):
        return "maven"
    return "gradle" if str((detect_stack(repo_path) or {}).get("build")) == "gradle" else "maven"


def _stack_image_version(repo_path: Path, stack: str) -> str:
    """The version of a stack's image: what its manifest names, else the current default."""
    reader = {
        "python": _python_image_version,
        "node": _node_image_version,
        "go": _go_image_version,
        "rust": _rust_image_version,
        "dotnet": _dotnet_image_version,
    }.get(stack, _java_image_version)
    try:
        version = reader(repo_path)
    except (OSError, ValueError):
        version = None
    return version or DEFAULT_IMAGE_VERSIONS[stack]


def _go_image_version(repo_path: Path) -> str | None:
    """The Go version the module needs: the ``go`` directive of ``go.mod``, else the toolchain line."""
    try:
        text = (repo_path / "go.mod").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 2 and words[0] == "go":
            version = _version_from_text(words[1], parts=2)
            if version:
                return version
        if len(words) >= 3 and words[0] == "toolchain" and words[1].startswith("go"):
            version = _version_from_text(words[1], parts=2)
            if version:
                return version
    return None


def _rust_image_version(repo_path: Path) -> str | None:
    """The Rust version the project pins: ``rust-toolchain.toml``/``rust-toolchain``, else ``rust-version``."""
    for name in ("rust-toolchain.toml", "rust-toolchain"):
        try:
            text = (repo_path / name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        version = _version_from_text(text, parts=2)
        if version:
            return version
    try:
        text = (repo_path / "Cargo.toml").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r"rust-version\s*=\s*[\"']([^\"']+)[\"']", text)
    return _version_from_text(match.group(1), parts=2) if match else None


def _dotnet_image_version(repo_path: Path) -> str | None:
    """The .NET SDK version the project targets: ``global.json``, else the first project's ``TargetFramework``."""
    try:
        sdk = json.loads((repo_path / "global.json").read_text(encoding="utf-8", errors="replace")).get("sdk") or {}
        version = _version_from_text(str(sdk.get("version") or ""), parts=2)
        if version:
            return version
    except (OSError, ValueError, AttributeError):
        pass
    manifest = _dotnet_manifest(repo_path)
    if manifest is None or not manifest.endswith((".csproj", ".fsproj", ".vbproj")):
        return None
    try:
        text = (repo_path / manifest).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r"<TargetFrameworks?>\s*net(\d+)\.(\d+)", text)
    return f"{match.group(1)}.{match.group(2)}" if match else None


def _java_image_version(repo_path: Path) -> str | None:
    """The Java version the project builds with: ``.java-version``, the Maven properties, or Gradle's release."""
    try:
        words = (repo_path / ".java-version").read_text(encoding="utf-8", errors="replace").split()
        version = _version_from_text(words[0], parts=1) if words else None
        if version:
            return version
    except OSError:
        pass
    try:
        pom = (repo_path / "pom.xml").read_text(encoding="utf-8", errors="replace")
    except OSError:
        pom = ""
    for pattern in (r"<java\.version>\s*([^<\s]+)", r"<maven\.compiler\.(?:release|source)>\s*([^<\s]+)",
                    r"<release>\s*([^<\s]+)"):
        match = re.search(pattern, pom)
        if match:
            version = _version_from_text(match.group(1), parts=1)
            if version:
                return version
    for name in _GRADLE_MANIFESTS:
        try:
            text = (repo_path / name).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = re.search(r"(?:sourceCompatibility|targetCompatibility|JavaVersion\.VERSION_|jvmToolchain\()\s*"
                          r"[\"']?(?:1\.)?(\d+)", text)
        if match:
            return match.group(1)
    return None


_PYTHON_DEPENDENCY_FILES = ("pyproject.toml", "poetry.lock", "uv.lock", "pdm.lock")
_NODE_DEPENDENCY_FILES = ("package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb",
                          "bun.lock")
_GO_DEPENDENCY_FILES = ("go.mod", "go.sum")
_RUST_DEPENDENCY_FILES = ("Cargo.toml", "Cargo.lock")
_MAVEN_DEPENDENCY_FILES = ("pom.xml",)
_GRADLE_DEPENDENCY_FILES = ("build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
                            "gradle.properties")


def _dotnet_solution_projects(repo_path: Path, solution: str) -> list[str]:
    """The project files a ``.sln`` names, with their folders, relative to the repository and sorted.

    ``dotnet restore Solution.sln`` reads the solution and restores every project it names. The build context holds
    only the dependency files, so an image built from the solution alone ran ``dotnet restore`` on a solution whose
    projects were not there, and the build failed before any test could start. A solution folder (a ``Project``
    entry whose path is no project file) and a path that leaves the repository are skipped.
    """
    try:
        text = (repo_path / solution).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    base = Path(solution).parent
    projects: list[str] = []
    for match in re.finditer(r'^Project\("[^"]*"\)\s*=\s*"[^"]*",\s*"([^"]+)"', text, re.MULTILINE):
        raw = match.group(1).replace("\\", "/").strip()
        if not raw.lower().endswith((".csproj", ".fsproj", ".vbproj")):
            continue  # a solution folder, a shared project or something the restore does not open by itself
        relative = (base / raw).as_posix() if str(base) != "." else raw
        if relative.startswith("/") or ".." in Path(relative).parts:
            continue  # a path that leaves the repository is never copied into the build context
        if (repo_path / relative).is_file() and relative not in projects:
            projects.append(relative)
    return sorted(projects)


def dependency_files(repo_path: Path, language: str | None) -> list[str]:
    """The dependency files the cached image is built from, relative to the worktree and sorted."""
    names: list[str] = []
    if language == "python":
        names += sorted(p.name for p in repo_path.glob("requirements*.txt") if p.is_file())
        names += [n for n in _PYTHON_DEPENDENCY_FILES if (repo_path / n).is_file()]
    elif language == "node":
        names += [n for n in _NODE_DEPENDENCY_FILES if (repo_path / n).is_file()]
    elif language == "go":
        names += [n for n in _GO_DEPENDENCY_FILES if (repo_path / n).is_file()]
    elif language == "rust":
        names += [n for n in _RUST_DEPENDENCY_FILES if (repo_path / n).is_file()]
    elif language == "dotnet":
        names += [n for n in ("global.json", "nuget.config", "NuGet.config") if (repo_path / n).is_file()]
        # The files a restore reads besides the manifest: central package management and the build-wide props.
        names += [n for n in ("Directory.Build.props", "Directory.Build.targets", "Directory.Packages.props")
                  if (repo_path / n).is_file()]
        manifest = _dotnet_manifest(repo_path)
        if manifest is not None and manifest.endswith((".csproj", ".fsproj", ".vbproj", ".sln")):
            names.append(manifest)
            if manifest.endswith(".sln"):
                # `dotnet restore` reads the solution and restores the projects it names: without them, with their
                # folders, the restore step cannot run at all in the build context.
                names += _dotnet_solution_projects(repo_path, manifest)
    elif language == "java":
        names += [n for n in _MAVEN_DEPENDENCY_FILES if (repo_path / n).is_file()]
        names += [n for n in _GRADLE_DEPENDENCY_FILES if (repo_path / n).is_file()]
    return sorted(set(names))


def _dependency_files_mention(repo_path: Path, files: list[str], needle: str) -> bool:
    for name in files:
        try:
            if needle in (repo_path / name).read_text(encoding="utf-8", errors="replace").lower():
                return True
        except OSError:
            continue
    return False


GENERATED_REQUIREMENTS_FILE = "requirements.agimaestro.txt"
# The extras a project's tests need; other extras (docs, linting) are not installed.
_PYPROJECT_TEST_EXTRAS = ("test", "tests", "dev")


@dataclass(frozen=True)
class _InstallPlan:
    """The dependency layer of the cached image.

    ``lines`` are the Dockerfile lines, ``files`` the extra files they need in the build context (a generated
    requirements file, the image's entrypoint), and ``fallback`` the reason the container cannot be used at all: then
    the process runner runs the tests instead of the image installing something guessed.
    """

    lines: list[str]
    files: list[tuple[str, bytes]]
    fallback: str | None = None


def _cache_lines(environment: list[str], prefetch: str) -> list[str]:
    """The Dockerfile lines that prefetch a toolchain's dependencies into the image's cache root.

    The prefetch runs as root, so it would otherwise leave its cache in ``/root/.nuget`` and the like, where the
    user the tests run as cannot see it. ``environment`` points the tool at ``CONTAINER_CACHE_ROOT`` instead, and the
    cache is made readable for every user once it is there.
    """
    return [
        *environment,
        f"RUN mkdir -p {CONTAINER_CACHE_ROOT}",
        prefetch,
        f"RUN chmod -R a+rX {CONTAINER_CACHE_ROOT}",
    ]


def _cache_install_plan(lines: list[str]) -> _InstallPlan:
    """The plan of a stack whose dependencies must be prefetched: its prefetch lines and the image's entrypoint."""
    return _InstallPlan(lines=lines, files=[(CONTAINER_ENTRYPOINT_FILE, container_entrypoint_script())])


def _pyproject_requirements(repo_path: Path) -> tuple[str | None, str | None]:
    """The dependencies ``pyproject.toml`` declares, as requirements-file text, or (None, why they are unknown).

    ``[project].dependencies`` plus the ``test``/``tests``/``dev`` extras are what the tests need. The project itself
    is not installed: the worktree is mounted at ``/work``, so its sources are already importable there, and
    ``pip install .`` would need the README, the package directory and a dynamic version that the build context does
    not hold. A Poetry/PDM project without a ``[project]`` table, or one whose dependencies are dynamic, is not
    guessed at.
    """
    project = _pyproject(repo_path).get("project")
    if not isinstance(project, dict):
        return None, ("pyproject.toml has no [project] table (Poetry/PDM layout): its dependencies cannot be read "
                      "without guessing")
    dynamic = project.get("dynamic")
    if isinstance(dynamic, list) and "dependencies" in [str(name) for name in dynamic]:
        return None, "pyproject.toml declares [project].dependencies as dynamic: its dependencies cannot be read"
    requirements: list[str] = []
    dependencies = project.get("dependencies")
    if isinstance(dependencies, list):
        requirements += [str(dep).strip() for dep in dependencies if str(dep).strip()]
    extras = project.get("optional-dependencies")
    if isinstance(extras, dict):
        for name in _PYPROJECT_TEST_EXTRAS:
            group = extras.get(name)
            if isinstance(group, list):
                requirements += [str(dep).strip() for dep in group if str(dep).strip()]
    return "\n".join(requirements) + "\n", None


def _install_lines(repo_path: Path, language: str | None, files: list[str]) -> _InstallPlan:
    """The Dockerfile lines that install the project's dependencies (the only step with network).

    They depend on the base image and the dependency files only, never on the test command: the cached image's tag
    is a digest of exactly those, so the same tag must always mean the same image.
    """
    if language == "python":
        requirements = [f for f in files if f.startswith("requirements") and f.endswith(".txt")]
        lines: list[str] = []
        generated: list[tuple[str, bytes]] = []
        if requirements:
            lines.append("RUN pip install --no-cache-dir " + " ".join(f"-r {f}" for f in requirements))
        elif "pyproject.toml" in files:
            text, reason = _pyproject_requirements(repo_path)
            if reason is not None:
                return _InstallPlan(lines=[], files=[], fallback=reason)
            generated.append((GENERATED_REQUIREMENTS_FILE, text.encode("utf-8")))
            lines.append(f"RUN pip install --no-cache-dir -r {GENERATED_REQUIREMENTS_FILE}")
        # pip installs into the image's own site-packages, which the image's interpreter already searches: the tests
        # in /work see those dependencies without PYTHONPATH (which the container environment drops anyway).
        # The control plane runs pytest itself, so the image must have it even when the project's own dependency
        # files do not list it (a project that runs its tests from a virtualenv often does not).
        if not _dependency_files_mention(repo_path, files, "pytest") and not any(
                b"pytest" in data.lower() for _, data in generated):
            lines.append("RUN pip install --no-cache-dir pytest")
        return _InstallPlan(lines=lines, files=generated)
    if language == "node":
        if "package-lock.json" in files:
            return _InstallPlan(lines=["RUN npm ci --no-audit --no-fund"], files=[])
        if "pnpm-lock.yaml" in files:
            return _InstallPlan(lines=["RUN corepack enable && pnpm install --frozen-lockfile"], files=[])
        if "yarn.lock" in files:
            return _InstallPlan(lines=["RUN corepack enable && yarn install --frozen-lockfile"], files=[])
        if "bun.lockb" in files or "bun.lock" in files:
            return _InstallPlan(lines=["RUN npm install -g bun && bun install --frozen-lockfile"], files=[])
        if "package.json" in files:
            return _InstallPlan(lines=["RUN npm install --no-audit --no-fund"], files=[])
    if language == "go":
        # The module cache is what makes the offline run possible: the tests themselves run with no network.
        return _InstallPlan(lines=["RUN go mod download"], files=[])
    if language == "rust":
        return _cache_install_plan(_cache_lines([f"ENV CARGO_HOME={CONTAINER_CARGO_CACHE}"], "RUN cargo fetch"))
    if language == "dotnet":
        manifest = _dotnet_manifest(repo_path)
        # The solution names its projects; `dotnet restore` needs the file to read them, and needs them to be there.
        restore = f"RUN dotnet restore {manifest}" if manifest else "RUN dotnet restore"
        return _cache_install_plan(_cache_lines([f"ENV NUGET_PACKAGES={CONTAINER_NUGET_CACHE}"], restore))
    if language == "java":
        if "pom.xml" in files:
            return _cache_install_plan(_cache_lines(
                [f"ENV MAVEN_OPTS=-Dmaven.repo.local={CONTAINER_MAVEN_CACHE}"],
                "RUN mvn -B -q -DskipTests dependency:go-offline",
            ))
        if any(name.startswith(("build.gradle", "settings.gradle")) for name in files):
            # The image ships Gradle itself, so the dependencies can be resolved without the project's wrapper.
            return _cache_install_plan(_cache_lines(
                [f"ENV GRADLE_USER_HOME={CONTAINER_GRADLE_CACHE}"],
                "RUN gradle --no-daemon -q dependencies",
            ))
    return _InstallPlan(lines=[], files=[])


def container_entrypoint_script() -> bytes:
    """The entrypoint of a dependency image: run the test command with the prefetched caches where it can read them.

    The image builds every cache as root under ``CONTAINER_CACHE_ROOT``, which is made world-readable but stays
    read-only at test time (``--read-only``), while the tests run as ``CONTAINER_USER``. NuGet and Maven only read
    theirs, so each is named through the tool's own variable. Cargo and Gradle write beside theirs — Cargo's package
    lock, Gradle's metadata and journal — so the copy in the /tmp tmpfs is made first, as the test's own user, and
    the tool is pointed at it. The command itself is exec'd untouched: no shell, no quoting of the project's argv.
    """
    return "\n".join([
        "#!/bin/sh",
        "# Written by AGI Maestro: the image's dependency caches are read-only, and the tests run as another user.",
        "set -eu",
        "copy_cache() {",
        '    [ -d "$1" ] || return 0',
        '    mkdir -p "$2"',
        '    cp -R "$1"/. "$2"/',
        "}",
        f"copy_cache {CONTAINER_CARGO_CACHE} {CONTAINER_TMP_CACHE_ROOT}/cargo",
        f"copy_cache {CONTAINER_GRADLE_CACHE} {CONTAINER_TMP_CACHE_ROOT}/gradle",
        f"if [ -d {CONTAINER_TMP_CACHE_ROOT}/cargo ]; then "
        f"CARGO_HOME={CONTAINER_TMP_CACHE_ROOT}/cargo; export CARGO_HOME; fi",
        f"if [ -d {CONTAINER_TMP_CACHE_ROOT}/gradle ]; then "
        f"GRADLE_USER_HOME={CONTAINER_TMP_CACHE_ROOT}/gradle; export GRADLE_USER_HOME; fi",
        f"if [ -d {CONTAINER_NUGET_CACHE} ]; then NUGET_PACKAGES={CONTAINER_NUGET_CACHE}; "
        "export NUGET_PACKAGES; fi",
        f"if [ -d {CONTAINER_MAVEN_CACHE} ]; then "
        f'MAVEN_OPTS="-Dmaven.repo.local={CONTAINER_MAVEN_CACHE} ${{MAVEN_OPTS:-}}"; export MAVEN_OPTS; fi',
        'exec "$@"',
        "",
    ]).encode("utf-8")


def container_cache_environment(command: list[str]) -> dict[str, str]:
    """The variables that point a test command at the dependency caches an image built here prefetches.

    The same places ``_dockerfile`` builds and ``container_entrypoint_script`` prepares, named the way each toolchain
    reads them: ``CARGO_HOME``, ``NUGET_PACKAGES``, ``GRADLE_USER_HOME`` and Maven's ``maven.repo.local`` system
    property (which only ``MAVEN_OPTS`` can carry into ``mvn test``). Empty for a stack that prefetches nothing.
    """
    language = _command_language(command)
    if language == "rust":
        return {"CARGO_HOME": f"{CONTAINER_TMP_CACHE_ROOT}/cargo"}
    if language == "dotnet":
        return {"NUGET_PACKAGES": CONTAINER_NUGET_CACHE}
    if language == "java":
        return {
            "MAVEN_OPTS": f"-Dmaven.repo.local={CONTAINER_MAVEN_CACHE}",
            "GRADLE_USER_HOME": f"{CONTAINER_TMP_CACHE_ROOT}/gradle",
        }
    return {}


def _dockerfile(base: str, files: list[str], install_lines: list[str], language: str | None = None) -> str:
    lines = [f"FROM {base}", f"WORKDIR {CONTAINER_DEPS_DIR}"]
    if files:
        flat = [name for name in files if "/" not in name]
        if flat:
            lines.append("COPY " + " ".join(flat) + " ./")
        # A file the project keeps in a folder keeps it: `dotnet restore` looks for the project a solution names
        # where the solution says it is, so the build context carries the same layout.
        lines += [f'COPY ["{name}", "{name}"]' for name in files if "/" in name]
    lines += install_lines
    if CONTAINER_ENTRYPOINT_FILE in files:
        # The image's own entrypoint puts the caches where the user the tests run as can use them.
        lines += [f"RUN chmod 0755 {CONTAINER_ENTRYPOINT_FILE}", f'ENTRYPOINT ["{CONTAINER_ENTRYPOINT}"]']
    if language == "node":
        # The dependencies are installed under /deps but the tests run in /work: make them resolvable from there.
        # NODE_PATH covers require()/import, and the .bin directory first on PATH covers the test runner's own
        # binaries (jest, mocha, tsc). Both are the image's, never the host's.
        lines += [f"ENV NODE_PATH={CONTAINER_NODE_MODULES}", f"ENV PATH={CONTAINER_NODE_MODULES}/.bin:$PATH"]
    return "\n".join(lines) + "\n"


def _repository_name(project_key: str) -> str:
    """A project key as a Docker repository name (lowercase, no character a tag cannot hold)."""
    name = re.sub(r"[^a-z0-9._-]+", "-", (project_key or "").lower()).strip("-._")
    return name or "project"


def image_tag(project_key: str, base: str, files: list[tuple[str, bytes]]) -> str:
    """The cached image's tag: the base image and the dependency files' names and contents, 16 hex digits."""
    digest = hashlib.sha256()
    digest.update(base.encode("utf-8"))
    for name, data in files:
        digest.update(b"\0" + name.encode("utf-8") + b"\0" + data)
    return f"{CONTAINER_IMAGE_PREFIX}/{_repository_name(project_key)}:{digest.hexdigest()[:16]}"


def inspect_image_exists(runtime: DockerRuntime, tag: str) -> bool | None:
    """Whether ``tag`` is present in the local container store, or ``None`` if the probe itself failed."""
    try:
        res = RUN([*runtime.command, "image", "inspect", "--format", "{{.Id}}", tag],
                  timeout=DOCKER_PROBE_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if res.returncode == 0:
        return True
    output = f"{res.stderr or ''}\n{res.stdout or ''}".lower()
    if "no such image" in output or "image not known" in output:
        return False
    return None


def _image_exists(runtime: DockerRuntime, tag: str) -> bool:
    return inspect_image_exists(runtime, tag) is True


def _build_image(runtime: DockerRuntime, tag: str, dockerfile: str, files: list[tuple[str, bytes]]) -> str | None:
    """Build the cached dependency image from a throw-away context holding only the dependency files.

    Returns None on success, else a short reason for the fallback. The build is the only step with network.
    """
    context = Path(tempfile.mkdtemp(prefix="agimaestro-image-"))
    try:
        for name, data in files:
            target = context / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (context / "Dockerfile").write_text(dockerfile, encoding="utf-8")
        try:
            res = RUN([*runtime.command, "build", "--tag", tag, "--file", runtime.path(context / "Dockerfile"),
                       runtime.path(context)], timeout=DOCKER_BUILD_TIMEOUT_SECONDS)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"the dependency image build did not finish ({type(exc).__name__})"
        if res.returncode != 0:
            tail = " / ".join(((res.stderr or "") + (res.stdout or "")).strip().splitlines()[-3:])
            reason = "the dependency image build failed while prefetching the project's dependencies" + (
                f": {tail}" if tail else ""
            )
            return redact_report_text(reason)[:300]
        return None
    finally:
        shutil.rmtree(context, ignore_errors=True)


# A Linux container cannot use the host's own paths: PATH, SYSTEMROOT, USERPROFILE, a virtualenv's location and
# the like would point at directories that do not exist there. Everything else the process runner allows is passed.
_CONTAINER_ENV_EXCLUDE = {
    # the host's own system and user paths
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES",
    "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432",
    "PUBLIC", "ALLUSERSPROFILE", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "DRIVERDATA", "PSMODULEPATH",
    "MSYSTEM", "MINGW_PREFIX",
    # toolchain homes, caches and certificate files, which are host directories too
    "VIRTUAL_ENV", "CONDA_PREFIX", "JAVA_HOME", "GOROOT", "GOPATH", "GOMODCACHE", "GOCACHE", "GOENV", "GOBIN",
    "CARGO_HOME", "RUSTUP_HOME", "NVM_HOME", "NVM_SYMLINK", "DOTNET_ROOT", "DOTNET_CLI_HOME", "NUGET_PACKAGES",
    "GRADLE_USER_HOME", "MAVEN_CONFIG", "M2_HOME", "GEM_HOME", "GEM_PATH", "BUNDLE_PATH", "BUNDLE_BIN",
    "BUNDLE_APP_CONFIG", "PLAYWRIGHT_BROWSERS_PATH", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE", "PIP_CERT", "PIP_CONFIG_FILE", "PIP_CACHE_DIR", "NPM_CONFIG_CACHE", "NPM_CONFIG_PREFIX",
    "NPM_CONFIG_USERCONFIG", "NODE_PATH", "UV_CACHE_DIR", "UV_PYTHON", "POETRY_CACHE_DIR",
    "POETRY_VIRTUALENVS_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "PYTHONUSERBASE",
    "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_EXEC_PATH", "GIT_TEMPLATE_DIR", "GIT_SSH", "GIT_SSH_COMMAND",
}


def container_test_environment(base: dict[str, str] | None = None) -> dict[str, str]:
    """The allow-listed test environment minus the host's own paths, for a Linux container."""
    env = {name: value for name, value in project_test_environment(base).items()
           if name.upper() not in _CONTAINER_ENV_EXCLUDE}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["HOME"] = "/tmp"  # the only writable place (a tmpfs); npm and pytest want a home directory
    return _with_ci(env)


def _is_path(arg: str) -> bool:
    """Whether a command's executable is a path (``.venv/Scripts/pytest.exe``, ``venv/bin/pytest``, ``C:\\...``)."""
    return bool(re.search(r"[\\/]", arg or ""))


# A Python interpreter's own name: python, pythonw, python3, python3.13 (never python-lint or pythonista).
_PYTHON_INTERPRETER = re.compile(r"python(?:w|\d+(?:\.\d+)*)?")


def container_command(command: list[str], language: str | None, *, own_image: bool = False) -> list[str]:
    """The test command as the container runs it: a host path becomes the image's own executable.

    A virtualenv's ``.venv/Scripts/pytest.exe`` or ``venv/bin/pytest`` names a file that exists only on the host; the
    image has the same tools installed, so the base name without ``.exe`` is what runs there. Another relative path the
    project ships is kept as it is: the worktree is the container's working directory, so the file is still there. A
    Java wrapper (``./gradlew``, ``cmd /c mvnw.cmd``) becomes the image's ``gradle`` or ``mvn``: the container has no
    network, so the wrapper could not download its distribution. In an image of the project's own (``own_image``) it
    stays the wrapper, as its script: whoever built the image knows what is in it.
    """
    if not command:
        return command
    wrapper = _windows_wrapper_command(command)
    if wrapper is not None:
        return [f"./{'gradlew' if wrapper[0] == 'gradle' else 'mvnw'}", *wrapper[1:]] if own_image else wrapper
    executable = command[0]
    name = _executable_name(executable)
    if not name:
        return command
    if _PYTHON_INTERPRETER.fullmatch(name):
        # Any host interpreter (``C:\\Python315\\pythonw.exe``, ``.venv/bin/python3.13``) is the image's ``python``:
        # the image has no ``pythonw`` and no versioned name it was not built with.
        return ["python", *command[1:]]
    if executable.replace("\\", "/").startswith("./"):
        relative = "./" + name
        return [relative if own_image else _SHELL_JAVA_WRAPPERS.get(relative, relative), *command[1:]]
    if _is_path(executable):
        return [name, *command[1:]]
    if language == "node" and name in ("npm", "node", "npx", "yarn", "pnpm", "bun", "bunx"):
        return [name, *command[1:]]
    return command


def container_run_command(
    runtime: DockerRuntime, image: str, worktree_path: Path, command: list[str], name: str
) -> list[str]:
    """The ``docker run`` invocation: no network, only the worktree mounted, a non-root user, bounded resources.

    An image built here keeps its dependency caches under ``CONTAINER_CACHE_ROOT`` behind a read-only root, so the
    toolchain is pointed at them here, where the run is assembled. A project's own image is used as it is: only its
    author knows where its caches live.
    """
    args = [
        *runtime.command, "run", "--rm", "--name", name, "--network", "none", "--user", CONTAINER_USER,
        "--memory", CONTAINER_MEMORY, "--cpus", CONTAINER_CPUS, "--pids-limit", CONTAINER_PIDS_LIMIT,
        "--read-only", "--tmpfs", "/tmp", "-v", f"{runtime.path(worktree_path)}:{CONTAINER_WORKDIR}",
        "-w", CONTAINER_WORKDIR,
    ]
    env = container_test_environment()
    if image.startswith(f"{CONTAINER_IMAGE_PREFIX}/"):
        env.update(container_cache_environment(command))
    if _command_language(command) == "python" and (worktree_path / "src").is_dir():
        # A src/ layout: the package lives in src/, so `python -m pytest` from /work cannot import it unless that
        # directory is on the path. `[tool.pytest.ini_options] pythonpath` is not guaranteed to name it.
        env["PYTHONPATH"] = CONTAINER_SOURCE_DIR
    for key, value in sorted(env.items()):
        args += ["-e", f"{key}={value}"]
    return [*args, image, *command]


def _kill_container(runtime: DockerRuntime, name: str) -> None:
    """Stop a container whose ``docker run`` client was killed on timeout (``--rm`` then removes it)."""
    try:
        RUN([*runtime.command, "kill", name], timeout=DOCKER_KILL_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _timeout_output(exc: subprocess.TimeoutExpired) -> str:
    out = exc.stdout or b""
    if isinstance(out, bytes):
        return out.decode("utf-8", errors="replace")
    return str(out)


def _run_in_container(
    runtime: DockerRuntime, image: str, worktree_path: Path, command: list[str], *, source: str, timeout: int
) -> dict[str, Any]:
    name = f"agimaestro-test-{uuid.uuid4().hex}"
    run_command = container_run_command(runtime, image, worktree_path, command, name)
    started = time.monotonic()
    try:
        res = RUN(run_command, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _kill_container(runtime, name)
        return {
            "status": "TIMEOUT",
            "source": source,
            "command": command,
            "exit_code": None,
            "duration_seconds": round(time.monotonic() - started, 1),
            "timeout_seconds": timeout,
            "output_tail": redact_report_text(_timeout_output(exc)[-_OUTPUT_TAIL_CHARS:]),
            "isolation": "container",
            "image": image,
        }
    except OSError as exc:
        return {
            "status": "ERROR",
            "source": source,
            "command": command,
            "error": f"{type(exc).__name__}: {exc}",
            "isolation": "container",
            "image": image,
        }
    text = (res.stdout or "") + (res.stderr or "")
    return {
        "status": "PASSED" if res.returncode == 0 else "FAILED",
        "source": source,
        "command": command,
        "exit_code": res.returncode,
        "duration_seconds": round(time.monotonic() - started, 1),
        "timeout_seconds": timeout,
        "output_tail": redact_report_text(text[-_OUTPUT_TAIL_CHARS:]),
        "isolation": "container",
        "image": image,
    }


def _container_attempt(
    worktree_path: Path,
    command: list[str],
    *,
    source: str,
    timeout: int,
    project_key: str | None,
    test_image: str | None,
) -> tuple[dict[str, Any] | None, str | None]:
    """(result, None) when the tests ran in a container, else (None, why the process runner is used instead)."""
    runtime = docker_runtime()
    if runtime is None:
        return None, "Docker is not reachable"
    if not project_key:
        return None, "no project key to name the cached image"
    language = _project_language(worktree_path, command)
    base = base_test_image(worktree_path, command, test_image=test_image)
    if base is None:
        return None, "no container image for this project's test command"
    image = base
    if not test_image:
        files = dependency_files(worktree_path, language)
        plan = _install_lines(worktree_path, language, files)
        if plan.fallback is not None:
            return None, plan.fallback
        if plan.lines:
            contents: list[tuple[str, bytes]] = []
            for name in files:
                try:
                    contents.append((name, (worktree_path / name).read_bytes()))
                except OSError:
                    continue
            contents += plan.files
            context_files = [name for name, _ in contents]
            tag = image_tag(project_key, base, contents)
            if not _image_exists(runtime, tag):
                reason = _build_image(runtime, tag, _dockerfile(base, context_files, plan.lines, language), contents)
                if reason is not None:
                    # The prefetch is part of building the image, not a test run: the result says so, with the end of
                    # the build output, instead of handing the command to a runner that cannot start it either.
                    return {
                        "status": "ERROR",
                        "source": source,
                        "command": command,
                        "isolation": "container",
                        "isolation_note": reason,
                        "error": f"the tests could not start: {reason}",
                    }, None
            image = tag
    return _run_in_container(runtime, image, worktree_path,
                             container_command(command, language, own_image=bool(test_image)),
                             source=source, timeout=timeout), None


def _run_in_process(
    worktree_path: Path, command: list[str], *, source: str, timeout: int, isolation_note: str | None
) -> dict[str, Any]:
    """The process runner: the tests run as the user, with an allow-listed environment and their own process group."""
    env = project_test_environment()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    run_command, basetemp = _with_private_pytest_basetemp(command)
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            run_command, cwd=str(worktree_path), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env,
            stdin=subprocess.DEVNULL, **osplatform.own_session_kwargs(),
        )
    except OSError as exc:
        if basetemp:
            shutil.rmtree(basetemp, ignore_errors=True)
        result: dict[str, Any] = {"status": "ERROR", "source": source, "command": command,
                                  "error": f"{type(exc).__name__}: {exc}", "isolation": "process"}
        if isolation_note:
            result["isolation_note"] = isolation_note
        return result
    try:
        result = _collect(proc, command, source=source, timeout=timeout, started=started)
    finally:
        if basetemp:
            shutil.rmtree(basetemp, ignore_errors=True)
    result["isolation"] = "process"
    if isolation_note:
        result["isolation_note"] = isolation_note
    return result


def _is_pytest(command: list[str]) -> bool:
    if Path(command[0]).stem.lower() in ("pytest", "py.test"):
        return True
    return any(a == "-m" and i + 1 < len(command) and command[i + 1] == "pytest" for i, a in enumerate(command))


def _with_private_pytest_basetemp(command: list[str]) -> tuple[list[str], str | None]:
    """pytest keeps its temp dirs under a shared per-user folder and prunes old ones at exit; one stale entry
    there the user cannot delete (e.g. a dangling 'pytest-current' link) makes every run exit 1 although all
    tests passed. The control plane's run gets its own fresh --basetemp (unless the command already sets one)."""
    if not _is_pytest(command) or any(a == "--basetemp" or a.startswith("--basetemp=") for a in command):
        return command, None
    import tempfile

    basetemp = tempfile.mkdtemp(prefix="agimaestro-pytest-")
    return [*command, f"--basetemp={basetemp}"], basetemp


def _collect(
    proc: subprocess.Popen, command: list[str], *, source: str, timeout: int, started: float
) -> dict[str, Any]:
    try:
        out, _ = proc.communicate(timeout=timeout)
        status = "PASSED" if proc.returncode == 0 else "FAILED"
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            out, _ = proc.communicate(timeout=10)
        except (subprocess.TimeoutExpired, OSError):
            out = b""  # a grandchild still holds the pipe; give up on the output, not on the result
        status = "TIMEOUT"
    text = (out or b"").decode("utf-8", errors="replace")
    return {
        "status": status,
        "source": source,
        "command": command,
        "exit_code": proc.returncode,
        "duration_seconds": round(time.monotonic() - started, 1),
        "timeout_seconds": timeout,
        "output_tail": redact_report_text(text[-_OUTPUT_TAIL_CHARS:]),
    }
