"""osv-scanner and Semgrep on the deterministic tool runner (ADR 0014 §4, step 5b).

Every test here injects a fake through ``ci_check.RUN`` and a fake ``tool_runner.fetch_osv_database``: no test starts
Docker, reaches the network or runs a real binary. ``conftest`` sets ``AGI_MAESTRO_SKIP_TOOLS=1`` for the whole suite;
``use_tools`` clears it for its own scope, so a test that forgets the fake still cannot reach a real binary.

The sample outputs are the shapes the pinned versions emit, with the fields the parsers read.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import threading
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import ci_check, osplatform, tool_runner
from agi_maestro.audit_catalog import canonical_profile_json, resolve_profile
from agi_maestro.db import connect, initialize
from agi_maestro.review import _scope_section, _tool_run_lines
from agi_maestro.tool_runner import (
    ToolResult,
    hit_fingerprint,
    load_tools,
    record_tool_runs,
    run_profile_tools,
    run_tool,
    upsert_tool_findings,
)

PROJECT_KEY = "p"

REQUIREMENTS = "flask==2.0.1\njinja2==2.10\nrequests==2.25.1\n"

APP_PY = (
    "import subprocess\n"
    "\n"
    "def run(command):\n"
    "    subprocess.run(command, shell=True)\n"
    "    return command\n"
)

APP_PY_WITH_NOSEMGREP = (
    "import subprocess\n"
    "\n"
    "def run(command):\n"
    "    subprocess.run(command, shell=True)  # nosemgrep\n"
    "    return command\n"
)

APP_PY_WITH_NOSEM = (
    "import subprocess\n"
    "\n"
    "def run(command):\n"
    "    subprocess.run(command, shell=True)  # nosem\n"
    "    return command\n"
)

# The recorded sample (trimmed): one source, one package, one group with two ids and a CVSS score.
OSV_JSON = json.dumps({
    "results": [
        {
            "source": {"path": "/src/requirements.txt", "type": "lockfile"},
            "packages": [
                {
                    "package": {
                        "name": "jinja2",
                        "version": "2.10",
                        "ecosystem": "PyPI",
                        "purl": "pkg:pypi/jinja2@2.10",
                    },
                    "groups": [
                        {
                            "ids": ["PYSEC-2019-217", "GHSA-462w-v97r-4m45"],
                            "aliases": ["CVE-2019-10906", "GHSA-462w-v97r-4m45", "PYSEC-2019-217"],
                            "max_severity": "8.6",
                        }
                    ],
                    "vulnerabilities": [{"id": "PYSEC-2019-217"}],
                }
            ],
        }
    ]
})


def _osv_group(ids: list[str], severity: str | None) -> dict[str, Any]:
    """One osv-scanner vulnerability group, with or without a CVSS score."""
    group: dict[str, Any] = {"ids": ids, "aliases": ids}
    if severity is not None:
        group["max_severity"] = severity
    return group


def _osv_document(groups: list[dict[str, Any]], *, path: str = "/src/requirements.txt",
                  name: str = "jinja2", version: str = "2.10") -> str:
    """An osv-scanner report with one package carrying the given groups."""
    return json.dumps({
        "results": [
            {
                "source": {"path": path, "type": "lockfile"},
                "packages": [
                    {
                        "package": {"name": name, "version": version, "ecosystem": "PyPI"},
                        "groups": groups,
                    }
                ],
            }
        ]
    })


def _semgrep_hit(
    check_id: str,
    *,
    path: str = "/src/app.py",
    line: int = 4,
    severity: str = "ERROR",
    check: str = "SEC-INJECTION",
    message: str = "A subprocess call runs through the shell.",
) -> dict[str, Any]:
    """One Semgrep result, with the metadata the program's rules carry."""
    return {
        "check_id": check_id,
        "path": path,
        "start": {"line": line, "col": 5},
        "end": {"line": line, "col": 40},
        "extra": {
            "message": message,
            "severity": severity,
            "metadata": {"agimaestro_check": check},
        },
    }


def _semgrep_document(results: list[dict[str, Any]], errors: list[dict[str, Any]] | None = None) -> str:
    return json.dumps({"results": results, "errors": errors or []})


SEMGREP_JSON = _semgrep_document([_semgrep_hit("agimaestro.python-subprocess-shell-true")])

SEMGREP_TWO_CHECKS = _semgrep_document([
    _semgrep_hit("agimaestro.python-subprocess-shell-true", line=4, check="SEC-INJECTION"),
    _semgrep_hit(
        "agimaestro.python-print-secret-identifier",
        line=5,
        severity="WARNING",
        check="SEC-EXPOSURE",
        message="print names a value that holds a credential.",
    ),
])

_TOOLS = load_tools()
_IMAGE_TO_TOOL = {spec.image: spec.name for spec in _TOOLS.values()}
_TOOL_NAMES = set(_TOOLS)


# --- helpers ----------------------------------------------------------------------------------------------------


def _completed(cmd: list[str], returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=cmd, returncode=returncode, stdout=stdout, stderr=stderr)


def _tool_of(cmd: list[str]) -> str | None:
    """Which tool a recorded call belongs to: the image of a ``docker run``, or the binary of a ``PATH`` call."""
    if cmd[:1] == ["docker"]:
        for arg in cmd:
            if arg in _IMAGE_TO_TOOL:
                return _IMAGE_TO_TOOL[arg]
        return None
    name = Path(cmd[0]).name.lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
    return name if name in _TOOL_NAMES else None


class FakeRunner:
    """A stand-in for ``ci_check.RUN``: records every call, its environment, and answers from the configured state."""

    def __init__(
        self,
        *,
        docker_version: str | None = "27.0.0",
        outputs: dict[str, str] | None = None,
        returncodes: dict[str, int] | None = None,
        stderrs: dict[str, str] | None = None,
        versions: dict[str, str] | None = None,
    ) -> None:
        self.docker_version = docker_version
        self.outputs = dict(outputs or {})
        self.returncodes = dict(returncodes or {})
        self.stderrs = dict(stderrs or {})
        self.versions = dict(versions or {})
        self.calls: list[list[str]] = []
        self.envs: list[dict[str, str] | None] = []
        self.cwds: list[str | None] = []
        self.database: FakeDatabase | None = None

    def calls_for(self, tool: str) -> list[list[str]]:
        # `docker image inspect` is the presence probe before a run, not a run of the tool.
        return [call for call in self.calls if _tool_of(call) == tool and "inspect" not in call]

    def __call__(self, cmd: list[str], *, timeout: float = 60, cwd: str | None = None,
                 env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        self.envs.append(dict(env) if env is not None else None)
        self.cwds.append(cwd)
        if cmd[:1] == ["docker"] and cmd[1:2] == ["version"]:
            if self.docker_version is None:
                return _completed(cmd, returncode=1, stderr="docker: command not found")
            return _completed(cmd, stdout=self.docker_version + "\n")
        if cmd[:1] == ["docker"] and cmd[1:3] == ["image", "inspect"]:
            return _completed(cmd, stdout="sha256:fake\n")
        tool = _tool_of(cmd)
        if tool is None:
            return _completed(cmd, returncode=1, stderr=f"unexpected call: {cmd}")
        if cmd[-1:] == ["--version"]:
            return _completed(cmd, stdout=self.versions.get(tool, f"{tool} 0.0.0\n"))
        return _completed(
            cmd,
            returncode=self.returncodes.get(tool, 0),
            stdout=self.outputs.get(tool, ""),
            stderr=self.stderrs.get(tool, ""),
        )


class FakeDatabase:
    """A stand-in for ``tool_runner.fetch_osv_database``: writes a real zip, or fails, and records every call."""

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.calls: list[tuple[str, Path]] = []

    def __call__(self, ecosystem: str, target: Path) -> None:
        self.calls.append((ecosystem, target))
        if self.fail:
            raise OSError("the network is down")
        target.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(target, "w") as archive:
            archive.writestr("data.txt", ecosystem)


@pytest.fixture()
def use_tools(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    """Clear the suite's tool guard, point the OSV cache at a temporary directory and install the fakes.

    ``fetch_osv_database`` is replaced for every test, so no test can reach the network even if it forgets to ask for
    a database; the default fake writes a real zip, and a test that needs a missing or failing database passes its own.
    ``IS_WINDOWS`` is forced off so the detection never probes WSL.
    """
    monkeypatch.delenv(tool_runner.SKIP_TOOLS_ENV, raising=False)
    monkeypatch.delenv(ci_check.SKIP_DOCKER_ENV, raising=False)
    monkeypatch.setattr(osplatform, "IS_WINDOWS", False)
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    ci_check.reset_docker_runtime()

    def install(**kwargs: Any) -> FakeRunner:
        database = kwargs.pop("database", None) or FakeDatabase()
        monkeypatch.setattr(tool_runner, "fetch_osv_database", database)
        fake = FakeRunner(**kwargs)
        fake.database = database
        monkeypatch.setattr(ci_check, "RUN", fake)
        ci_check.reset_docker_runtime()
        return fake

    yield install
    ci_check.reset_docker_runtime()


@pytest.fixture()
def no_binaries(monkeypatch: pytest.MonkeyPatch) -> None:
    """No tool binary on ``PATH``: the ``PATH`` mode is never chosen unless a test says so."""
    monkeypatch.setattr("shutil.which", lambda name: None)


def _repo(tmp_path: Path, files: dict[str, str], name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    for relative, text in files.items():
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return repo


def _write_database(ecosystem: str, *, age_seconds: float = 0.0) -> Path:
    """A database zip in the layout osv-scanner reads, written ``age_seconds`` ago."""
    target = tool_runner.osv_database_path(ecosystem)
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("data.txt", ecosystem)
    when = time.time() - age_seconds
    os.utime(target, (when, when))
    return target


def _db(tmp_path: Path, repo: Path) -> Path:
    db = tmp_path / "db" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p', 'P', ?, 'ag')",
            (str(repo),),
        )
        conn.commit()
    return db


def _run_row(db: Path, *, run_id: str = "RUN-1") -> str:
    with connect(db) as conn:
        # One active run per project: the earlier run of the test is finished before the next one starts.
        conn.execute("UPDATE audit_runs SET status='COMPLETED' WHERE project_key='p' AND run_id != ?", (run_id,))
        conn.execute(
            """INSERT INTO audit_runs(
                   run_id, project_key, status, base_commit, working_tree_hash, profile
               ) VALUES(?, 'p', 'PREFLIGHT', 'abc', 'def', 'standard')""",
            (run_id,),
        )
        conn.commit()
    return run_id


def _record(db: Path, run_id: str, results: list[ToolResult]) -> None:
    with connect(db) as conn:
        record_tool_runs(conn, run_id=run_id, results=results)
        conn.commit()


def _upsert(db: Path, *, run_id: str = "RUN-1") -> list[str]:
    with connect(db) as conn:
        ids = upsert_tool_findings(
            conn,
            project_key=PROJECT_KEY,
            audit_run_id=run_id,
            verification_run_id="VRUN-1",
            snapshot_id="SNAP-1",
            base_commit_sha="abc",
        )
        conn.commit()
    return ids


def _findings(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY finding_id").fetchall()]


def _tool_rows(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM tool_runs ORDER BY tool").fetchall()]


# --- the osv-scanner command ------------------------------------------------------------------------------------


def test_the_osv_scanner_command_is_offline_and_mounts_the_programs_database(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools(outputs={"osv-scanner": OSV_JSON})
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.mode == "container"
    assert result.version == "2.7.1"
    command = fake.calls_for("osv-scanner")[0]
    assert command[:2] == ["docker", "run"]
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command
    assert command[command.index("--tmpfs") + 1] == "/tmp"
    assert "HOME=/tmp" in command
    assert f"{repo}:/src:ro" in command
    assert f"{tool_runner.config_dir()}:/cfg:ro" in command
    # The program's own database, read-only, and the environment that points osv-scanner at it.
    assert f"{tmp_path / 'osv'}:/osvdb:ro" in command
    assert "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/osvdb" in command
    tail = command[command.index(_TOOLS["osv-scanner"].image) + 1:]
    assert tail[:2] == ["scan", "source"]
    assert "--offline" in tail
    assert "--offline-vulnerabilities" in tail
    assert "--no-resolve" in tail
    assert tail[tail.index("--format") + 1] == "json"
    assert tail[tail.index("--config") + 1] == "/cfg/osv-scanner.toml"
    assert tail[-1] == "/src"


def test_the_osv_scanner_command_always_carries_offline_and_no_resolve(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    """Without --offline osv-scanner sends package names to api.deps.dev (seen live): neither flag is optional."""
    fake = use_tools(outputs={"osv-scanner": OSV_JSON})
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    tail = fake.calls_for("osv-scanner")[0]
    assert "--offline" in tail, "the scan must never reach the network"
    assert "--no-resolve" in tail, "the scan must never resolve a package over the network"


def test_without_a_runtime_or_a_binary_the_osv_databases_are_never_downloaded(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools(docker_version=None, outputs={"osv-scanner": OSV_JSON})
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "NOT_AVAILABLE"
    assert "osv-scanner" in result.reason
    # Nothing is downloaded for a tool that has no image and no binary: the run could never use the database.
    assert fake.database.calls == []


def test_the_osv_scanner_path_mode_points_the_environment_at_the_host_directory(
    use_tools: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = use_tools(docker_version=None, outputs={"osv-scanner": OSV_JSON})
    monkeypatch.setattr("shutil.which", lambda name: f"/fake/bin/{name}" if name == "osv-scanner" else None)
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.mode == "path"
    command = fake.calls_for("osv-scanner")[1]
    assert command[0] == "/fake/bin/osv-scanner"
    assert command[1:3] == ["scan", "source"]
    assert "--offline" in command and "--no-resolve" in command
    assert command[-1] == str(repo.resolve())
    environment = fake.envs[fake.calls.index(command)]
    assert environment is not None
    assert environment["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] == str(tmp_path / "osv")


# --- ecosystem detection ----------------------------------------------------------------------------------------


def test_the_ecosystems_come_from_the_lockfiles_in_the_snapshot(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {
        "requirements.txt": "",
        "requirements-dev.txt": "",
        "service/poetry.lock": "",
        "web/package-lock.json": "{}",
        "web/yarn.lock": "",
        "go.mod": "module x\n",
        "Cargo.lock": "",
        "Gemfile.lock": "",
        "composer.lock": "{}",
        "pom.xml": "<project/>",
        "packages.lock.json": "{}",
        "pubspec.lock": "",
        "README.md": "# nothing\n",
    })

    found = tool_runner.lockfile_ecosystems(repo)

    assert sorted(found) == ["Go", "Maven", "NuGet", "Packagist", "Pub", "PyPI", "RubyGems", "crates.io", "npm"]
    assert sorted(found["PyPI"]) == ["requirements-dev.txt", "requirements.txt", "service/poetry.lock"]
    assert sorted(found["npm"]) == ["web/package-lock.json", "web/yarn.lock"]


def test_a_lockfile_in_a_skipped_directory_or_a_symlink_is_not_an_ecosystem(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {
        "requirements.txt": "",
        "node_modules/pkg/package-lock.json": "{}",
        ".venv/lib/poetry.lock": "",
        "vendor/Cargo.lock": "",
    })
    outside = tmp_path / "outside.lock"
    outside.write_text("", encoding="utf-8")
    link = repo / "vendor" / "Gemfile.lock"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("this platform cannot create a symlink")

    found = tool_runner.lockfile_ecosystems(repo)

    # node_modules and .venv are the snapshot's skipped directories, and the symlink may point outside the repository.
    assert found == {"PyPI": ["requirements.txt"], "crates.io": ["vendor/Cargo.lock"]}


def test_osv_scanner_is_not_applicable_without_a_lockfile(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools()
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "NOT_APPLICABLE"
    assert result.reason == "the snapshot has no lockfile"
    assert fake.calls_for("osv-scanner") == []


# --- the database -----------------------------------------------------------------------------------------------


def test_a_missing_database_is_fetched_into_the_layout_osv_scanner_reads(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    expected = tmp_path / "osv" / "osv-scalibr" / "PyPI" / "all.zip"
    assert fake.database is not None
    assert fake.database.calls == [("PyPI", expected)]
    assert expected.is_file()
    assert zipfile.is_zipfile(expected)
    assert result.reason is not None and result.reason.startswith("OSV databases: PyPI from ")
    assert "refresh failed" not in result.reason


def test_a_fresh_database_is_not_fetched_again(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    fake = use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase())
    _write_database("PyPI", age_seconds=60)
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert fake.database is not None
    assert fake.database.calls == []


def test_a_failed_refresh_uses_the_older_database_and_says_so(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase(fail=True))
    old = _write_database("PyPI", age_seconds=2 * 24 * 60 * 60)
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert fake.database is not None and len(fake.database.calls) == 1
    assert old.is_file()
    date = time.strftime("%Y-%m-%d", time.gmtime(old.stat().st_mtime))
    assert result.reason == f"OSV databases: PyPI from {date}; refresh failed: OSError: the network is down"


def test_no_database_at_all_is_not_available(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    fake = use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase(fail=True))
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "NOT_AVAILABLE"
    assert result.reason == "no OSV database for PyPI: OSError: the network is down"
    assert fake.calls_for("osv-scanner") == []


def test_the_record_names_every_ecosystem_and_its_database_date(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS, "web/package-lock.json": "{}"})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.reason is not None
    assert "PyPI from " in result.reason
    assert "npm from " in result.reason


# --- osv-scanner parsing ----------------------------------------------------------------------------------------


def test_the_recorded_sample_gives_one_hit_per_group_with_its_aliases(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert len(result.hits) == 1
    hit = result.hits[0]
    assert hit["rule"] == "PYSEC-2019-217"
    assert hit["file"] == "requirements.txt"  # the container's /src prefix is stripped
    assert hit["package"] == "jinja2"
    assert hit["version"] == "2.10"
    assert hit["ecosystem"] == "PyPI"
    assert hit["severity"] == "HIGH"
    assert hit["message"] == (
        "jinja2 2.10: PYSEC-2019-217, GHSA-462w-v97r-4m45; "
        "aliases CVE-2019-10906, GHSA-462w-v97r-4m45, PYSEC-2019-217"
    )
    assert hit["check_id"] == "SEC-DEPS"


def test_two_groups_of_one_package_are_two_hits(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    document = _osv_document([
        _osv_group(["PYSEC-2019-217"], "8.6"),
        _osv_group(["GHSA-462w-v97r-4m45"], "5.0"),
    ])
    use_tools(outputs={"osv-scanner": document}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert [hit["rule"] for hit in result.hits] == ["PYSEC-2019-217", "GHSA-462w-v97r-4m45"]
    assert [hit["severity"] for hit in result.hits] == ["HIGH", "MEDIUM"]


def test_the_osv_severity_mapping_covers_every_band() -> None:
    assert tool_runner._osv_severity("9.8") == "CRITICAL"
    assert tool_runner._osv_severity("9.0") == "CRITICAL"
    assert tool_runner._osv_severity("8.9") == "HIGH"
    assert tool_runner._osv_severity("7.0") == "HIGH"
    assert tool_runner._osv_severity("6.9") == "MEDIUM"
    assert tool_runner._osv_severity("4.0") == "MEDIUM"
    assert tool_runner._osv_severity("3.9") == "LOW"
    assert tool_runner._osv_severity("0.1") == "LOW"
    # Missing, zero and unparsable are MEDIUM: an unknown score is never reported as harmless.
    assert tool_runner._osv_severity(None) == "MEDIUM"
    assert tool_runner._osv_severity("") == "MEDIUM"
    assert tool_runner._osv_severity("0") == "MEDIUM"
    assert tool_runner._osv_severity("not a score") == "MEDIUM"


def test_the_line_is_the_first_line_of_the_lockfile_that_names_the_package(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    # jinja2 is the second line of REQUIREMENTS.
    assert result.hits[0]["line_start"] == 2
    assert result.hits[0]["line_end"] == 2


def test_a_package_the_lockfile_does_not_name_has_no_line(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    document = _osv_document([_osv_group(["PYSEC-2019-217"], "8.6")], name="not-in-the-file")
    use_tools(outputs={"osv-scanner": document}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.hits[0]["line_start"] is None


def test_the_package_name_matches_as_a_whole_token(tmp_path: Path) -> None:
    """`flask` is not named by `flask-sqlalchemy`, and the match is case-insensitive."""
    repo = _repo(tmp_path, {"requirements.txt": "flask-sqlalchemy==2.5\nFlask==2.0.1\n"})
    cache: dict[str, list[str]] = {}

    assert tool_runner._package_line(repo, "requirements.txt", "flask", cache) == 2
    assert tool_runner._package_line(repo, "requirements.txt", "flask-sqlalchemy", cache) == 1
    assert tool_runner._package_line(repo, "requirements.txt", "django", cache) is None


def test_the_osv_fingerprint_has_no_version_in_it() -> None:
    hit = {
        "rule": "PYSEC-2019-217",
        "package": "jinja2",
        "version": "2.10",
        "file": "requirements.txt",
    }
    upgraded = {**hit, "version": "3.1.4"}

    fingerprint = hit_fingerprint(PROJECT_KEY, "osv-scanner", hit)

    assert fingerprint == hashlib.sha256(
        f"{PROJECT_KEY}:osv-scanner:PYSEC-2019-217:jinja2:requirements.txt".encode("utf-8")
    ).hexdigest()
    assert hit_fingerprint(PROJECT_KEY, "osv-scanner", upgraded) == fingerprint


def test_osv_scanner_exit_codes_zero_and_one_are_a_result_and_two_is_an_error(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})

    use_tools(outputs={"osv-scanner": OSV_JSON}, returncodes={"osv-scanner": 1}, database=FakeDatabase())
    found = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)
    assert found.status == "RAN"
    assert len(found.hits) == 1

    use_tools(outputs={"osv-scanner": "{}"}, returncodes={"osv-scanner": 0}, database=FakeDatabase())
    clean = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)
    assert clean.status == "RAN"
    assert clean.hits == []

    use_tools(
        outputs={"osv-scanner": ""},
        returncodes={"osv-scanner": 2},
        stderrs={"osv-scanner": "could not read the database"},
        database=FakeDatabase(),
    )
    failed = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)
    assert failed.status == "ERROR"
    assert "exit code 2" in str(failed.reason)
    assert "could not read the database" in str(failed.reason)


# --- the Semgrep command ----------------------------------------------------------------------------------------


def test_the_semgrep_command_carries_the_verified_flags_and_home(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools(outputs={"semgrep": SEMGREP_JSON})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.version == "1.187.0"
    command = fake.calls_for("semgrep")[0]
    assert command[:2] == ["docker", "run"]
    assert command[command.index("--network") + 1] == "none"
    assert command[command.index("--tmpfs") + 1] == "/tmp"
    assert "HOME=/tmp" in command
    assert f"{repo}:/src:ro" in command
    tail = command[command.index(_TOOLS["semgrep"].image) + 1:]
    # The image has no semgrep entrypoint (verified live), so the container command names the binary first.
    assert tail == [
        "semgrep",
        "scan",
        "--config", "/cfg/semgrep-rules.yml",
        "--json",
        "--metrics=off",
        "--disable-version-check",
        "--disable-nosem",
        "--no-git-ignore",
        "--no-rewrite-rule-ids",
        "--x-ignore-semgrepignore-files",
        "/src",
    ]


def test_semgrep_is_not_applicable_without_python_or_javascript(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools()
    repo = _repo(tmp_path, {"README.md": "# nothing to scan\n"})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "NOT_APPLICABLE"
    assert result.reason == "the snapshot has no .py, .js or .ts files"
    assert fake.calls_for("semgrep") == []


# --- Semgrep parsing --------------------------------------------------------------------------------------------


def test_semgrep_maps_its_severity_and_reads_the_line_range(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_JSON})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert len(result.hits) == 1
    hit = result.hits[0]
    assert hit["rule"] == "agimaestro.python-subprocess-shell-true"
    assert hit["file"] == "app.py"
    assert hit["line_start"] == 4 and hit["line_end"] == 4
    assert hit["severity"] == "HIGH"
    assert hit["check_id"] == "SEC-INJECTION"


def test_the_semgrep_severity_mapping_covers_every_level() -> None:
    assert tool_runner._semgrep_severity("ERROR") == "HIGH"
    assert tool_runner._semgrep_severity("WARNING") == "MEDIUM"
    assert tool_runner._semgrep_severity("INFO") == "LOW"
    assert tool_runner._semgrep_severity("error") == "HIGH"
    assert tool_runner._semgrep_severity(None) == "MEDIUM"
    assert tool_runner._semgrep_severity("INVENTED") == "MEDIUM"


def test_a_nosemgrep_line_is_repository_suppressed(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(outputs={"semgrep": SEMGREP_JSON})
    repo = _repo(tmp_path, {"app.py": APP_PY_WITH_NOSEMGREP})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.hits == []
    assert result.suppressed == [
        {"file": "app.py", "line": 4, "rule": "agimaestro.python-subprocess-shell-true", "by": "marker"}
    ]


def test_a_nosem_marker_is_a_whole_word(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(outputs={"semgrep": SEMGREP_JSON})
    repo = _repo(tmp_path, {"app.py": APP_PY_WITH_NOSEM})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.hits == []
    assert result.suppressed == [
        {"file": "app.py", "line": 4, "rule": "agimaestro.python-subprocess-shell-true", "by": "marker"}
    ]


def test_a_nosem_inside_an_identifier_is_not_a_marker() -> None:
    assert tool_runner.suppressed_by_marker("semgrep", "x = nosem_count") is False
    assert tool_runner.suppressed_by_marker("semgrep", "x = 1  # nosem") is True
    assert tool_runner.suppressed_by_marker("semgrep", "x = 1  # nosemgrep") is True
    assert tool_runner.suppressed_by_marker("gitleaks", "x = 1  # nosem") is False


def test_each_hit_takes_the_check_its_rule_metadata_names(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_TWO_CHECKS})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert [(hit["rule"], hit["check_id"]) for hit in result.hits] == [
        ("agimaestro.python-subprocess-shell-true", "SEC-INJECTION"),
        ("agimaestro.python-print-secret-identifier", "SEC-EXPOSURE"),
    ]
    assert [hit["severity"] for hit in result.hits] == ["HIGH", "MEDIUM"]


def test_a_hit_of_a_check_the_profile_did_not_ask_for_is_dropped(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_TWO_CHECKS})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY, checks=["SEC-INJECTION"])

    assert result.check_id == "SEC-INJECTION"
    assert [hit["check_id"] for hit in result.hits] == ["SEC-INJECTION"]


def test_a_hit_without_a_check_in_its_metadata_is_dropped(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    document = _semgrep_document([_semgrep_hit("agimaestro.unknown", check="")])
    use_tools(outputs={"semgrep": document})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.hits == []


def test_semgrep_errors_are_warnings_on_the_record_not_a_failure(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    document = _semgrep_document(
        [_semgrep_hit("agimaestro.python-subprocess-shell-true")],
        errors=[{"message": "Syntax error at line 3", "type": "Syntax error"}],
    )
    use_tools(outputs={"semgrep": document})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert len(result.hits) == 1
    assert result.reason is not None
    assert "1 warning(s)" in result.reason
    assert "Syntax error at line 3" in result.reason


def test_semgrep_exiting_non_zero_is_an_error(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(
        outputs={"semgrep": ""},
        returncodes={"semgrep": 2},
        stderrs={"semgrep": "invalid configuration file"},
    )
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "ERROR"
    assert "exit code 2" in str(result.reason)
    assert "invalid configuration file" in str(result.reason)


# --- the rule file ----------------------------------------------------------------------------------------------


def _rule_lines() -> list[str]:
    return tool_runner._package_bytes(tool_runner.SEMGREP_RULES_FILE).decode("utf-8").splitlines()


def test_the_rule_file_has_unique_agimaestro_ids_and_a_valid_check() -> None:
    """A dependency-free structural check: it runs even where PyYAML is not installed."""
    ids: list[str] = []
    checks: list[str] = []
    for line in _rule_lines():
        stripped = line.strip()
        if stripped.startswith("- id: "):
            ids.append(stripped[len("- id: "):].strip())
        elif stripped.startswith("agimaestro_check: "):
            checks.append(stripped[len("agimaestro_check: "):].strip())

    assert len(ids) >= 20
    assert len(ids) == len(set(ids)), "two rules share an id"
    assert all(rule_id.startswith("agimaestro.") for rule_id in ids)
    assert len(checks) == len(ids), "every rule carries exactly one agimaestro_check"
    assert set(checks) <= {"SEC-INJECTION", "SEC-EXPOSURE"}
    assert {"SEC-INJECTION", "SEC-EXPOSURE"} <= set(checks)


def test_the_rule_file_loads_as_yaml_and_every_rule_is_well_formed() -> None:
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load(tool_runner._package_bytes(tool_runner.SEMGREP_RULES_FILE).decode("utf-8"))

    rules = data["rules"]
    assert len(rules) >= 20
    ids = [rule["id"] for rule in rules]
    assert len(ids) == len(set(ids))
    for rule in rules:
        assert rule["id"].startswith("agimaestro."), rule["id"]
        assert rule["languages"], rule["id"]
        assert str(rule["message"]).strip(), rule["id"]
        assert rule["severity"] in ("ERROR", "WARNING", "INFO"), rule["id"]
        assert rule["metadata"]["agimaestro_check"] in ("SEC-INJECTION", "SEC-EXPOSURE"), rule["id"]
        assert "patterns" in rule or "pattern" in rule, rule["id"]


# --- profiles ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["standard", "quick-pr", "pre-release", "security-deep"])
def test_every_built_in_profile_runs_the_two_semgrep_checks(name: str) -> None:
    resolved = resolve_profile(name)

    assert "SEC-INJECTION" in resolved["tool_checks"]
    assert "SEC-EXPOSURE" in resolved["tool_checks"]


def test_a_profile_that_asks_for_one_semgrep_check_drops_the_other(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_TWO_CHECKS})
    repo = _repo(tmp_path, {"app.py": APP_PY})
    resolved = resolve_profile("standard")
    resolved["tool_checks"] = [check for check in resolved["tool_checks"] if check != "SEC-EXPOSURE"]

    results = run_profile_tools(repo, resolved, project_key=PROJECT_KEY)

    semgrep = [result for result in results if result.tool == "semgrep"]
    assert len(semgrep) == 1
    assert semgrep[0].check_id == "SEC-INJECTION"
    assert [hit["check_id"] for hit in semgrep[0].hits] == ["SEC-INJECTION"]


# --- ignored repository configuration ---------------------------------------------------------------------------


def test_a_repository_osv_scanner_toml_is_reported_as_ignored(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase())
    repo = _repo(tmp_path, {
        "requirements.txt": REQUIREMENTS,
        "osv-scanner.toml": "[[IgnoredVulns]]\nid = \"PYSEC-2019-217\"\n",
    })

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.ignored_configs == ["osv-scanner.toml"]


def test_a_repository_semgrep_configuration_is_reported_as_ignored(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_JSON})
    repo = _repo(tmp_path, {
        "app.py": APP_PY,
        ".semgrep.yml": "rules: []\n",
        ".semgrepignore": "vendor/\n",
        ".semgrep/extra.yml": "rules: []\n",
    })

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.ignored_configs == [".semgrep.yml", ".semgrep", ".semgrepignore"]


def test_a_repository_without_its_own_configuration_records_none(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_JSON})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.ignored_configs == []


# --- hits to findings -------------------------------------------------------------------------------------------


def test_an_osv_hit_becomes_an_e1_finding_of_sec_deps(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"osv-scanner": OSV_JSON}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [result])

    ids = _upsert(db)

    findings = _findings(db)
    assert len(findings) == 1
    finding = findings[0]
    assert ids == [finding["finding_id"]]
    assert finding["check_id"] == "SEC-DEPS"
    assert finding["category"] == "security"
    assert finding["subcategory"] == "PYSEC-2019-217"
    assert finding["evidence_class"] == "E1"
    assert finding["severity"] == "HIGH"
    assert finding["execution_eligible"] == 1
    assert finding["file_path"] == "requirements.txt"
    assert finding["line_start"] == 2
    assert "jinja2 2.10" in str(finding["evidence"])
    assert finding["fingerprint"] == hit_fingerprint(PROJECT_KEY, "osv-scanner", result.hits[0])
    evidence = json.loads(finding["tool_evidence_json"])
    assert evidence["tool"] == "osv-scanner"
    assert evidence["version"] == "2.7.1"
    assert evidence["rule"] == "PYSEC-2019-217"


def test_a_semgrep_hit_becomes_an_e1_finding_of_the_check_its_rule_names(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_TWO_CHECKS})
    repo = _repo(tmp_path, {"app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [result])

    _upsert(db)

    findings = _findings(db)
    assert len(findings) == 2
    by_check = {finding["check_id"]: finding for finding in findings}
    assert set(by_check) == {"SEC-INJECTION", "SEC-EXPOSURE"}
    for finding in findings:
        assert finding["evidence_class"] == "E1"
        assert finding["execution_eligible"] == 1
        assert finding["verifier_conversation_id"] == "control-plane:tool:semgrep"
    assert by_check["SEC-INJECTION"]["severity"] == "HIGH"
    assert by_check["SEC-EXPOSURE"]["severity"] == "MEDIUM"
    assert by_check["SEC-INJECTION"]["subcategory"] == "agimaestro.python-subprocess-shell-true"
    assert by_check["SEC-EXPOSURE"]["subcategory"] == "agimaestro.python-print-secret-identifier"


def test_the_tool_record_keeps_the_checks_the_tool_ran_for(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_TWO_CHECKS})
    repo = _repo(tmp_path, {"app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    _record(db, "RUN-1", [run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)])

    row = _tool_rows(db)[0]

    assert row["tool"] == "semgrep"
    assert row["check_id"] == "SEC-INJECTION,SEC-EXPOSURE"
    assert row["status"] == "RAN"
    assert {hit["check_id"] for hit in json.loads(row["hits_json"])} == {"SEC-INJECTION", "SEC-EXPOSURE"}


def test_a_check_the_profile_did_not_run_does_not_resolve_its_findings(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"semgrep": SEMGREP_TWO_CHECKS})
    repo = _repo(tmp_path, {"app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1")
    _record(db, "RUN-1", [run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)])
    _upsert(db, run_id="RUN-1")
    assert {finding["check_id"] for finding in _findings(db)} == {"SEC-INJECTION", "SEC-EXPOSURE"}

    # The second run asks Semgrep for SEC-INJECTION only and reports nothing. The SEC-EXPOSURE finding was not looked
    # for, so it is not gone: only the check the tool ran for can be resolved.
    use_tools(outputs={"semgrep": "{}"})
    _run_row(db, run_id="RUN-2")
    _record(db, "RUN-2", [
        run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY, checks=["SEC-INJECTION"]),
    ])
    _upsert(db, run_id="RUN-2")

    by_check = {finding["check_id"]: finding for finding in _findings(db)}
    assert by_check["SEC-INJECTION"]["lifecycle"] == "RESOLVED"
    assert by_check["SEC-EXPOSURE"]["lifecycle"] == "OPEN"


# --- the review fixes: the refresh lock, zip validity, the allow list and redirects -----------------------------


class CountingDatabase:
    """A fake fetch that counts its calls and takes long enough for a second caller to arrive."""

    def __init__(self, *, delay: float = 0.2) -> None:
        self.delay = delay
        self.calls: list[tuple[str, Path]] = []
        self._guard = threading.Lock()

    def __call__(self, ecosystem: str, target: Path) -> None:
        with self._guard:
            self.calls.append((ecosystem, target))
        time.sleep(self.delay)
        target.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(target, "w") as archive:
            archive.writestr("data.txt", ecosystem)


class FakeResponse:
    """A stand-in for the response ``database_opener().open`` returns: a final URL and the bytes it serves."""

    def __init__(
        self,
        payload: bytes,
        *,
        url: str = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
    ) -> None:
        self.payload = payload
        self.url = url
        self._served = False

    def geturl(self) -> str:
        return self.url

    def read(self, size: int = -1) -> bytes:
        if self._served:
            return b""
        self._served = True
        return self.payload

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: Any) -> None:
        return None


class FakeOpener:
    """A stand-in for ``tool_runner.database_opener``: answers with one response and records every request."""

    def __init__(self, response: FakeResponse) -> None:
        self.response = response
        self.requests: list[Any] = []

    def open(self, request: Any, *, timeout: float = 0) -> FakeResponse:
        self.requests.append(request)
        return self.response


def _zip_bytes(entry: str = "data.txt") -> bytes:
    """The bytes of a valid zip with one entry."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(entry, "x")
    return buffer.getvalue()


def _empty_zip_bytes() -> bytes:
    """The bytes of a valid zip with no entry: ``PK\\x05\\x06`` and 18 zero bytes."""
    return b"PK\x05\x06" + b"\x00" * 18


def test_two_concurrent_refreshes_fetch_the_database_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """One refresh at a time per ecosystem: the second caller waits and uses the zip the first one wrote.

    ``IS_WINDOWS`` is left alone here: the lock is the code base's own OS byte-range mutex, so the test exercises the
    real one on the host it runs on.
    """
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    database = CountingDatabase()
    monkeypatch.setattr(tool_runner, "fetch_osv_database", database)
    results: list[tuple[Path | None, str | None]] = []
    start = threading.Barrier(2)

    def refresh() -> None:
        start.wait(timeout=10)
        results.append(tool_runner.ensure_osv_database("PyPI"))

    threads = [threading.Thread(target=refresh) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert len(database.calls) == 1, "the second caller must wait for the first one's download"
    assert len(results) == 2
    assert [path for path, _failure in results] == [database.calls[0][1]] * 2
    assert [failure for _path, failure in results] == [None, None]


def test_a_failed_replace_uses_the_zip_another_writer_left(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A ``PermissionError`` from ``os.replace`` on Windows means another audit wrote the zip: use it."""
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    target = tool_runner.osv_database_path("PyPI")

    def replace_loses_the_race(ecosystem: str, path: Path) -> None:
        # The other writer's zip is on disk, and this one's rename loses the race against it.
        path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("data.txt", ecosystem)
        raise PermissionError("the zip is open for reading")

    monkeypatch.setattr(tool_runner, "fetch_osv_database", replace_loses_the_race)

    path, failure = tool_runner.ensure_osv_database("PyPI")

    assert path == target
    assert failure == "PermissionError: the zip is open for reading"


def test_an_empty_download_never_replaces_a_valid_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """An empty zip opens without raising and lists nothing: it is not a database, so it never replaces one."""
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    target = _write_database("PyPI")
    opener = FakeOpener(FakeResponse(_empty_zip_bytes()))
    monkeypatch.setattr(tool_runner, "database_opener", lambda: opener)

    with pytest.raises(ValueError):
        tool_runner.fetch_osv_database("PyPI", target)

    assert tool_runner.is_valid_database(target)
    with zipfile.ZipFile(target) as archive:
        assert archive.namelist() == ["data.txt"]


def test_a_corrupt_download_never_replaces_a_valid_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    target = _write_database("PyPI")
    opener = FakeOpener(FakeResponse(b"not a zip at all"))
    monkeypatch.setattr(tool_runner, "database_opener", lambda: opener)

    with pytest.raises(ValueError):
        tool_runner.fetch_osv_database("PyPI", target)

    assert tool_runner.is_valid_database(target)
    with zipfile.ZipFile(target) as archive:
        assert archive.namelist() == ["data.txt"]


def test_a_corrupt_cached_database_is_refreshed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A truncated zip with a fresh mtime is missing, not a database: it is refreshed instead of used."""
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    target = tool_runner.osv_database_path("PyPI")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"PK\x03\x04 truncated")
    database = FakeDatabase()
    monkeypatch.setattr(tool_runner, "fetch_osv_database", database)

    path, failure = tool_runner.ensure_osv_database("PyPI")

    assert path == target
    assert failure is None
    assert database.calls == [("PyPI", target)]
    assert tool_runner.is_valid_database(target)


def test_a_corrupt_cached_database_is_missing_when_the_refresh_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    target = tool_runner.osv_database_path("PyPI")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"PK\x03\x04 truncated")
    monkeypatch.setattr(tool_runner, "fetch_osv_database", FakeDatabase(fail=True))

    path, failure = tool_runner.ensure_osv_database("PyPI")

    assert path is None
    assert failure == "OSError: the network is down"


@pytest.mark.parametrize("ecosystem", ["../x", "../../evil", "/tmp/x", "", "pypi", "PyPI/../x", "PyPI\\x"])
def test_an_ecosystem_outside_the_allow_list_is_refused(ecosystem: str, tmp_path: Path) -> None:
    """The ecosystem is part of a path and of a URL: anything but a lockfile map value raises."""
    with pytest.raises(ValueError):
        tool_runner.osv_database_path(ecosystem)


def test_the_download_refuses_an_ecosystem_outside_the_allow_list(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    opener = FakeOpener(FakeResponse(_zip_bytes()))
    monkeypatch.setattr(tool_runner, "database_opener", lambda: opener)

    with pytest.raises(ValueError):
        tool_runner.fetch_osv_database("../outside", tmp_path / "osv" / "all.zip")

    assert opener.requests == [], "an unknown ecosystem must not even build a request"


def test_a_redirect_to_plain_http_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A 302 from HTTPS to HTTP is refused: the database is downloaded over TLS or not at all."""
    monkeypatch.setattr(tool_runner, "osv_db_dir", lambda: tmp_path / "osv")
    target = tool_runner.osv_database_path("PyPI")
    opener = FakeOpener(FakeResponse(
        _zip_bytes(), url="http://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
    ))
    monkeypatch.setattr(tool_runner, "database_opener", lambda: opener)

    with pytest.raises(ValueError):
        tool_runner.fetch_osv_database("PyPI", target)

    assert not target.exists()


def test_the_redirect_handler_refuses_a_non_https_target() -> None:
    handler = tool_runner._HttpsOnlyRedirectHandler()
    request = urllib.request.Request("https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip")

    with pytest.raises(ValueError):
        handler.redirect_request(request, None, 302, "Found", {}, "http://example.invalid/all.zip")


def test_a_metadata_less_hit_is_dropped_even_when_one_check_is_requested(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    """The fallback is the tool's own single check, never the one check this run happened to ask for."""
    document = _semgrep_document([_semgrep_hit("agimaestro.unknown", check="")])
    use_tools(outputs={"semgrep": document})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY, checks=["SEC-INJECTION"])

    assert result.status == "RAN"
    assert result.check_id == "SEC-INJECTION"
    assert result.hits == []


def test_osv_scanner_exit_128_with_empty_stdout_is_a_run_with_no_hits(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    """osv-scanner exits 128 with nothing on stdout when the snapshot has no package to scan (verified live)."""
    assert 128 in _TOOLS["osv-scanner"].ok_exit_codes
    use_tools(outputs={"osv-scanner": ""}, returncodes={"osv-scanner": 128}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": "# nothing to scan\n"})

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.hits == []
    assert result.reason is not None and result.reason.startswith("OSV databases: PyPI from ")


def test_the_scope_section_lists_only_the_checks_the_profile_requested() -> None:
    resolved = resolve_profile("standard")
    resolved["tool_checks"] = [check for check in resolved["tool_checks"] if check != "SEC-EXPOSURE"]
    run = {"profile": "standard", "profile_hash": "abc", "profile_json": canonical_profile_json(resolved)}

    tool_lines = "\n".join(_tool_run_lines(run, None, resolved))
    section = "\n".join(_scope_section(run))

    assert "`semgrep` (`SEC-INJECTION`): `not run`" in tool_lines
    assert "SEC-EXPOSURE" not in tool_lines
    assert "`semgrep` (`SEC-INJECTION`): `not run`" in section


def test_a_checks_list_that_names_none_of_the_tools_checks_is_not_applicable(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools(outputs={"semgrep": SEMGREP_JSON})
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY, checks=["UNRELATED"])

    assert result.status == "NOT_APPLICABLE"
    assert result.hits == []
    assert fake.calls_for("semgrep") == [], "there is nothing to look for, so nothing runs"


def test_a_pypi_name_matches_the_lockfile_with_any_separator(tmp_path: Path) -> None:
    """PEP 503 treats ``-``, ``_`` and ``.`` as the same character in a PyPI name."""
    repo = _repo(tmp_path, {"requirements.txt": "typing_extensions==4.0.0\n"})
    cache: dict[str, list[str]] = {}

    assert tool_runner._package_line(repo, "requirements.txt", "typing-extensions", cache) == 1
    assert tool_runner._package_line(repo, "requirements.txt", "typing.extensions", cache) == 1
    assert tool_runner._package_line(repo, "requirements.txt", "typing_extensions", cache) == 1
    assert tool_runner._package_line(repo, "requirements.txt", "typingextensions", cache) is None


def test_a_package_name_is_escaped_before_it_becomes_a_pattern(tmp_path: Path) -> None:
    """A package name is data: an unescaped ``(`` would be a regular expression that does not compile."""
    repo = _repo(tmp_path, {"requirements.txt": "flask==2.0.1\n"})
    cache: dict[str, list[str]] = {}

    assert tool_runner._package_line(repo, "requirements.txt", "flask(", cache) is None
    assert tool_runner._package_line(repo, "requirements.txt", "flask", cache) == 1


def test_a_pypi_hit_matches_the_lockfile_line_across_separators(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    document = _osv_document(
        [_osv_group(["PYSEC-2019-217"], "8.6")], name="typing-extensions", version="4.0.0"
    )
    use_tools(outputs={"osv-scanner": document}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": "typing_extensions==4.0.0\n"})
    scope = {"scope": "diff", "base": "abc", "files": {"requirements.txt": [[1, 1]]}}

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY, scope=scope)

    assert result.hits[0]["line_start"] == 1
    assert result.out_of_scope == 0


def test_an_osv_hit_without_a_line_is_in_scope_when_its_lockfile_changed(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    """A lockfile too large to read gives no line; the changed file still puts the hit in scope."""
    document = _osv_document([_osv_group(["PYSEC-2019-217"], "8.6")], name="not-in-the-file")
    use_tools(outputs={"osv-scanner": document}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})
    scope = {"scope": "diff", "base": "abc", "files": {"requirements.txt": [[1, 3]]}}

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY, scope=scope)

    assert result.hits[0]["line_start"] is None
    assert len(result.hits) == 1
    assert result.out_of_scope == 0


def test_an_osv_hit_without_a_line_outside_the_changed_files_is_dropped(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    document = _osv_document([_osv_group(["PYSEC-2019-217"], "8.6")], name="not-in-the-file")
    use_tools(outputs={"osv-scanner": document}, database=FakeDatabase())
    repo = _repo(tmp_path, {"requirements.txt": REQUIREMENTS})
    scope = {"scope": "diff", "base": "abc", "files": {"app.py": [[1, 2]]}}

    result = run_tool(_TOOLS["osv-scanner"], repo, project_key=PROJECT_KEY, scope=scope)

    assert result.hits == []
    assert result.out_of_scope == 1


def test_the_semgrep_path_mode_environment_switches_off_its_network_calls(
    use_tools: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Both the ``--version`` call and the scan carry the two variables, so neither reaches the network."""
    fake = use_tools(docker_version=None, outputs={"semgrep": SEMGREP_JSON})
    monkeypatch.setattr("shutil.which", lambda name: f"/fake/bin/{name}" if name == "semgrep" else None)
    repo = _repo(tmp_path, {"app.py": APP_PY})

    result = run_tool(_TOOLS["semgrep"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.mode == "path"
    semgrep_calls = [
        (index, call) for index, call in enumerate(fake.calls) if _tool_of(call) == "semgrep"
    ]
    assert [call[-1] for _index, call in semgrep_calls] == ["--version", str(repo.resolve())]
    for index, _call in semgrep_calls:
        environment = fake.envs[index]
        assert environment is not None
        assert environment["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
        assert environment["SEMGREP_SEND_METRICS"] == "off"
