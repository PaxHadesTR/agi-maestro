"""The deterministic tool runner (ADR 0014 §4, step 5a): gitleaks, ruff, zizmor and actionlint.

Every test here injects a fake through ``ci_check.RUN``, the seam the container runner already uses, and patches
``shutil.which`` where the ``PATH`` mode is under test: no test starts Docker, and no test runs a real tool binary.
``conftest`` sets ``AGI_MAESTRO_SKIP_TOOLS=1`` for the whole suite; ``use_tools`` clears it for its own scope, so a
test that forgets the fake still cannot reach a real binary.

The sample outputs are small and realistic: the shapes the pinned versions emit, with the fields the parsers read.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import ci_check, osplatform, tool_runner
from agi_maestro.audit_catalog import check_by_id, resolve_profile
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version
from agi_maestro.review import _scope_section
from agi_maestro.tool_runner import (
    ToolResult,
    config_dir,
    hit_fingerprint,
    line_fingerprint,
    load_tools,
    mask_secret,
    record_tool_runs,
    run_profile_tools,
    run_tool,
    upsert_tool_findings,
)

PROJECT_KEY = "p"
SECRET = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
# A fake key on a source line a ruff hit cites: no part of that line may reach the database.
FAKE_KEY = "sk-ant-api03-FAKEfakeFAKEfake0123456789"
KEY_LINE = f'    API_KEY = "{FAKE_KEY}" + missing_name'
KEY_PY = "import os\ndef load():\n" + KEY_LINE + "\n    return API_KEY\n"

APP_PY = (
    "import os\n"
    "def load():\n"
    f'    api_key = "{SECRET}"\n'
    "    return missing_name\n"
)
APP_PY_WITH_ALLOW = (
    "import os\n"
    "def load():\n"
    f'    api_key = "{SECRET}"  # gitleaks:allow\n'
    "    return missing_name\n"
)
APP_PY_WITH_NOQA = (
    "import os\n"
    "def load():\n"
    f'    api_key = "{SECRET}"\n'
    "    return missing_name  # noqa: F821\n"
)
WORKFLOW = (
    "name: CI\n"
    "on: push\n"
    "jobs:\n"
    "  test:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n"
    "      - uses: actions/checkout@v4\n"
    '      - run: echo "${{ github.event.issue.title }}"  # zizmor: ignore\n'
)

GITLEAKS_JSON = json.dumps([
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
        "SymlinkFile": "",
        "Commit": "",
        "Entropy": 4.2,
        "Author": "",
        "Email": "",
        "Date": "",
        "Message": "",
        "Tags": [],
        "Fingerprint": "src/app.py:generic-api-key:3",
    }
])

RUFF_JSON = json.dumps([
    {
        "cell": None,
        "code": "F821",
        "end_location": {"column": 24, "row": 4},
        "filename": "/src/src/app.py",
        "fix": None,
        "location": {"column": 12, "row": 4},
        "message": "Undefined name `missing_name`",
        "noqa_row": 4,
        "url": "https://docs.astral.sh/ruff/rules/undefined-name",
    }
])

# The shape zizmor 1.33.1 emits (recorded live): verbatim_path under /src, a Primary location, 0-based rows.
ZIZMOR_JSON = json.dumps([
    {
        "ident": "unpinned-uses",
        "desc": "unpinned action reference",
        "url": "https://docs.zizmor.sh/audits/#unpinned-uses",
        "determinations": {"confidence": "High", "persona": "Regular"},
        "locations": [
            {
                "symbolic": {
                    "key": {"Local": {"verbatim_path": "/src/.github/workflows/ci.yml"}},
                    "annotation": "uses: actions/checkout@v4",
                    "feature_kind": "Normal",
                    "kind": "Primary",
                },
                "concrete": {
                    "location": {
                        "start_point": {"row": 6, "column": 9},
                        "end_point": {"row": 6, "column": 30},
                        "offset_span": {"start": 0, "end": 1},
                    },
                    "feature": "uses: actions/checkout@v4",
                },
            }
        ],
        "ignored": False,
        "severity": "High",
    },
    {
        "ident": "template-injection",
        "desc": "code injection with template expressions",
        "url": "https://docs.zizmor.sh/audits/#template-injection",
        "determinations": {"confidence": "Low", "persona": "Regular"},
        "locations": [
            {
                "symbolic": {
                    "key": {"Local": {"verbatim_path": "/src/.github/workflows/ci.yml"}},
                    "annotation": "run: echo ...",
                    "feature_kind": "Normal",
                    "kind": "Primary",
                },
                "concrete": {
                    "location": {
                        "start_point": {"row": 7, "column": 9},
                        "end_point": {"row": 7, "column": 60},
                        "offset_span": {"start": 0, "end": 1},
                    },
                    "feature": "run: echo ...",
                },
            }
        ],
        "ignored": False,
        "severity": "Low",
    },
])

ACTIONLINT_JSONL = (
    '{"message":"property \\"runs-on\\" is missing","filepath":".github/workflows/ci.yml",'
    '"line":5,"column":3,"kind":"syntax-check","snippet":"jobs:\\n  test:\\n"}\n'
)

# A ruff hit on the line that holds FAKE_KEY (line 3 of KEY_PY).
RUFF_JSON_LINE_3 = json.dumps([
    {
        "cell": None,
        "code": "F821",
        "end_location": {"column": 24, "row": 3},
        "filename": "/src/src/app.py",
        "fix": None,
        "location": {"column": 12, "row": 3},
        "message": "Undefined name `missing_name`",
        "noqa_row": 3,
        "url": "https://docs.astral.sh/ruff/rules/undefined-name",
    }
])


def _zizmor_unpinned(row: int) -> dict[str, Any]:
    """One zizmor ``unpinned-uses`` finding at a 0-based row of ``.github/workflows/ci.yml``."""
    return {
        "ident": "unpinned-uses",
        "desc": "unpinned action reference",
        "url": "https://docs.zizmor.sh/audits/#unpinned-uses",
        "determinations": {"confidence": "High", "persona": "Regular"},
        "locations": [
            {
                "symbolic": {
                    "key": {"Local": {"verbatim_path": "/src/.github/workflows/ci.yml"}},
                    "annotation": "uses: actions/checkout@v4",
                    "feature_kind": "Normal",
                    "kind": "Primary",
                },
                "concrete": {
                    "location": {
                        "start_point": {"row": row, "column": 9},
                        "end_point": {"row": row, "column": 30},
                        "offset_span": {"start": 0, "end": 1},
                    },
                    "feature": "uses: actions/checkout@v4",
                },
            }
        ],
        "ignored": False,
        "severity": "High",
    }


# The same unpinned action twice: lines 12 and 45 of the workflow below.
ZIZMOR_TWO_CHECKOUTS = json.dumps([_zizmor_unpinned(11), _zizmor_unpinned(44)])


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
    """A stand-in for ``ci_check.RUN``: records every call and answers from the configured state."""

    def __init__(
        self,
        *,
        docker_version: str | None = "27.0.0",
        outputs: dict[str, str] | None = None,
        returncodes: dict[str, int] | None = None,
        stderrs: dict[str, str] | None = None,
        versions: dict[str, str] | None = None,
        timeout_for: tuple[str, ...] = (),
        missing_images: tuple[str, ...] | list[str] | set[str] = (),
        pull_failures: dict[str, str] | None = None,
        holders: dict[str, str] | None = None,
        holder_failures: dict[str, str] | None = None,
    ) -> None:
        self.docker_version = docker_version
        self.outputs = dict(outputs or {})
        self.returncodes = dict(returncodes or {})
        self.stderrs = dict(stderrs or {})
        self.versions = dict(versions or {})
        self.timeout_for = set(timeout_for)
        self.missing_images = set(missing_images)
        self.pull_failures = dict(pull_failures or {})
        # The holder containers of `tools pull` (ADR 0016 §0): name -> the image reference it was created from.
        self.holders = dict(holders or {})
        self.holder_failures = dict(holder_failures or {})
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []
        self.cwds: list[str | None] = []

    def calls_for(self, tool: str) -> list[list[str]]:
        # `docker image inspect` is the presence probe before a run, not a run of the tool.
        return [call for call in self.calls if _tool_of(call) == tool and "inspect" not in call]

    def __call__(self, cmd: list[str], *, timeout: float = 60,
                 cwd: str | None = None) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        self.timeouts.append(timeout)
        self.cwds.append(cwd)
        if cmd[:1] == ["docker"] and cmd[1:2] == ["version"]:
            if self.docker_version is None:
                return _completed(cmd, returncode=1, stderr="docker: command not found")
            return _completed(cmd, stdout=self.docker_version + "\n")
        if cmd[:1] == ["docker"] and cmd[1:3] == ["image", "inspect"]:
            image = cmd[-1]
            if image in self.missing_images:
                return _completed(cmd, returncode=1, stderr=f"Error: No such image: {image}")
            return _completed(cmd, stdout="sha256:fake\n")
        if cmd[:1] == ["docker"] and cmd[1:2] == ["pull"]:
            image = cmd[-1]
            if image in self.pull_failures:
                return _completed(cmd, returncode=1, stderr=self.pull_failures[image])
            self.missing_images.discard(image)
            return _completed(cmd, stdout=f"Status: Downloaded newer image for {image}\n")
        if cmd[:1] == ["docker"] and cmd[1:3] == ["container", "inspect"]:
            name = cmd[-1]
            if name in self.holders:
                return _completed(cmd, stdout=self.holders[name] + "\n")
            return _completed(cmd, returncode=1, stderr=f"Error: No such container: {name}")
        if cmd[:1] == ["docker"] and cmd[1:2] == ["rm"]:
            name = cmd[-1]
            if name in self.holders:
                del self.holders[name]
                return _completed(cmd, stdout=name + "\n")
            return _completed(cmd, returncode=1, stderr=f"Error: No such container: {name}")
        if cmd[:1] == ["docker"] and cmd[1:2] == ["create"]:
            name = cmd[cmd.index("--name") + 1]
            image = cmd[-2]
            if name in self.holder_failures:
                return _completed(cmd, returncode=1, stderr=self.holder_failures[name])
            if name in self.holders:
                return _completed(cmd, returncode=1, stderr=f"Conflict. The container name \"/{name}\" is already in use")
            self.holders[name] = image
            return _completed(cmd, stdout="sha256:holder\n")
        tool = _tool_of(cmd)
        if tool is None:
            return _completed(cmd, returncode=1, stderr=f"unexpected call: {cmd}")
        if cmd[-1:] == ["--version"]:
            return _completed(cmd, stdout=self.versions.get(tool, f"{tool} 0.0.0\n"))
        if tool in self.timeout_for:
            raise subprocess.TimeoutExpired(cmd, timeout, output=b"partial output")
        return _completed(
            cmd,
            returncode=self.returncodes.get(tool, 0),
            stdout=self.outputs.get(tool, ""),
            stderr=self.stderrs.get(tool, ""),
        )


@pytest.fixture()
def use_tools(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Clear the suite's tool guard and install a fake CLI runner.

    ``conftest`` sets ``AGI_MAESTRO_SKIP_TOOLS=1`` and ``AGI_MAESTRO_SKIP_DOCKER=1`` for the whole suite; both are
    cleared for this test only, and the fake is the only thing that can answer, so no real Docker or binary is ever
    reached. ``IS_WINDOWS`` is forced off so the detection never probes WSL. The OSV download is replaced with a
    failure, so a test that reaches osv-scanner with a lockfile still cannot touch the network.
    """
    monkeypatch.delenv(tool_runner.SKIP_TOOLS_ENV, raising=False)
    monkeypatch.delenv(ci_check.SKIP_DOCKER_ENV, raising=False)
    monkeypatch.setattr(osplatform, "IS_WINDOWS", False)

    def no_download(ecosystem: str, target: Path) -> None:
        raise OSError("tests never download the OSV database")

    monkeypatch.setattr(tool_runner, "fetch_osv_database", no_download)
    ci_check.reset_docker_runtime()

    def install(**kwargs: Any) -> FakeRunner:
        fake = FakeRunner(**kwargs)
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


def _workflow_with_two_checkouts() -> str:
    """A workflow whose line 12 and line 45 are the same unpinned action."""
    lines = ["name: CI", "on: push", "jobs:", "  test:", "    runs-on: ubuntu-latest", "    steps:"]
    while len(lines) < 45:
        lines.append(f"      - run: echo step-{len(lines) + 1}")
    lines[11] = "      - uses: actions/checkout@v4"
    lines[44] = "      - uses: actions/checkout@v4"
    return "\n".join(lines) + "\n"


def _db(tmp_path: Path, repo: Path, *, name: str = "db") -> Path:
    db = tmp_path / name / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('p', 'P', ?, 'ag')",
            (str(repo),),
        )
        conn.commit()
    return db


def _run_row(
    db: Path,
    *,
    run_id: str = "RUN-1",
    status: str = "PREFLIGHT",
    profile: str = "standard",
    scope: dict[str, Any] | None = None,
) -> str:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO audit_runs(
                   run_id, project_key, status, base_commit, working_tree_hash, profile,
                   scope, scope_base, scope_json
               ) VALUES(?, 'p', ?, 'abc', 'def', ?, ?, ?, ?)""",
            (
                run_id,
                status,
                profile,
                (scope or {}).get("scope"),
                (scope or {}).get("base"),
                json.dumps(scope) if scope else None,
            ),
        )
        conn.commit()
    return run_id


def _record(db: Path, run_id: str, results: list[ToolResult]) -> None:
    with connect(db) as conn:
        record_tool_runs(conn, run_id=run_id, results=results)
        conn.commit()


def _upsert(db: Path, *, run_id: str = "RUN-1", verification_run_id: str = "VRUN-1") -> list[str]:
    with connect(db) as conn:
        ids = upsert_tool_findings(
            conn,
            project_key=PROJECT_KEY,
            audit_run_id=run_id,
            verification_run_id=verification_run_id,
            snapshot_id="SNAP-1",
            base_commit_sha="abc",
        )
        conn.commit()
    return ids


def _all_text(db: Path, table: str) -> str:
    """Every non-NULL value of every column of every row of one table, as one searchable string."""
    with connect(db) as conn:
        rows = conn.execute(f"SELECT * FROM {table}").fetchall()
    parts: list[str] = []
    for row in rows:
        for key in row.keys():
            value = row[key]
            if value is not None:
                parts.append(str(value))
    return "\n".join(parts)


def _findings(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY finding_id").fetchall()]


def _tool_rows(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM tool_runs ORDER BY tool").fetchall()]


# --- the tool data ----------------------------------------------------------------------------------------------


def test_the_tool_data_is_pinned_by_digest_and_serves_a_catalog_check() -> None:
    tools = load_tools()
    assert list(tools) == [
        "gitleaks", "ruff", "zizmor", "actionlint", "osv-scanner", "semgrep", "http-probe", "playwright",
    ]
    # The readiness probe serves no check (ADR 0017 §1): it is pinned, optional and container-only, and no profile
    # ever runs it as an audit tool.
    probe = tools["http-probe"]
    assert probe.serves == ()
    assert probe.optional is True
    assert probe.container_only is True
    assert probe.approx_size_mb == 11
    assert probe.source_url.startswith("https://")
    assert probe.assets == ()
    assert "@sha256:" in probe.image
    # The browser serves no check either (ADR 0017 §2): it is pinned, optional and container-only, and its assets
    # are the axe file and the platform's wheels.
    browser = tools["playwright"]
    assert browser.serves == ()
    assert browser.optional is True
    assert browser.container_only is True
    assert browser.approx_size_mb == 1050
    assert browser.source_url.startswith("https://")
    assert browser.assets
    assert "@sha256:" in browser.image
    for spec in (one for one in tools.values() if one.serves):
        assert "@sha256:" in spec.image, spec.name
        assert spec.timeout_seconds == 180
        assert spec.serves, spec.name
        for check_id in spec.serves:
            assert check_by_id(check_id)["id"] == check_id
    # `serves` is a list for every tool: Semgrep is the one that reports two checks.
    assert tools["gitleaks"].serves == ("SEC-SECRETS",)
    assert tools["ruff"].serves == ("BUG-STATIC",)
    assert tools["zizmor"].serves == ("INFRA-CI-SECURITY",)
    assert tools["actionlint"].serves == ("INFRA-CI-SECURITY",)
    assert tools["osv-scanner"].serves == ("SEC-DEPS",)
    assert tools["semgrep"].serves == ("SEC-INJECTION", "SEC-EXPOSURE")
    # The accepted exit codes are data, not code: gitleaks and ruff only ever exit 0 for a result, zizmor exits
    # 10-14 for findings by severity, actionlint exits 1 when it found issues, osv-scanner exits 1 when it found
    # vulnerabilities and 128 when the snapshot had no package to scan, and Semgrep exits 0 with or without findings.
    assert tools["gitleaks"].ok_exit_codes == (0,)
    assert tools["ruff"].ok_exit_codes == (0,)
    assert tools["zizmor"].ok_exit_codes == (0, 10, 11, 12, 13, 14)
    assert tools["actionlint"].ok_exit_codes == (0, 1)
    assert tools["osv-scanner"].ok_exit_codes == (0, 1, 128)
    assert tools["semgrep"].ok_exit_codes == (0,)


def test_a_tool_without_ok_exit_codes_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = json.loads(tool_runner._package_bytes(tool_runner.TOOLS_FILE).decode("utf-8"))
    del raw["tools"][0]["ok_exit_codes"]
    monkeypatch.setattr(tool_runner, "_package_bytes", lambda name: json.dumps(raw).encode("utf-8"))

    with pytest.raises(tool_runner.ToolConfigError):
        load_tools()


def test_the_program_configuration_is_its_own_and_never_the_repositorys() -> None:
    directory = config_dir()
    assert (directory / "gitleaks.toml").read_text(encoding="utf-8").strip() == "[extend]\nuseDefault = true"
    assert (directory / "actionlint.yaml").read_text(encoding="utf-8") == ""
    # The program's own OSV configuration is empty: the repository's osv-scanner.toml is never read.
    assert (directory / "osv-scanner.toml").read_text(encoding="utf-8") == ""
    assert "agimaestro." in (directory / "semgrep-rules.yml").read_text(encoding="utf-8")
    assert (directory / "no-ignore").is_dir()
    assert list((directory / "no-ignore").iterdir()) == []
    rules = tool_runner.ruff_rules().split(",")
    assert rules[:3] == ["F821", "F822", "F823"]
    assert "PLE" in rules


def test_the_skip_guard_removes_every_tool(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(tool_runner.SKIP_TOOLS_ENV, "1")
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    assert result.status == "NOT_AVAILABLE"
    assert "AGI_MAESTRO_SKIP_TOOLS" in str(result.reason)


# --- choosing the mode ------------------------------------------------------------------------------------------


def test_container_mode_builds_docker_run_with_no_network_read_only_and_the_digest_image(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.mode == "container"
    assert result.image == _TOOLS["gitleaks"].image
    assert result.version == "8.30.1"
    runs = fake.calls_for("gitleaks")
    assert len(runs) == 1
    command = runs[0]
    assert command[:2] == ["docker", "run"]
    assert "--network" in command and command[command.index("--network") + 1] == "none"
    assert "--read-only" in command
    assert "--tmpfs" in command and command[command.index("--tmpfs") + 1] == "/tmp"
    assert "--user" in command and command[command.index("--user") + 1] == ci_check.CONTAINER_USER
    assert command[command.index("--memory") + 1] == ci_check.CONTAINER_MEMORY
    assert command[command.index("--cpus") + 1] == ci_check.CONTAINER_CPUS
    assert command[command.index("--pids-limit") + 1] == ci_check.CONTAINER_PIDS_LIMIT
    assert f"{repo}:/src:ro" in command
    assert f"{config_dir()}:/cfg:ro" in command
    assert command[command.index("-w") + 1] == "/src"
    assert _TOOLS["gitleaks"].image in command
    # The tool's own arguments follow the image, with the container's paths.
    tail = command[command.index(_TOOLS["gitleaks"].image) + 1:]
    assert tail[:2] == ["dir", "/src"]
    assert "--config" in tail and tail[tail.index("--config") + 1] == "/cfg/gitleaks.toml"
    assert tail[tail.index("--gitleaks-ignore-path") + 1] == "/cfg/no-ignore"
    assert "--ignore-gitleaks-allow" in tail
    assert fake.timeouts[-1] == 180


def test_path_mode_is_used_when_there_is_no_docker_and_the_binary_is_on_path(
    use_tools: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = use_tools(docker_version=None, outputs={"ruff": RUFF_JSON}, versions={"ruff": "ruff 0.17.6"})
    monkeypatch.setattr("shutil.which", lambda name: f"/fake/bin/{name}" if name == "ruff" else None)
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["ruff"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.mode == "path"
    assert result.image is None
    assert result.version == "ruff 0.17.6"
    calls = fake.calls_for("ruff")
    assert calls[0] == ["/fake/bin/ruff", "--version"]
    command = calls[1]
    assert command[0] == "/fake/bin/ruff"
    assert command[1:4] == ["check", "--isolated", "--ignore-noqa"]
    assert command[command.index("--select") + 1] == tool_runner.ruff_rules()
    assert command[command.index("--output-format") + 1] == "json"
    assert "--exit-zero" in command
    assert command[-1] == str(repo.resolve())
    # The tool runs with the repository as its working directory, never through a shell.
    assert fake.cwds[fake.calls.index(command)] == str(repo)


def test_path_mode_passes_the_resolved_absolute_repository_path(
    use_tools: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = use_tools(docker_version=None, outputs={"ruff": RUFF_JSON})
    monkeypatch.setattr("shutil.which", lambda name: f"/fake/bin/{name}" if name == "ruff" else None)
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    monkeypatch.chdir(tmp_path)

    # A relative path that could be read as a flag: the command must carry the resolved absolute path instead.
    run_tool(_TOOLS["ruff"], Path(repo.name), project_key=PROJECT_KEY)

    command = fake.calls_for("ruff")[1]
    assert command[-1] == str(repo.resolve())
    assert Path(command[-1]).is_absolute()


def test_with_neither_a_runtime_nor_a_binary_the_status_is_not_available(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(docker_version=None)
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "NOT_AVAILABLE"
    assert result.mode is None
    assert result.reason == "not available: no container runtime and gitleaks is not on PATH"


# --- applicability ----------------------------------------------------------------------------------------------


def test_no_python_files_gives_ruff_not_applicable(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    fake = use_tools()
    repo = _repo(tmp_path, {"README.md": "# nothing to lint\n"})

    result = run_tool(_TOOLS["ruff"], repo, project_key=PROJECT_KEY)

    assert result.status == "NOT_APPLICABLE"
    assert result.reason == "the snapshot has no .py files"
    assert fake.calls_for("ruff") == []


def test_no_workflows_gives_zizmor_and_actionlint_not_applicable(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    fake = use_tools()
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    for name in ("zizmor", "actionlint"):
        result = run_tool(_TOOLS[name], repo, project_key=PROJECT_KEY)
        assert result.status == "NOT_APPLICABLE"
        assert result.reason == "the snapshot has no .github/workflows/*.yml or *.yaml"
        assert fake.calls_for(name) == []


def test_a_symlinked_workflow_file_is_skipped(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    fake = use_tools(outputs={"actionlint": ACTIONLINT_JSONL})
    repo = _repo(tmp_path, {".github/workflows/ci.yml": WORKFLOW})
    outside = tmp_path / "outside.yml"
    outside.write_text("name: OUTSIDE\n", encoding="utf-8")
    link = repo / ".github" / "workflows" / "linked.yml"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("this platform cannot create a symlink")

    # The link resolves outside the repository, so actionlint is never given it.
    assert tool_runner.workflow_files(repo) == [".github/workflows/ci.yml"]
    result = run_tool(_TOOLS["actionlint"], repo, project_key=PROJECT_KEY)
    assert result.status == "RAN"
    command = fake.calls_for("actionlint")[0]
    assert command[-1] == ".github/workflows/ci.yml"
    assert not any("linked.yml" in arg for arg in command)


# --- gitleaks ---------------------------------------------------------------------------------------------------


def test_gitleaks_masks_the_secret_and_keeps_only_its_fingerprint(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert len(result.hits) == 1
    hit = result.hits[0]
    assert hit["rule"] == "generic-api-key"
    assert hit["file"] == "src/app.py"
    assert hit["line_start"] == 3 and hit["line_end"] == 3
    assert hit["severity"] == "HIGH"
    assert hit["masked"] == "sk…dc"
    assert hit["secret_fingerprint"] == hashlib.sha256(f"{PROJECT_KEY}:{SECRET}".encode("utf-8")).hexdigest()
    # The source line holds the secret, so it is never kept for gitleaks.
    assert "line_text" not in hit
    assert SECRET not in json.dumps(hit)


def test_the_raw_secret_appears_nowhere_in_tool_runs_or_findings(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [result])

    _upsert(db)

    for table in ("tool_runs", "findings"):
        text = _all_text(db, table)
        assert SECRET not in text, table
        assert "sk_live" not in text, table
    assert "sk…dc" in _all_text(db, "tool_runs")
    assert "sk…dc" in _all_text(db, "findings")


def test_a_gitleaks_allow_line_is_repository_suppressed(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY_WITH_ALLOW})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert result.hits == []
    assert result.suppressed == [{"file": "src/app.py", "line": 3, "rule": "generic-api-key", "by": "marker"}]


def test_a_repository_gitleaks_toml_is_reported_as_ignored(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY, ".gitleaks.toml": "[[rules]]\nid = \"nothing\"\n"})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.ignored_configs == [".gitleaks.toml"]


def test_a_repository_without_its_own_configuration_records_none(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.ignored_configs == []


# --- ruff -------------------------------------------------------------------------------------------------------


def test_ruff_parses_its_json_and_a_noqa_line_is_repository_suppressed(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"ruff": RUFF_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["ruff"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert len(result.hits) == 1
    hit = result.hits[0]
    assert hit["rule"] == "F821"
    assert hit["file"] == "src/app.py"  # the container's /src prefix is stripped
    assert hit["line_start"] == 4 and hit["line_end"] == 4
    assert hit["severity"] == "MEDIUM"
    # The source line is used in memory only: the hit keeps its hash, never the text.
    assert "line_text" not in hit
    assert hit["line_hash"] == line_fingerprint(PROJECT_KEY, "return missing_name")

    suppressed_repo = _repo(tmp_path, {"src/app.py": APP_PY_WITH_NOQA}, name="repo-noqa")
    suppressed = run_tool(_TOOLS["ruff"], suppressed_repo, project_key=PROJECT_KEY)
    assert suppressed.hits == []
    assert suppressed.suppressed == [{"file": "src/app.py", "line": 4, "rule": "F821", "by": "marker"}]


def test_a_ruff_hit_on_a_line_holding_a_key_stores_no_part_of_that_line(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"ruff": RUFF_JSON_LINE_3})
    repo = _repo(tmp_path, {"src/app.py": KEY_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = run_tool(_TOOLS["ruff"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [result])

    _upsert(db)

    assert result.hits[0]["line_hash"] == line_fingerprint(PROJECT_KEY, " ".join(KEY_LINE.split()))
    for table in ("tool_runs", "findings"):
        text = _all_text(db, table)
        assert FAKE_KEY not in text, table
        assert "sk-ant" not in text, table
        assert "API_KEY" not in text, table
        assert " ".join(KEY_LINE.split()) not in text, table
    # The hash of the line is what is kept, and it is what the finding's fingerprint is built from.
    assert result.hits[0]["line_hash"] in _all_text(db, "tool_runs")
    assert _findings(db)[0]["fingerprint"] == hit_fingerprint(PROJECT_KEY, "ruff", result.hits[0])


# --- zizmor -----------------------------------------------------------------------------------------------------


def test_zizmor_maps_its_severity_and_honours_its_ignore_marker(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"zizmor": ZIZMOR_JSON})
    repo = _repo(tmp_path, {".github/workflows/ci.yml": WORKFLOW})

    result = run_tool(_TOOLS["zizmor"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert len(result.hits) == 1
    hit = result.hits[0]
    assert hit["rule"] == "unpinned-uses"
    assert hit["file"] == ".github/workflows/ci.yml"
    assert hit["line_start"] == 7
    assert hit["severity"] == "HIGH"
    assert result.suppressed == [{"file": ".github/workflows/ci.yml", "line": 8, "rule": "template-injection", "by": "marker"}]


def test_zizmor_severity_mapping_covers_every_level() -> None:
    assert tool_runner._zizmor_severity({"severity": "High"}) == "HIGH"
    assert tool_runner._zizmor_severity({"severity": "Medium"}) == "MEDIUM"
    assert tool_runner._zizmor_severity({"severity": "Low"}) == "LOW"
    assert tool_runner._zizmor_severity({"severity": "Informational"}) == "INFO"
    assert tool_runner._zizmor_severity({"determinations": {"confidence": "High"}}) == "HIGH"
    assert tool_runner._zizmor_severity({}) == "MEDIUM"


# --- actionlint -------------------------------------------------------------------------------------------------


def test_actionlint_parses_its_json_lines(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    # actionlint exits 1 when it found issues: that is a result, not a failure.
    use_tools(outputs={"actionlint": ACTIONLINT_JSONL}, returncodes={"actionlint": 1})
    repo = _repo(tmp_path, {".github/workflows/ci.yml": WORKFLOW})

    result = run_tool(_TOOLS["actionlint"], repo, project_key=PROJECT_KEY)

    assert result.status == "RAN"
    assert len(result.hits) == 1
    hit = result.hits[0]
    assert hit["rule"] == "syntax-check"
    assert hit["file"] == ".github/workflows/ci.yml"
    assert hit["line_start"] == 5
    assert hit["severity"] == "MEDIUM"
    assert "runs-on" in hit["message"]


def test_actionlint_is_given_the_workflow_files(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    fake = use_tools(outputs={"actionlint": ACTIONLINT_JSONL})
    repo = _repo(tmp_path, {".github/workflows/ci.yml": WORKFLOW, ".github/workflows/release.yaml": "name: R\n"})

    run_tool(_TOOLS["actionlint"], repo, project_key=PROJECT_KEY)

    command = fake.calls_for("actionlint")[0]
    assert command[command.index("-config-file") + 1] == "/cfg/actionlint.yaml"
    assert command[command.index("-format") + 1] == "{{json .}}"
    assert command[-2:] == [".github/workflows/ci.yml", ".github/workflows/release.yaml"]


def test_actionlint_non_json_stdout_is_an_error(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(
        outputs={"actionlint": "flag provided but not defined: -foo\nusage: actionlint [flags] [files...]\n"},
        returncodes={"actionlint": 1},
    )
    repo = _repo(tmp_path, {".github/workflows/ci.yml": WORKFLOW})

    result = run_tool(_TOOLS["actionlint"], repo, project_key=PROJECT_KEY)

    assert result.status == "ERROR"
    assert result.hits == []
    assert "could not be parsed" in str(result.reason)


def test_actionlint_a_json_value_that_is_not_an_object_is_an_error(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"actionlint": "123"}, returncodes={"actionlint": 0})
    repo = _repo(tmp_path, {".github/workflows/ci.yml": WORKFLOW})

    result = run_tool(_TOOLS["actionlint"], repo, project_key=PROJECT_KEY)

    assert result.status == "ERROR"
    assert result.hits == []
    assert "could not be parsed" in str(result.reason)


# --- failures ---------------------------------------------------------------------------------------------------


def test_a_timeout_is_recorded_as_a_tool_status(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(timeout_for=("gitleaks",))
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "TIMEOUT"
    assert result.hits == []
    assert "180" in str(result.reason)


def test_a_timeout_in_container_mode_kills_the_container(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    fake = use_tools(timeout_for=("gitleaks",))
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "TIMEOUT"
    run_call = fake.calls_for("gitleaks")[0]
    name = run_call[run_call.index("--name") + 1]
    assert name.startswith("agimaestro-tool-")
    # `subprocess.run` killed the `docker` client only: the container is stopped by the name it was given.
    assert [call for call in fake.calls if call[:2] == ["docker", "kill"]] == [["docker", "kill", name]]


def test_a_docker_failure_exit_code_is_an_error_and_does_not_resolve_earlier_findings(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1", status="COMPLETED")
    _record(db, "RUN-1", [run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)])
    _upsert(db, run_id="RUN-1")

    # `docker run` could not start the container: 125, nothing on stdout, the daemon's error on stderr.
    use_tools(
        outputs={"gitleaks": ""},
        returncodes={"gitleaks": 125},
        stderrs={"gitleaks": "docker: Error response from daemon: pull access denied for the image"},
    )
    _run_row(db, run_id="RUN-2", status="PREFLIGHT")
    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-2", [result])
    _upsert(db, run_id="RUN-2", verification_run_id="VRUN-2")

    assert result.status == "ERROR"
    assert result.hits == []
    assert "exit code 125" in str(result.reason)
    assert "pull access denied" in str(result.reason)
    findings = _findings(db)
    assert len(findings) == 1
    assert findings[0]["lifecycle"] == "OPEN"


def test_a_signal_death_is_an_error(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(outputs={"gitleaks": ""}, returncodes={"gitleaks": -9})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "ERROR"
    assert result.hits == []
    assert "signal 9" in str(result.reason)


def test_ruff_exiting_one_with_empty_stdout_is_an_error(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(
        outputs={"ruff": ""},
        returncodes={"ruff": 1},
        stderrs={"ruff": "error: unexpected argument '--exit-zero' found"},
    )
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["ruff"], repo, project_key=PROJECT_KEY)

    assert result.status == "ERROR"
    assert result.hits == []
    assert "exit code 1" in str(result.reason)
    assert "--exit-zero" in str(result.reason)


def test_zizmor_exit_code_14_with_hits_is_ran_and_exit_code_1_is_an_error(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"zizmor": ZIZMOR_JSON}, returncodes={"zizmor": 14})
    repo = _repo(tmp_path, {".github/workflows/ci.yml": WORKFLOW})

    ran = run_tool(_TOOLS["zizmor"], repo, project_key=PROJECT_KEY)

    # 10-14 are zizmor's "findings by severity" codes (verified live: it exited 14 with findings).
    assert ran.status == "RAN"
    assert len(ran.hits) == 1

    use_tools(outputs={"zizmor": ""}, returncodes={"zizmor": 1}, stderrs={"zizmor": "error: unknown flag"})
    failed = run_tool(_TOOLS["zizmor"], repo, project_key=PROJECT_KEY)

    assert failed.status == "ERROR"
    assert failed.hits == []
    assert "exit code 1" in str(failed.reason)
    assert "unknown flag" in str(failed.reason)


def test_a_non_zero_exit_with_stderr_is_redacted_and_carries_no_stdout(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(
        outputs={"gitleaks": "RAW-STDOUT-MUST-NOT-LEAK"},
        returncodes={"gitleaks": 2},
        stderrs={"gitleaks": 'fatal: could not read config (password="hunter2hunter2")'},
    )
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "ERROR"
    reason = str(result.reason)
    assert "exit code 2" in reason
    assert "hunter2hunter2" not in reason
    assert "<REDACTED>" in reason
    assert "RAW-STDOUT-MUST-NOT-LEAK" not in reason


def test_output_over_the_cap_is_an_error(
    use_tools: Any, no_binaries: None, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(tool_runner, "MAX_OUTPUT_BYTES", 64)
    use_tools(outputs={"gitleaks": "x" * 200})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "ERROR"
    assert "output too large" in str(result.reason)
    assert result.hits == []


def test_unparseable_output_with_a_zero_exit_is_an_error(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": "not json at all"})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)

    assert result.status == "ERROR"
    assert result.reason == "the tool's output could not be parsed"


# --- the run's record -------------------------------------------------------------------------------------------


def test_the_run_records_the_tool_status_mode_version_and_config_hash(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [result])

    rows = _tool_rows(db)

    assert len(rows) == 1
    row = rows[0]
    assert row["tool"] == "gitleaks"
    assert row["check_id"] == "SEC-SECRETS"
    assert row["status"] == "RAN"
    assert row["mode"] == "container"
    assert row["version"] == "8.30.1"
    assert row["image"] == _TOOLS["gitleaks"].image
    assert row["config_hash"] == result.config_hash
    assert row["duration_seconds"] >= 0
    assert json.loads(row["hits_json"])[0]["rule"] == "generic-api-key"
    assert json.loads(row["suppressed_json"]) == []
    assert json.loads(row["ignored_configs_json"]) == []
    assert row["reason"] is None


def test_recording_the_same_tool_twice_updates_the_one_row(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    first = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [first])
    second = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [second])

    assert len(_tool_rows(db)) == 1


# --- diff scope -------------------------------------------------------------------------------------------------


def test_a_hit_outside_the_changed_lines_is_dropped_and_counted(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    scope = {"scope": "diff", "base": "abc", "files": {"src/app.py": [[1, 2]]}}

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY, scope=scope)

    assert result.status == "RAN"
    assert result.hits == []
    assert result.out_of_scope == 1


def test_a_hit_inside_the_changed_lines_is_kept(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    scope = {"scope": "diff", "base": "abc", "files": {"src/app.py": [[3, 3]]}}

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY, scope=scope)

    assert len(result.hits) == 1
    assert result.out_of_scope == 0


def test_a_full_scope_run_keeps_every_hit(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    scope = {"scope": "full", "base": None, "files": {}, "reason": "the profile audits the whole repository"}

    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY, scope=scope)

    assert len(result.hits) == 1
    assert result.out_of_scope == 0


def test_a_diff_run_with_a_dropped_hit_leaves_the_earlier_open_finding_open(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY, "src/feature.py": "value = 1\n"})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1", status="COMPLETED")
    _record(db, "RUN-1", [run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)])
    _upsert(db, run_id="RUN-1")

    # A quick-pr run that touches only src/feature.py: gitleaks still finds the secret in src/app.py, the diff filter
    # drops it, and the run must not read that as "the hit is gone".
    scope = {"scope": "diff", "base": "abc", "files": {"src/feature.py": [[1, 1]]}}
    _run_row(db, run_id="RUN-2", status="PREFLIGHT", scope=scope)
    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY, scope=scope)
    assert result.status == "RAN"
    assert result.hits == []
    assert result.out_of_scope == 1
    _record(db, "RUN-2", [result])
    _upsert(db, run_id="RUN-2", verification_run_id="VRUN-2")

    findings = _findings(db)
    assert len(findings) == 1
    assert findings[0]["lifecycle"] == "OPEN"


# --- hits to findings -------------------------------------------------------------------------------------------


def test_finalization_creates_e1_findings_with_execution_eligible_one_and_the_tool_evidence(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [result])

    ids = _upsert(db)

    findings = _findings(db)
    assert len(findings) == 1
    finding = findings[0]
    assert ids == [finding["finding_id"]]
    assert finding["check_id"] == "SEC-SECRETS"
    assert finding["category"] == "security"
    assert finding["subcategory"] == "generic-api-key"
    assert finding["evidence_class"] == "E1"
    assert finding["verification_status"] == "VERIFIED"
    assert finding["verifier_conversation_id"] == "control-plane:tool:gitleaks"
    assert finding["origin"] == "tool"  # the row's own origin, which the merge pass reads (ADR 0016 §4)
    assert finding["execution_eligible"] == 1
    assert finding["model_independent"] == 1
    assert finding["severity"] == "HIGH"
    assert finding["lifecycle"] == "OPEN"
    assert finding["file_path"] == "src/app.py"
    assert finding["line_start"] == 3
    assert SECRET not in str(finding["evidence"])
    assert "sk…dc" in str(finding["evidence"])
    evidence = json.loads(finding["tool_evidence_json"])
    assert evidence["tool"] == "gitleaks"
    assert evidence["version"] == "8.30.1"
    assert evidence["mode"] == "container"
    assert evidence["image"] == _TOOLS["gitleaks"].image
    assert evidence["config_hash"] == result.config_hash
    assert evidence["rule"] == "generic-api-key"
    assert finding["fingerprint"] == hit_fingerprint(PROJECT_KEY, "gitleaks", result.hits[0])


def test_a_second_run_with_the_same_hit_updates_rather_than_duplicates(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1", status="COMPLETED")
    first = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [first])
    _upsert(db, run_id="RUN-1", verification_run_id="VRUN-1")

    _run_row(db, run_id="RUN-2", status="PREFLIGHT")
    second = run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-2", [second])
    _upsert(db, run_id="RUN-2", verification_run_id="VRUN-2")

    findings = _findings(db)
    assert len(findings) == 1
    assert findings[0]["first_seen_run_id"] == "RUN-1"
    assert findings[0]["last_seen_run_id"] == "RUN-2"
    assert findings[0]["run_id"] == "RUN-2"
    assert findings[0]["lifecycle"] == "OPEN"


def test_a_dismissed_hit_stays_dismissed(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1", status="COMPLETED")
    _record(db, "RUN-1", [run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)])
    _upsert(db, run_id="RUN-1")
    with connect(db) as conn:
        conn.execute("UPDATE findings SET lifecycle='DISMISSED'")
        conn.commit()

    _run_row(db, run_id="RUN-2", status="PREFLIGHT")
    _record(db, "RUN-2", [run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)])
    ids = _upsert(db, run_id="RUN-2", verification_run_id="VRUN-2")

    findings = _findings(db)
    assert len(findings) == 1
    assert findings[0]["lifecycle"] == "DISMISSED"
    assert findings[0]["execution_eligible"] == 0
    assert ids == []


def test_a_hit_that_disappears_resolves_the_finding(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1", status="COMPLETED")
    _record(db, "RUN-1", [run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)])
    _upsert(db, run_id="RUN-1")

    # The second run's gitleaks reports nothing: the hit is gone.
    use_tools(outputs={"gitleaks": "[]"})
    _run_row(db, run_id="RUN-2", status="PREFLIGHT")
    _record(db, "RUN-2", [run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)])
    _upsert(db, run_id="RUN-2", verification_run_id="VRUN-2")

    findings = _findings(db)
    assert len(findings) == 1
    assert findings[0]["lifecycle"] == "RESOLVED"


def test_a_tool_that_did_not_run_does_not_resolve_its_findings(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db, run_id="RUN-1", status="COMPLETED")
    _record(db, "RUN-1", [run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)])
    _upsert(db, run_id="RUN-1")

    # The second run's gitleaks could not run at all: its findings must stay open.
    use_tools(docker_version=None)
    _run_row(db, run_id="RUN-2", status="PREFLIGHT")
    _record(db, "RUN-2", [run_tool(_TOOLS["gitleaks"], repo, project_key=PROJECT_KEY)])
    _upsert(db, run_id="RUN-2", verification_run_id="VRUN-2")

    findings = _findings(db)
    assert len(findings) == 1
    assert findings[0]["lifecycle"] == "OPEN"


def test_a_ruff_hit_becomes_a_medium_finding_with_the_source_line_fingerprint(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"ruff": RUFF_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = run_tool(_TOOLS["ruff"], repo, project_key=PROJECT_KEY)
    _record(db, "RUN-1", [result])

    _upsert(db)

    finding = _findings(db)[0]
    assert finding["check_id"] == "BUG-STATIC"
    assert finding["category"] == "bugs"
    assert finding["severity"] == "MEDIUM"
    assert finding["subcategory"] == "F821"
    assert finding["execution_eligible"] == 1
    assert finding["fingerprint"] == hit_fingerprint(PROJECT_KEY, "ruff", result.hits[0])


def test_two_identical_unpinned_action_hits_are_one_finding_with_both_lines(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={"zizmor": ZIZMOR_TWO_CHECKOUTS})
    repo = _repo(tmp_path, {".github/workflows/ci.yml": _workflow_with_two_checkouts()})
    db = _db(tmp_path, repo)
    _run_row(db)
    result = run_tool(_TOOLS["zizmor"], repo, project_key=PROJECT_KEY)
    assert len(result.hits) == 2
    assert result.hits[0]["line_hash"] == result.hits[1]["line_hash"]
    _record(db, "RUN-1", [result])

    ids = _upsert(db)

    findings = _findings(db)
    assert len(findings) == 1
    finding = findings[0]
    # One finding, one returned id, the first line as its location and every line in its evidence.
    assert ids == [finding["finding_id"]]
    assert finding["line_start"] == 12
    assert finding["line_end"] == 12
    assert "lines 12, 45" in str(finding["evidence"])
    evidence = json.loads(finding["tool_evidence_json"])
    assert evidence["occurrences"] == 2
    assert evidence["rule"] == "unpinned-uses"


# --- the Scope section ------------------------------------------------------------------------------------------


def test_the_scope_section_lists_ran_not_available_and_not_applicable_tools_and_the_suppressed_hits(
    tmp_path: Path,
) -> None:
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    _record(db, "RUN-1", [
        ToolResult(
            tool="gitleaks", check_id="SEC-SECRETS", status="RAN", mode="container", version="8.30.1",
            image=_TOOLS["gitleaks"].image, config_hash="hash", duration_seconds=1.2,
            hits=[{"rule": "generic-api-key", "file": "src/app.py", "line_start": 3, "line_end": 3,
                   "severity": "HIGH", "message": "Generic API Key", "masked": "sk…dc",
                   "secret_fingerprint": "fingerprint"}],
            suppressed=[{"file": "src/app.py", "line": 9, "rule": "generic-api-key", "by": "marker"}],
            ignored_configs=[".gitleaks.toml"],
        ),
        ToolResult(tool="ruff", check_id="BUG-STATIC", status="NOT_AVAILABLE",
                   reason="not available: no container runtime and ruff is not on PATH"),
        ToolResult(tool="zizmor", check_id="INFRA-CI-SECURITY", status="NOT_APPLICABLE",
                   reason="the snapshot has no .github/workflows/*.yml or *.yaml"),
    ])

    text = "\n".join(_scope_section({"run_id": "RUN-1", "profile": "standard", "profile_hash": "abc"},
                                    db_path=db))

    assert (
        "**Tool Checks:** `SEC-SECRETS`, `SEC-INJECTION`, `SEC-EXPOSURE`, `SEC-DEPS`, `BUG-STATIC`, "
        "`INFRA-CI-SECURITY`"
    ) in text
    assert (
        "`gitleaks` (`SEC-SECRETS`): `ran` — container, version `8.30.1`, 1 hit(s), "
        "repository-suppressed: 1 by inline markers, ignored repository config: `.gitleaks.toml`"
    ) in text
    assert "`ruff` (`BUG-STATIC`): `not available` — not available: no container runtime and ruff is not on PATH" in text
    assert (
        "`zizmor` (`INFRA-CI-SECURITY`): `not applicable` — the snapshot has no "
        ".github/workflows/*.yml or *.yaml"
    ) in text
    assert "`actionlint` (`INFRA-CI-SECURITY`): `not run` — no record for this run" in text
    assert "`osv-scanner` (`SEC-DEPS`): `not run` — no record for this run" in text
    assert "`semgrep` (`SEC-INJECTION, SEC-EXPOSURE`): `not run` — no record for this run" in text
    assert "**Tool Findings:**" not in text
    assert "**Repository-Suppressed Hits:** 1" in text
    assert "`src/app.py:9` `generic-api-key`" in text


def test_the_scope_section_lists_at_most_twenty_suppressed_hits(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = _db(tmp_path, repo)
    _run_row(db)
    _record(db, "RUN-1", [
        ToolResult(
            tool="gitleaks", check_id="SEC-SECRETS", status="RAN", mode="path", version="8.30.1",
            suppressed=[{"file": "src/app.py", "line": number, "rule": "generic-api-key"}
                        for number in range(1, 26)],
        ),
    ])

    text = "\n".join(_scope_section({"run_id": "RUN-1", "profile": "standard", "profile_hash": "abc"},
                                    db_path=db))

    assert "**Repository-Suppressed Hits:** 25" in text
    assert "`src/app.py:20` `generic-api-key`" in text
    assert "`src/app.py:21` `generic-api-key`" not in text


# --- migration 18 -----------------------------------------------------------------------------------------------


def test_migration_18_adds_tool_runs_and_the_tool_evidence_column_to_a_version_17_database(
    tmp_path: Path,
) -> None:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("DROP TABLE tool_runs")
        conn.execute("ALTER TABLE findings DROP COLUMN tool_evidence_json")
        conn.execute("PRAGMA user_version = 17")
        conn.commit()
    assert schema_version(db) == 17

    out = initialize(db, backup=False)

    # Migration 19 (the data-only flip of the tool findings), migration 20 (the advisory path), migration 21 (the E3
    # repro) and migration 22 (the approved repository rubric file) run on the same upgrade.
    # Every later migration runs too.
    assert [migration["version"] for migration in out["applied"]] == list(range(18, SCHEMA_VERSION + 1))
    with connect(db) as conn:
        tables = {row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(findings)")}
        tool_columns = {row["name"] for row in conn.execute("PRAGMA table_info(tool_runs)")}
    assert "tool_runs" in tables
    assert "tool_evidence_json" in columns
    assert {
        "run_id", "tool", "check_id", "status", "mode", "version", "image", "config_hash",
        "duration_seconds", "hits_json", "suppressed_json", "ignored_configs_json", "reason", "created_at",
    } <= tool_columns
    assert schema_version(db) == SCHEMA_VERSION  # every later migration runs on the same upgrade


# --- profiles ---------------------------------------------------------------------------------------------------


def test_standard_runs_gitleaks_ruff_and_the_workflow_tools_when_applicable(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={
        "gitleaks": GITLEAKS_JSON, "ruff": RUFF_JSON, "zizmor": ZIZMOR_JSON, "actionlint": ACTIONLINT_JSONL,
    })
    repo = _repo(tmp_path, {"src/app.py": APP_PY, ".github/workflows/ci.yml": WORKFLOW})

    results = run_profile_tools(repo, resolve_profile("standard"), project_key=PROJECT_KEY)

    # osv-scanner is listed too: the snapshot has no lockfile, so it is recorded as not applicable.
    assert [result.tool for result in results] == [
        "gitleaks", "ruff", "zizmor", "actionlint", "osv-scanner", "semgrep",
    ]
    assert [result.status for result in results] == [
        "RAN", "RAN", "RAN", "RAN", "NOT_APPLICABLE", "RAN",
    ]


def test_a_profile_without_a_tools_check_does_not_run_it(
    use_tools: Any, no_binaries: None, tmp_path: Path
) -> None:
    use_tools(outputs={
        "gitleaks": GITLEAKS_JSON, "ruff": RUFF_JSON, "zizmor": ZIZMOR_JSON, "actionlint": ACTIONLINT_JSONL,
    })
    repo = _repo(tmp_path, {"src/app.py": APP_PY, ".github/workflows/ci.yml": WORKFLOW})

    results = run_profile_tools(repo, resolve_profile("security-deep"), project_key=PROJECT_KEY)

    # security-deep has no BUG-STATIC in its tool_checks, so ruff does not run.
    assert [result.tool for result in results] == [
        "gitleaks", "zizmor", "actionlint", "osv-scanner", "semgrep",
    ]


def test_a_profile_without_any_tool_check_runs_nothing(use_tools: Any, no_binaries: None, tmp_path: Path) -> None:
    use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    resolved = resolve_profile("standard")
    resolved["tool_checks"] = []

    assert run_profile_tools(repo, resolved, project_key=PROJECT_KEY) == []


# --- the mask ---------------------------------------------------------------------------------------------------


def test_a_short_secret_is_masked_completely() -> None:
    assert mask_secret("abcd") == "…"
    assert mask_secret("abcde") == "ab…de"
    assert mask_secret("") == "…"


def test_zizmor_does_not_honour_the_repositorys_ignore_comments() -> None:
    """--no-ignores (verified live on 1.33.1): inline `zizmor: ignore` hits are reported and counted as suppressed."""
    args = tool_runner.tool_arguments(_TOOLS["zizmor"], source_dir="/src", config_dir_path="/cfg", repo_path=Path("."))
    assert "--no-ignores" in args and "--no-config" in args and "--offline" in args
