"""ADR 0012 §5: the project's tests run in a container when Docker is reachable.

Every docker/wsl call goes through ``ci_check.RUN``, which these tests replace with ``FakeDocker``: no Docker is
ever started, and no test needs a daemon. ``conftest`` sets ``AGI_MAESTRO_SKIP_DOCKER=1`` for the whole suite, so a
test that does not inject a fake cannot reach a real CLI either; ``use_docker`` clears the guard for its own scope.
The process runner is exercised for real (a short ``python -c``), because that is the fallback the tests assert.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import ci_check, executor, osplatform
from agi_maestro.db import connect, initialize
from agi_maestro.project_settings import get_settings, is_image_reference, set_settings


def _completed(cmd: list[str], returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=cmd, returncode=returncode, stdout=stdout, stderr=stderr)


_WSL_MOUNT_PATH = re.compile(r"^/mnt/([a-z])(?:/(.*))?$")


def _host_path(text: str) -> Path:
    """The host path behind a path the WSL docker CLI was given (``/mnt/c/x`` -> ``C:\\x``).

    The fake stands in for a CLI that runs inside the distribution, where ``/mnt/c/x`` is the host's ``C:\\x``; the
    host Python that reads the build context needs the host form.
    """
    match = _WSL_MOUNT_PATH.match(text)
    if match is None:
        return Path(text)
    rest = (match.group(2) or "").replace("/", "\\")
    return Path(f"{match.group(1).upper()}:\\{rest}" if rest else f"{match.group(1).upper()}:\\")


class FakeDocker:
    """A stand-in for the docker/wsl CLI: records every call and answers from the configured state."""

    def __init__(
        self,
        *,
        host_version: str | None = "27.0.0",
        wsl_version: str | None = None,
        images: tuple[str, ...] = (),
        build_returncode: int = 0,
        build_output: str = "",
        run_returncode: int = 0,
        run_output: str = "1 passed",
        run_timeout: bool = False,
    ) -> None:
        self.host_version = host_version
        self.wsl_version = wsl_version
        self.images = set(images)
        self.build_returncode = build_returncode
        self.build_output = build_output
        self.run_returncode = run_returncode
        self.run_output = run_output
        self.run_timeout = run_timeout
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []
        self.dockerfiles: list[str] = []
        self.contexts: list[list[str]] = []
        self.context_texts: list[dict[str, str]] = []

    def calls_starting(self, *prefix: str) -> list[list[str]]:
        return [call for call in self.calls if call[: len(prefix)] == list(prefix)]

    def __call__(self, cmd: list[str], *, timeout: float = 60) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        self.timeouts.append(timeout)
        if cmd[:3] == ["wsl.exe", "-e", "docker"]:
            rest, version = cmd[3:], self.wsl_version
        else:
            rest, version = cmd[1:], self.host_version
        if rest[:1] == ["version"]:
            if version is None:
                return _completed(cmd, returncode=1, stderr="docker: command not found")
            return _completed(cmd, stdout=version + "\n")
        if rest[:2] == ["image", "inspect"]:
            return _completed(cmd, returncode=0 if rest[-1] in self.images else 1)
        if rest[:1] == ["build"]:
            context = _host_path(rest[-1])
            self.dockerfiles.append(_host_path(rest[rest.index("--file") + 1]).read_text(encoding="utf-8"))
            self.contexts.append(sorted(p.name for p in context.iterdir()))
            self.context_texts.append({p.name: p.read_text(encoding="utf-8", errors="replace")
                                       for p in context.iterdir() if p.is_file()})
            if self.build_returncode == 0:
                self.images.add(rest[rest.index("--tag") + 1])
            return _completed(cmd, returncode=self.build_returncode, stdout=self.build_output,
                              stderr=self.build_output if self.build_returncode else "")
        if rest[:1] == ["run"]:
            if self.run_timeout:
                raise subprocess.TimeoutExpired(cmd, timeout, output=b"partial output")
            return _completed(cmd, returncode=self.run_returncode, stdout=self.run_output)
        if rest[:1] == ["kill"]:
            return _completed(cmd)
        return _completed(cmd, returncode=1, stderr=f"unexpected call: {cmd}")


@pytest.fixture()
def use_docker(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Install a fake CLI and forget any cached detection, so the runner probes lazily with this fake and the cached
    runtime of an earlier test never leaks in.

    ``conftest`` sets ``AGI_MAESTRO_SKIP_DOCKER=1`` for the whole suite; it is cleared for this test only, and the
    fake CLI is the only thing that can answer, so no real Docker is ever reached.
    """
    monkeypatch.delenv(ci_check.SKIP_DOCKER_ENV, raising=False)

    def install(**kwargs: Any) -> FakeDocker:
        fake = FakeDocker(**kwargs)
        monkeypatch.setattr(ci_check, "RUN", fake)
        # No probe here: Docker is detected only when a container run is about to happen, so a test that runs the
        # tests as the user (or has nothing to run) never calls the CLI at all.
        ci_check.reset_docker_runtime()
        return fake

    yield install
    ci_check.reset_docker_runtime()  # the next test probes with its own runner, not this fake's answer


def _project(tmp_path: Path, files: dict[str, str], name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    for filename, text in files.items():
        (repo / filename).parent.mkdir(parents=True, exist_ok=True)
        (repo / filename).write_text(text, encoding="utf-8")
    return repo


# --- detection ---------------------------------------------------------------------------------------------------


def test_detection_prefers_the_host_cli(use_docker: Any) -> None:
    fake = use_docker(host_version="27.0.0", wsl_version="26.0.0")
    runtime = ci_check.docker_runtime()
    assert runtime is not None
    assert runtime.command == ["docker"] and runtime.translate_paths is False
    assert runtime.server_version == "27.0.0"
    assert fake.calls == [["docker", "version", "--format", "{{.Server.Version}}"]]
    assert fake.timeouts == [ci_check.DOCKER_PROBE_TIMEOUT_SECONDS]


def test_detection_falls_back_to_wsl_on_windows(use_docker: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    fake = use_docker(host_version=None, wsl_version="27.1.1")
    runtime = ci_check.docker_runtime()
    assert runtime is not None
    assert runtime.command == ["wsl.exe", "-e", "docker"] and runtime.translate_paths is True
    assert runtime.server_version == "27.1.1"
    assert fake.calls[0][:1] == ["docker"] and fake.calls[1][:3] == ["wsl.exe", "-e", "docker"]


def test_no_docker_anywhere_is_none(use_docker: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    fake = use_docker(host_version=None, wsl_version=None)
    assert ci_check.docker_runtime() is None
    assert len(fake.calls) == 2  # the host, then WSL




def test_the_skip_guard_answers_none_without_calling_a_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    """AGI_MAESTRO_SKIP_DOCKER=1 removes the container runner: no probe, no CLI call at all."""
    fake = FakeDocker()
    monkeypatch.setattr(ci_check, "RUN", fake)
    monkeypatch.setenv(ci_check.SKIP_DOCKER_ENV, "1")
    ci_check.reset_docker_runtime()
    try:
        assert ci_check.docker_runtime() is None
        assert ci_check.docker_runtime(refresh=True) is None
    finally:
        ci_check.reset_docker_runtime()
    assert fake.calls == []


def test_the_skip_guard_keeps_auto_isolation_in_process(tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    """The un-faked ``isolation="auto"`` call of the suite must not start a container on a machine with Docker."""
    fake = FakeDocker()
    monkeypatch.setattr(ci_check, "RUN", fake)
    monkeypatch.setenv(ci_check.SKIP_DOCKER_ENV, "1")
    ci_check.reset_docker_runtime()
    try:
        result = ci_check.run_project_tests(tmp_path, [sys.executable, "-c", "print('ok')"], source="configured",
                                            project_key="svc1")
    finally:
        ci_check.reset_docker_runtime()
    assert result["status"] == "PASSED" and result["isolation"] == "process"
    assert result["isolation_note"] == "Docker is not reachable"
    assert fake.calls == []


def test_the_skip_guard_does_not_poison_the_cached_detection(monkeypatch: pytest.MonkeyPatch) -> None:
    """A test that clears the guard still probes: the guard's None is never cached."""
    fake = FakeDocker(host_version="27.0.0")
    monkeypatch.setattr(ci_check, "RUN", fake)
    monkeypatch.setenv(ci_check.SKIP_DOCKER_ENV, "1")
    ci_check.reset_docker_runtime()
    try:
        assert ci_check.docker_runtime() is None
        monkeypatch.delenv(ci_check.SKIP_DOCKER_ENV)
        assert ci_check.docker_runtime() is not None
    finally:
        ci_check.reset_docker_runtime()
    assert len(fake.calls) == 1  # only the probe after the guard was cleared


def test_the_suite_sets_the_skip_guard() -> None:
    """conftest sets it for every test; a test that needs the container runner clears it and injects a fake CLI."""
    assert os.environ.get(ci_check.SKIP_DOCKER_ENV) == "1"


def test_wsl_path_translation() -> None:
    assert osplatform.wsl_path(Path(r"C:\Users\me\work")) == "/mnt/c/Users/me/work"
    assert osplatform.wsl_path(r"D:/a/b") == "/mnt/d/a/b"
    assert osplatform.wsl_path("C:\\") == "/mnt/c"
    assert osplatform.wsl_path("/home/me/x") == "/home/me/x"  # already POSIX
    assert osplatform.wsl_path(r"\\server\share\x") == r"\\server\share\x"  # not a drive path


def test_a_runtime_translates_paths_only_when_it_must() -> None:
    wsl = ci_check.DockerRuntime(command=["wsl.exe", "-e", "docker"], translate_paths=True)
    host = ci_check.DockerRuntime(command=["docker"])
    assert wsl.path(Path(r"C:\w\tree")) == "/mnt/c/w/tree"
    assert host.path(Path(r"C:\w\tree")) == r"C:\w\tree"


# --- image choice ------------------------------------------------------------------------------------------------


def test_python_image_version_from_the_python_version_file(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n", ".python-version": "3.11.9\n"})
    assert ci_check.base_test_image(repo, ["python", "-m", "pytest"]) == "python:3.11-slim"


def test_python_image_version_from_requires_python(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"pyproject.toml": '[project]\nname = "x"\nrequires-python = ">=3.10"\n'})
    assert ci_check.base_test_image(repo, ["python", "-m", "pytest"]) == "python:3.10-slim"


def test_python_image_version_defaults_to_3_12(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n"})
    assert ci_check.base_test_image(repo, ["python", "-m", "pytest"]) == "python:3.12-slim"


def test_node_image_version_from_nvmrc(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"package.json": '{"scripts": {"test": "jest"}}', ".nvmrc": "v20.11.0\n"})
    assert ci_check.base_test_image(repo, ["npm", "test"]) == "node:20-slim"


def test_node_image_version_from_engines(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"package.json": '{"engines": {"node": ">=18.17"}}'})
    assert ci_check.base_test_image(repo, ["npm", "test"]) == "node:18-slim"


def test_node_image_version_defaults_to_22(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"package.json": '{"scripts": {"test": "jest"}}'})
    assert ci_check.base_test_image(repo, ["npm", "test"]) == "node:22-slim"


def test_the_project_image_wins_over_the_language_default(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n", ".python-version": "3.11\n"})
    assert ci_check.base_test_image(repo, ["python", "-m", "pytest"],
                                    test_image="ghcr.io/acme/app:1.2") == "ghcr.io/acme/app:1.2"


def test_no_image_for_a_command_without_a_known_ecosystem(tmp_path: Path) -> None:
    repo = _project(tmp_path, {})
    assert ci_check.base_test_image(repo, ["make", "test"]) is None


# --- the cached dependency image ---------------------------------------------------------------------------------


def test_the_dependency_tag_is_stable_and_follows_the_files(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n"})
    assert ci_check.dependency_files(repo, "python") == ["requirements.txt"]
    contents = [("requirements.txt", (repo / "requirements.txt").read_bytes())]
    first = ci_check.image_tag("svc1", "python:3.12-slim", contents)
    assert first == ci_check.image_tag("svc1", "python:3.12-slim", contents)
    assert first.startswith("agimaestro-test/svc1:") and len(first.rsplit(":", 1)[1]) == 16
    (repo / "requirements.txt").write_text("requests\nflask\n", encoding="utf-8")
    changed = ci_check.image_tag("svc1", "python:3.12-slim",
                                 [("requirements.txt", (repo / "requirements.txt").read_bytes())])
    assert changed != first
    assert ci_check.image_tag("svc1", "python:3.11-slim", contents) != first  # the base image is part of the tag


def test_the_dependency_files_are_the_ones_the_image_is_built_from(tmp_path: Path) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n", "requirements-dev.txt": "pytest\n",
                               "pyproject.toml": '[project]\nname = "x"\n', "poetry.lock": "",
                               "app.py": "print('x')\n"})
    assert ci_check.dependency_files(repo, "python") == ["poetry.lock", "pyproject.toml", "requirements-dev.txt",
                                                         "requirements.txt"]
    node = _project(tmp_path, {"package.json": "{}", "package-lock.json": "{}", "yarn.lock": "", "src.js": ""},
                    name="node")
    assert ci_check.dependency_files(node, "node") == ["package-lock.json", "package.json", "yarn.lock"]


def test_a_missing_tag_is_built_from_only_the_dependency_files(tmp_path: Path, use_docker: Any) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n", "app.py": "print('x')\n"})
    fake = use_docker()
    result = ci_check.run_project_tests(repo, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    assert result["isolation"] == "container"
    build = fake.calls_starting("docker", "build")[0]
    assert build[1:3] == ["build", "--tag"]
    assert build[3].startswith("agimaestro-test/svc1:")
    assert fake.contexts == [["Dockerfile", "requirements.txt"]]  # nothing else is in the build context
    dockerfile = fake.dockerfiles[0]
    assert dockerfile.splitlines()[0] == "FROM python:3.12-slim"
    assert "COPY requirements.txt ./" in dockerfile
    assert "RUN pip install --no-cache-dir -r requirements.txt" in dockerfile
    assert "app.py" not in dockerfile


def test_the_build_installs_pytest_when_the_project_does_not(tmp_path: Path, use_docker: Any) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n"})
    fake = use_docker()
    ci_check.run_project_tests(repo, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    assert "RUN pip install --no-cache-dir pytest" in fake.dockerfiles[0]
    first = fake.dockerfiles[0]
    fake = use_docker()
    ci_check.run_project_tests(repo, ["python", "-m", "compileall", "-q", "."], source="detected",
                               project_key="svc1")
    # the image is a function of the base image and the dependency files, never of the test command
    assert fake.dockerfiles[0] == first
    listed = _project(tmp_path, {"requirements.txt": "requests\npytest==8.3.0\n"}, name="listed")
    fake = use_docker()
    ci_check.run_project_tests(listed, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    assert "RUN pip install --no-cache-dir pytest" not in fake.dockerfiles[0]


def test_node_dependencies_are_visible_to_the_tests(tmp_path: Path, use_docker: Any) -> None:
    """The dependencies are installed under /deps but the tests run in /work: the image itself points NODE_PATH and
    PATH at them, and the host's own values never reach the container."""
    repo = _project(tmp_path, {"package.json": '{"scripts": {"test": "jest"}}', "package-lock.json": "{}"},
                    name="node")
    fake = use_docker()
    ci_check.run_project_tests(repo, ["npm", "test"], source="detected", project_key="svc1")
    dockerfile = fake.dockerfiles[0]
    assert "ENV NODE_PATH=/deps/node_modules" in dockerfile
    assert "ENV PATH=/deps/node_modules/.bin:$PATH" in dockerfile
    run = fake.calls_starting("docker", "run")[0]
    assert not any("NODE_PATH" in arg for arg in run)  # never from the host environment
    env = ci_check.container_test_environment({"NODE_PATH": "/host/node_modules", "PATH": "/host/bin"})
    assert "NODE_PATH" not in env and "PATH" not in env


# --- the toolchain caches of the image (ADR 0012 §5) ---------------------------------------------------------------

_SLN = (
    "Microsoft Visual Studio Solution File, Format Version 12.00\n"
    'Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "App", "src\\App\\App.csproj", '
    '"{11111111-1111-1111-1111-111111111111}"\n'
    "EndProject\n"
    'Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "App.Tests", "tests\\App.Tests\\App.Tests.csproj", '
    '"{22222222-2222-2222-2222-222222222222}"\n'
    "EndProject\n"
    'Project("{2150E333-8FDC-42A3-9474-1A3956D46DE8}") = "Solution Items", "Solution Items", '
    '"{33333333-3333-3333-3333-333333333333}"\n'
    "EndProject\n"
)


def test_a_dotnet_solution_brings_the_projects_it_names_into_the_image(tmp_path: Path, use_docker: Any) -> None:
    """``dotnet restore Solution.sln`` opens the projects the solution names: without them the build could not run."""
    repo = _project(tmp_path, {
        "App.sln": _SLN,
        "src/App/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"></Project>\n',
        "tests/App.Tests/App.Tests.csproj": '<Project Sdk="Microsoft.NET.Sdk"></Project>\n',
        "Directory.Packages.props": "<Project></Project>\n",
    })

    assert ci_check.dependency_files(repo, "dotnet") == [
        "App.sln", "Directory.Packages.props", "src/App/App.csproj", "tests/App.Tests/App.Tests.csproj",
    ]  # the solution folder is not a project

    fake = use_docker()
    result = ci_check.run_project_tests(repo, ["dotnet", "test"], source="detected", project_key="svc1")

    assert result["isolation"] == "container"
    dockerfile = fake.dockerfiles[0]
    assert 'COPY ["src/App/App.csproj", "src/App/App.csproj"]' in dockerfile
    assert 'COPY ["tests/App.Tests/App.Tests.csproj", "tests/App.Tests/App.Tests.csproj"]' in dockerfile
    assert "RUN dotnet restore App.sln" in dockerfile
    # the build context holds them at the paths the Dockerfile copies from
    assert {"src", "tests"} <= set(fake.contexts[0])


def test_a_solution_in_a_folder_names_its_projects_relative_to_itself(tmp_path: Path) -> None:
    """A ``.sln`` inside ``src/`` names ``App\\App.csproj``, which is ``src/App/App.csproj`` in the build context."""
    repo = _project(tmp_path, {
        "src/App.sln": (
            'Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "App", "App\\App.csproj", '
            '"{11111111-1111-1111-1111-111111111111}"\nEndProject\n'
        ),
        "src/App/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"></Project>\n',
    })
    assert ci_check._dotnet_manifest(repo) == "src/App.sln"
    assert ci_check.dependency_files(repo, "dotnet") == ["src/App.sln", "src/App/App.csproj"]


@pytest.mark.parametrize(("name", "files", "command", "expected"), [
    ("rust", {"Cargo.toml": "[package]\nname = \"app\"\n"}, ["cargo", "test"],
     "ENV CARGO_HOME=/opt/agm-cache/cargo"),
    ("dotnet", {"App.csproj": '<Project Sdk="Microsoft.NET.Sdk"></Project>\n'}, ["dotnet", "test"],
     "ENV NUGET_PACKAGES=/opt/agm-cache/nuget"),
    ("maven", {"pom.xml": "<project></project>\n"}, ["mvn", "test"],
     "ENV MAVEN_OPTS=-Dmaven.repo.local=/opt/agm-cache/maven"),
    ("gradle", {"build.gradle": "plugins { id 'java' }\n"}, ["gradle", "test"],
     "ENV GRADLE_USER_HOME=/opt/agm-cache/gradle"),
])
def test_the_image_prefetches_its_cache_where_every_user_can_read_it(
    tmp_path: Path, use_docker: Any, name: str, files: dict[str, str], command: list[str], expected: str
) -> None:
    """The prefetch ran as root: a cache under /root is invisible to the user the tests run as, on a read-only root."""
    repo = _project(tmp_path, files, name=name)
    fake = use_docker()

    ci_check.run_project_tests(repo, command, source="detected", project_key=name)

    dockerfile = fake.dockerfiles[0]
    assert expected in dockerfile
    assert "RUN chmod -R a+rX /opt/agm-cache" in dockerfile
    assert f'ENTRYPOINT ["{ci_check.CONTAINER_ENTRYPOINT}"]' in dockerfile
    script = fake.context_texts[0][ci_check.CONTAINER_ENTRYPOINT_FILE]
    assert "cp -R" in script  # the caches a tool must write beside are copied into the /tmp tmpfs first
    assert "exec \"$@\"" in script


@pytest.mark.parametrize(("name", "files", "command", "expected"), [
    ("rust", {"Cargo.toml": "[package]\nname = \"app\"\n"}, ["cargo", "test"], "CARGO_HOME=/tmp/agm-cache/cargo"),
    ("dotnet", {"App.csproj": '<Project Sdk="Microsoft.NET.Sdk"></Project>\n'}, ["dotnet", "test"],
     "NUGET_PACKAGES=/opt/agm-cache/nuget"),
    ("maven", {"pom.xml": "<project></project>\n"}, ["mvn", "test"],
     "MAVEN_OPTS=-Dmaven.repo.local=/opt/agm-cache/maven"),
    ("gradle", {"build.gradle": "plugins { id 'java' }\n"}, ["gradle", "test"],
     "GRADLE_USER_HOME=/tmp/agm-cache/gradle"),
])
def test_the_run_names_the_caches_through_each_tools_own_variable(
    tmp_path: Path, use_docker: Any, monkeypatch: pytest.MonkeyPatch, name: str, files: dict[str, str],
    command: list[str], expected: str,
) -> None:
    """``HOME=/tmp`` at test time: without these the tools looked in empty caches the run never filled."""
    monkeypatch.delenv(expected.split("=")[0], raising=False)  # nothing of the developer's own toolchain leaks in
    repo = _project(tmp_path, files, name=name)
    fake = use_docker()

    ci_check.run_project_tests(repo, command, source="detected", project_key=name)

    run = fake.calls_starting("docker", "run")[0]
    environment = [run[index + 1] for index, argument in enumerate(run) if argument == "-e"]
    assert expected in environment


def test_a_projects_own_image_keeps_its_own_cache_paths(tmp_path: Path, use_docker: Any) -> None:
    """Only an image built here has ``/opt/agm-cache``: a project's own image is used exactly as its author built it."""
    repo = _project(tmp_path, {"Cargo.toml": "[package]\nname = \"app\"\n"})
    fake = use_docker()

    ci_check.run_project_tests(repo, ["cargo", "test"], source="detected", project_key="svc1",
                               test_image="ghcr.io/acme/rust:1.0")

    assert fake.calls_starting("docker", "build") == []
    run = fake.calls_starting("docker", "run")[0]
    assert not any("CARGO_HOME" in argument for argument in run)


def test_python_dependencies_need_no_path_setting(tmp_path: Path, use_docker: Any) -> None:
    """pip installs into the image's own site-packages, which the image's interpreter already searches: the generated
    Dockerfile sets no PYTHONPATH, and the container environment drops the host's."""
    repo = _project(tmp_path, {"requirements.txt": "requests\n"})
    fake = use_docker()
    ci_check.run_project_tests(repo, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    dockerfile = fake.dockerfiles[0]
    assert "ENV" not in dockerfile  # nothing has to be pointed anywhere
    assert "PYTHONPATH" not in dockerfile and "NODE_PATH" not in dockerfile
    install = next(line for line in dockerfile.splitlines() if line.startswith("RUN pip install"))
    assert "--target" not in install and "--prefix" not in install and "--user" not in install
    env = ci_check.container_test_environment({"PYTHONPATH": "/host/src", "PYTHONHOME": "/host/py"})
    assert "PYTHONPATH" not in env and "PYTHONHOME" not in env


def test_a_pyproject_project_installs_its_declared_dependencies(tmp_path: Path, use_docker: Any) -> None:
    """``pip install .`` would need sources the build context does not hold: the declared dependencies are written to
    a generated requirements file instead."""
    repo = _project(tmp_path, {"pyproject.toml": (
        '[project]\nname = "x"\nversion = "1.0"\ndependencies = ["requests>=2", "click"]\n'
        '[project.optional-dependencies]\ntest = ["pytest==8.3.0"]\ndev = ["ruff"]\ndocs = ["sphinx"]\n')})
    fake = use_docker()
    ci_check.run_project_tests(repo, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    dockerfile = fake.dockerfiles[0]
    assert "RUN pip install --no-cache-dir -r requirements.agimaestro.txt" in dockerfile
    assert "pip install --no-cache-dir ." not in dockerfile
    assert fake.contexts == [["Dockerfile", "pyproject.toml", "requirements.agimaestro.txt"]]
    generated = fake.context_texts[0]["requirements.agimaestro.txt"].split()
    assert generated == ["requests>=2", "click", "pytest==8.3.0", "ruff"]  # docs is not a test extra
    assert "RUN pip install --no-cache-dir pytest" not in dockerfile  # the test extra already lists it


def test_the_generated_requirements_are_part_of_the_image_tag(tmp_path: Path, use_docker: Any) -> None:
    repo = _project(tmp_path, {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["requests"]\n'})
    fake = use_docker()
    ci_check.run_project_tests(repo, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    first = fake.calls_starting("docker", "build")[0][3]
    (repo / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = ["requests", "flask"]\n',
                                         encoding="utf-8")
    fake = use_docker()
    ci_check.run_project_tests(repo, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    assert fake.calls_starting("docker", "build")[0][3] != first


@pytest.mark.parametrize("pyproject, reason", [
    ('[tool.poetry]\nname = "x"\nversion = "1.0"\n[tool.poetry.dependencies]\nrequests = "*"\n',
     "no [project] table"),
    ('[project]\nname = "x"\ndynamic = ["dependencies"]\n', "declares [project].dependencies as dynamic"),
])
def test_a_pyproject_without_readable_dependencies_falls_back(tmp_path: Path, use_docker: Any, pyproject: str,
                                                              reason: str) -> None:
    """Poetry/PDM layouts and dynamic dependencies are not guessed at: the process runner runs the tests and says
    why."""
    repo = _project(tmp_path, {"pyproject.toml": pyproject})
    fake = use_docker()
    result = ci_check.run_project_tests(repo, [sys.executable, "-c", "print('ok')"], source="detected",
                                        project_key="svc1")
    assert result["status"] == "PASSED" and result["isolation"] == "process"
    assert reason in result["isolation_note"]
    assert fake.calls_starting("docker", "build") == [] and fake.calls_starting("docker", "run") == []


def test_the_build_is_skipped_when_the_tag_exists(tmp_path: Path, use_docker: Any) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n"})
    contents = [("requirements.txt", (repo / "requirements.txt").read_bytes())]
    tag = ci_check.image_tag("svc1", "python:3.12-slim", contents)
    fake = use_docker(images=(tag,))
    result = ci_check.run_project_tests(repo, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    assert result["isolation"] == "container" and result["image"] == tag
    assert fake.calls_starting("docker", "build") == []
    assert fake.calls_starting("docker", "image", "inspect") == [
        ["docker", "image", "inspect", "--format", "{{.Id}}", tag]
    ]


def test_the_project_image_is_used_without_a_build(tmp_path: Path, use_docker: Any) -> None:
    repo = _project(tmp_path, {"requirements.txt": "requests\n"})
    fake = use_docker()
    result = ci_check.run_project_tests(repo, ["python", "-m", "pytest"], source="detected", project_key="svc1",
                                        test_image="ghcr.io/acme/app:1.2")
    assert result["image"] == "ghcr.io/acme/app:1.2"
    assert fake.calls_starting("docker", "build") == []
    assert "ghcr.io/acme/app:1.2" in fake.calls_starting("docker", "run")[0]


# --- the run -----------------------------------------------------------------------------------------------------


def test_the_container_run_has_the_isolation_flags_and_mounts_only_the_worktree(tmp_path: Path,
                                                                               use_docker: Any) -> None:
    worktree = _project(tmp_path, {"requirements.txt": "requests\n"}, name="wt")
    fake = use_docker()
    result = ci_check.run_project_tests(worktree, ["python", "-m", "pytest", "-q"], source="detected",
                                        project_key="svc1", timeout_seconds=120)
    run = fake.calls_starting("docker", "run")[0]
    name = run[run.index("--name") + 1]
    assert name.startswith("agimaestro-test-")
    expected_prefix = [
        "docker", "run", "--rm", "--name", name, "--network", "none", "--user", "1000:1000",
        "--memory", "2g", "--cpus", "2", "--pids-limit", "512", "--read-only", "--tmpfs", "/tmp",
        "-v", f"{worktree}:/work", "-w", "/work",
    ]
    assert run[: len(expected_prefix)] == expected_prefix
    assert run.count("-v") == 1 and "--mount" not in run  # nothing but the worktree is mounted
    tail = run[len(expected_prefix):]
    env_pairs: list[str] = []
    while tail and tail[0] == "-e":
        env_pairs.append(tail[1])
        tail = tail[2:]
    assert tail[0].startswith("agimaestro-test/svc1:")
    assert tail[1:] == ["python", "-m", "pytest", "-q"]
    names = {pair.split("=", 1)[0] for pair in env_pairs}
    assert "PATH" not in names and "SYSTEMROOT" not in names and "USERPROFILE" not in names
    assert "PYTHONDONTWRITEBYTECODE=1" in env_pairs
    assert fake.timeouts[fake.calls.index(run)] == 120
    assert result["status"] == "PASSED" and result["isolation"] == "container"
    assert result["output_tail"] == "1 passed" and result["exit_code"] == 0


def test_a_host_interpreter_path_becomes_the_image_executable(tmp_path: Path, use_docker: Any) -> None:
    worktree = _project(tmp_path, {"requirements.txt": "requests\n"}, name="wt")
    venv_python = str(tmp_path / ".venv" / "Scripts" / "python.exe")
    fake = use_docker()
    ci_check.run_project_tests(worktree, [venv_python, "-m", "pytest"], source="detected", project_key="svc1")
    run = fake.calls_starting("docker", "run")[0]
    assert run[-3:] == ["python", "-m", "pytest"]


@pytest.mark.parametrize("executable, expected", [
    (".venv/Scripts/pytest.exe", "pytest"),
    ("venv/bin/pytest", "pytest"),
    (r"C:\repo\.venv\Scripts\python.exe", "python"),
    ("C:/repo/venv/Scripts/pytest.EXE", "pytest"),
    ("/usr/local/bin/pytest", "pytest"),
])
def test_a_host_path_executable_becomes_its_base_name(executable: str, expected: str) -> None:
    """The image has the tools installed; a virtualenv path exists only on the host."""
    assert ci_check.container_command([executable, "-q"], "python") == [expected, "-q"]


@pytest.mark.parametrize("executable", [
    r"C:\Python315\pythonw.exe",
    "C:/Python315/python3.15.exe",
    "/home/u/.venv/bin/python3.13",
    "pythonw",
    "python3",
])
def test_any_host_python_runs_as_the_images_python(executable: str) -> None:
    """The Engine runs under pythonw.exe on Windows: the container must never be asked for `pythonw` (exit 127)."""
    assert ci_check.container_command([executable, "-m", "pytest", "-q"], "python") == ["python", "-m", "pytest", "-q"]


@pytest.mark.parametrize("executable", [r"C:\\tools\\python-lint.exe", "pythonista", "/usr/bin/python-config"])
def test_a_tool_whose_name_only_starts_with_python_is_not_the_interpreter(executable: str) -> None:
    command = ci_check.container_command([executable, "-q"], None)
    assert command[0] != "python"


def test_a_python_path_with_no_language_still_runs_as_python() -> None:
    assert ci_check.container_command([r"C:\\Python315\\pythonw.exe", "-m", "pytest"], None)[0] == "python"


def test_the_detected_python_is_the_console_interpreter(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A project without a virtualenv is tested with the console interpreter, never the Engine's windowless one."""
    monkeypatch.setattr(ci_check.osplatform, "console_python", lambda: "C:/Python315/python.exe")
    assert ci_check._python_for(tmp_path) == "C:/Python315/python.exe"


def test_a_bare_executable_is_not_treated_as_a_path() -> None:
    assert ci_check.container_command(["pytest", "-q"], "python") == ["pytest", "-q"]
    assert ci_check.container_command(["make", "test"], None) == ["make", "test"]
    assert ci_check.container_command(["npm.cmd", "test"], "node") == ["npm", "test"]


def test_a_venv_pytest_path_runs_as_pytest_in_the_container(tmp_path: Path, use_docker: Any) -> None:
    worktree = _project(tmp_path, {"requirements.txt": "requests\n"}, name="wt")
    fake = use_docker()
    ci_check.run_project_tests(worktree, [str(tmp_path / ".venv" / "Scripts" / "pytest.exe"), "-q"],
                               source="detected", project_key="svc1")
    run = fake.calls_starting("docker", "run")[0]
    assert run[-2:] == ["pytest", "-q"]


def test_a_wsl_runtime_translates_the_mount_path(tmp_path: Path, use_docker: Any,
                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(osplatform, "IS_WINDOWS", True)
    worktree = _project(tmp_path, {"requirements.txt": "requests\n"}, name="wt")
    fake = use_docker(host_version=None, wsl_version="27.0.0")
    ci_check.run_project_tests(worktree, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    run = fake.calls_starting("wsl.exe", "-e", "docker", "run")[0]
    assert run[run.index("-v") + 1] == f"{osplatform.wsl_path(worktree)}:/work"


def test_a_timeout_kills_the_named_container(tmp_path: Path, use_docker: Any) -> None:
    worktree = _project(tmp_path, {"requirements.txt": "requests\n"}, name="wt")
    fake = use_docker(run_timeout=True)
    result = ci_check.run_project_tests(worktree, ["python", "-m", "pytest"], source="detected",
                                        project_key="svc1", timeout_seconds=5)
    assert result["status"] == "TIMEOUT" and result["isolation"] == "container"
    run = fake.calls_starting("docker", "run")[0]
    name = run[run.index("--name") + 1]
    assert fake.calls_starting("docker", "kill") == [["docker", "kill", name]]
    assert "partial output" in result["output_tail"]


def test_a_failing_test_run_is_reported_as_failed(tmp_path: Path, use_docker: Any) -> None:
    worktree = _project(tmp_path, {"requirements.txt": "requests\n"}, name="wt")
    use_docker(run_returncode=1, run_output="1 failed")
    result = ci_check.run_project_tests(worktree, ["python", "-m", "pytest"], source="detected", project_key="svc1")
    assert result["status"] == "FAILED" and result["exit_code"] == 1 and result["isolation"] == "container"


# --- the fallback ------------------------------------------------------------------------------------------------


def test_without_docker_the_process_runner_runs_and_says_so(tmp_path: Path, use_docker: Any) -> None:
    fake = use_docker(host_version=None, wsl_version=None)
    result = ci_check.run_project_tests(tmp_path, [sys.executable, "-c", "print('ok')"], source="configured",
                                        project_key="svc1")
    assert result["status"] == "PASSED" and result["isolation"] == "process"
    assert result["isolation_note"] == "Docker is not reachable"
    assert "ok" in result["output_tail"]
    assert fake.calls_starting("docker", "run") == []


def test_a_failed_prefetch_is_reported_with_the_end_of_the_build_output(tmp_path: Path, use_docker: Any) -> None:
    """The prefetch is the image's own step, not a test run: it says so, with the build's tail, and starts no container."""
    worktree = _project(tmp_path, {"requirements.txt": "requests\n"}, name="wt")
    fake = use_docker(build_returncode=1, build_output="ERROR: no matching distribution found for requests")
    result = ci_check.run_project_tests(worktree, [sys.executable, "-c", "print('ok')"], source="detected",
                                        project_key="svc1")
    assert result["status"] == "ERROR" and result["isolation"] == "container"
    assert "the dependency image build failed while prefetching the project's dependencies" in result["error"]
    assert "no matching distribution" in result["error"]
    assert fake.calls_starting("docker", "run") == []


def test_a_command_without_an_image_falls_back_with_the_reason(tmp_path: Path, use_docker: Any) -> None:
    use_docker()
    result = ci_check.run_project_tests(tmp_path, ["make", "test"], source="configured", project_key="svc1")
    assert result["isolation"] == "process"
    assert result["isolation_note"] == "no container image for this project's test command"


def test_test_isolation_process_never_calls_docker(tmp_path: Path, use_docker: Any) -> None:
    fake = use_docker()
    result = ci_check.run_project_tests(tmp_path, [sys.executable, "-c", "print('ok')"], source="configured",
                                        isolation="process", project_key="svc1")
    assert result["status"] == "PASSED" and result["isolation"] == "process"
    assert "isolation_note" not in result  # the user asked for the process runner; nothing fell back
    assert fake.calls == []


def test_no_test_command_is_not_configured(tmp_path: Path, use_docker: Any) -> None:
    fake = use_docker()
    result = ci_check.run_project_tests(tmp_path, None, source="not-detected", project_key="svc1")
    assert result["status"] == "NOT_CONFIGURED" and result["isolation"] == "process"
    assert fake.calls == []


# --- the project settings and the recorded result ----------------------------------------------------------------


def test_the_control_plane_passes_the_project_settings_to_the_runner(tmp_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    db = tmp_path / "db" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('svc1', 'Svc', '/repo/svc1', 'ag-1')")
        conn.execute("UPDATE projects SET test_isolation='process', test_image='python:3.12-slim' "
                     "WHERE project_key='svc1'")
        conn.commit()
        row = conn.execute("SELECT * FROM projects WHERE project_key='svc1'").fetchone()
    seen: dict[str, Any] = {}

    def fake_run(worktree: Path, command: list[str] | None, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"status": "PASSED", "source": kwargs["source"], "isolation": kwargs["isolation"]}

    monkeypatch.setattr(ci_check, "run_project_tests", fake_run)
    worktree = _project(tmp_path, {"requirements.txt": "requests\n"}, name="wt")
    result = executor._run_control_plane_tests(db, row, tmp_path, worktree, project_key="svc1", run_id="R1",
                                               exec_id="E1", jsonl_path=None)
    assert seen["isolation"] == "process" and seen["test_image"] == "python:3.12-slim"
    assert seen["project_key"] == "svc1"
    assert result["isolation"] == "process"
    with connect(db) as conn:
        details = json.loads(conn.execute(
            "SELECT details FROM audit_events WHERE event_type='EXECUTION_TESTS_PASSED'").fetchone()[0])
    assert details["isolation"] == "process"  # the recorded test result says how the tests ran


def test_the_new_project_settings_are_validated(tmp_path: Path) -> None:
    db = tmp_path / "db" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute("INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
                     "VALUES('svc1', 'Svc', '/repo/svc1', 'ag-1')")
        conn.commit()
        assert get_settings(conn, "svc1")["test_isolation"] == "auto"
        assert get_settings(conn, "svc1")["test_image"] is None
        assert set_settings(conn, "svc1", test_isolation="process")["test_isolation"] == "process"
        assert set_settings(conn, "svc1", test_image="python:3.12-slim")["test_image"] == "python:3.12-slim"
        assert set_settings(conn, "svc1", test_image="")["test_image"] is None
        with pytest.raises(ValueError, match="test_isolation"):
            set_settings(conn, "svc1", test_isolation="container")
        with pytest.raises(ValueError, match="test_image"):
            set_settings(conn, "svc1", test_image="Not An Image")
        conn.commit()


@pytest.mark.parametrize("value", ["python:3.12-slim", "node:22-slim", "ghcr.io/acme/app:1.2",
                                   "localhost:5000/app", "myimage", "app@sha256:" + "a" * 64])
def test_image_references_are_accepted(value: str) -> None:
    assert is_image_reference(value)


@pytest.mark.parametrize("value", ["", "Python:3.12", "python:", "-bad", "a b", "app:tag:extra", "Upper"])
def test_bad_image_references_are_rejected(value: str) -> None:
    assert not is_image_reference(value)


# --- the detection is cached for a short while, not for the life of the process (ADR 0012 §5) -------------------------

def test_the_detection_is_reused_inside_its_short_ttl(use_docker: Any) -> None:
    fake = use_docker(host_version="27.0.0")
    now = [0.0]

    assert ci_check.docker_runtime(clock=lambda: now[0]) is not None
    now[0] = ci_check.DOCKER_RUNTIME_TTL_SECONDS - 1
    assert ci_check.docker_runtime(clock=lambda: now[0]) is not None

    assert len(fake.calls) == 1  # the CLI was started once, not on every call


def test_a_started_docker_is_noticed_once_the_short_ttl_expired(
    use_docker: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process that probed before Docker Desktop was up used to report it as unreachable for ever."""
    monkeypatch.setattr(osplatform, "IS_WINDOWS", False)
    fake = use_docker(host_version=None)
    now = [0.0]
    assert ci_check.docker_runtime(clock=lambda: now[0]) is None

    now[0] = ci_check.DOCKER_RUNTIME_MISS_TTL_SECONDS + 1
    fake.host_version = "27.0.0"
    runtime = ci_check.docker_runtime(clock=lambda: now[0])

    assert runtime is not None and runtime.server_version == "27.0.0"
    assert len(fake.calls) == 2


def test_a_stopped_docker_is_noticed_after_the_positive_ttl(use_docker: Any) -> None:
    fake = use_docker(host_version="27.0.0")
    now = [0.0]
    assert ci_check.docker_runtime(clock=lambda: now[0]) is not None

    fake.host_version = None
    now[0] = ci_check.DOCKER_RUNTIME_TTL_SECONDS + 1

    assert ci_check.docker_runtime(clock=lambda: now[0]) is None


def test_the_negative_answer_expires_sooner_than_the_positive_one() -> None:
    """Docker Desktop usually comes up shortly after login: a missing answer is worth probing again soon."""
    assert ci_check.DOCKER_RUNTIME_MISS_TTL_SECONDS < ci_check.DOCKER_RUNTIME_TTL_SECONDS <= 300
# --- a Python src/ layout is importable in the container ---------------------------------------------------------------

def test_a_python_src_layout_puts_the_source_root_on_the_container_path(tmp_path: Path) -> None:
    """`python -m pytest` from /work cannot import a package under src/ unless /work/src is on PYTHONPATH."""
    repo = tmp_path / "src_layout"
    (repo / "src" / "pkg").mkdir(parents=True)
    (repo / "pyproject.toml").write_text("[project]\nname = \"pkg\"\n", encoding="utf-8")
    (repo / "src" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    runtime = ci_check.DockerRuntime(command=["docker"])

    run = ci_check.container_run_command(runtime, "python:3.12-slim", repo, ["python", "-m", "pytest"], "c1")

    assert f"PYTHONPATH={ci_check.CONTAINER_SOURCE_DIR}" in run
    assert ci_check.CONTAINER_SOURCE_DIR == "/work/src"

    flat = tmp_path / "flat_layout"
    flat.mkdir()
    (flat / "pyproject.toml").write_text("[project]\nname = \"flat\"\n", encoding="utf-8")
    run = ci_check.container_run_command(runtime, "python:3.12-slim", flat, ["python", "-m", "pytest"], "c2")
    assert not any(arg.startswith("PYTHONPATH=") for arg in run)

    # A Go worktree with a src/ directory is not a Python project: nothing is put on a Python path.
    go = tmp_path / "go_layout"
    (go / "src").mkdir(parents=True)
    run = ci_check.container_run_command(runtime, "golang:1.22-alpine", go, ["go", "test", "./..."], "c3")
    assert not any(arg.startswith("PYTHONPATH=") for arg in run)
