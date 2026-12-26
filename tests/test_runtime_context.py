"""ADR 0017 §1: the runtime context's declaration, the compose allowlist, the pins and the surfaces.

Hermetic: no Docker (the image inspection is injected, and the real ``docker image inspect`` call is replaced), temp
directories only, and no fixed "now" taken from the suite's own clock. Nothing here starts a container, creates a
network or reaches the network.
"""

from __future__ import annotations

import builtins
import hashlib
import http.client
import json
import os
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import ci_check, cli
from agi_maestro.cli_exit import NeedsHuman, Usage
from agi_maestro.db import SCHEMA_VERSION, connect, initialize, schema_version
from agi_maestro.engine import api
from agi_maestro.mcp_server import TOOL_DEFINITIONS, AuditorMCPDispatcher
from agi_maestro.runtime_context import (
    SANDBOX_SENTENCE,
    ComposeError,
    ContextError,
    DeclarationError,
    build_declaration,
    check_pins,
    context_document,
    declaration_lines,
    divide_caps,
    load_compose,
    load_context,
    parse_compose,
    remove_context,
    resolve_image_id,
    save_context,
)
from agi_maestro.runtime_context import compose as compose_module

IMAGE_ID = "sha256:" + "a" * 64
OTHER_ID = "sha256:" + "b" * 64

COMPOSE = """\
services:
  web:
    image: "python:3.12-slim"
    command: ["python", "app.py"]
    working_dir: /app
    environment:
      DEBUG: "false"
    ports:
      - "8080:80"
    volumes:
      - data:/data:ro
    depends_on:
      db:
        condition: service_healthy
  db:
    image: postgres:16
    environment:
      - POSTGRES_DB=app
    expose:
      - 5432
volumes:
  data: {}
"""

# The service keys ADR 0017 §1 refuses by name.
FORBIDDEN_SERVICE_KEYS = (
    "build",
    "user",
    "privileged",
    "cap_add",
    "devices",
    "security_opt",
    "network_mode",
    "pid",
    "ipc",
    "uts",
    "cgroup",
    "cgroup_parent",
    "userns_mode",
    "sysctls",
    "volumes_from",
    "include",
    "extends",
    "env_file",
    "secrets",
    "configs",
)


# --- helpers ---------------------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next file."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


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


def _project(db: Path, repo: Path, *, test_image: str | None = None, key: str = "svc") -> None:
    """Register one project."""
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id, enabled, test_image) "
            "VALUES(?, ?, ?, '', 1, ?)",
            (key, key.upper(), str(repo), test_image),
        )
        conn.commit()


def _docker(monkeypatch: pytest.MonkeyPatch, ids: dict[str, str] | None = None) -> tuple[list[list[str]], Any]:
    """Patch the Docker runtime and return the recorded argv list and an ``inspect`` seam."""
    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="27.0")
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: runtime)
    calls: list[list[str]] = []
    table = dict(ids or {})

    def inspect(argv: list[str]) -> str | None:
        calls.append(list(argv))
        return table.get(argv[-1])

    return calls, inspect


def _patch_inspection(monkeypatch: pytest.MonkeyPatch, ids: dict[str, str]) -> list[list[str]]:
    """Patch the Docker runtime and the real ``docker image inspect`` call the CLI reaches."""
    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="27.0")
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: runtime)
    calls: list[list[str]] = []
    table = dict(ids)

    def fake_run(argv: list[str]) -> str | None:
        calls.append(list(argv))
        return table.get(argv[-1])

    monkeypatch.setattr("agi_maestro.runtime_context.declaration._run_inspect", fake_run)
    return calls


def _patch_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db: Path, argv: list[str]) -> None:
    """Point the CLI at the throw-away database and data directory, and set its command line."""
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])


def _compose_declaration(monkeypatch: pytest.MonkeyPatch, repo: Path, *, service: str = "web") -> Any:
    """A compose declaration pinned to the fixture file."""
    _calls, inspect = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    return build_declaration(
        project_key="svc",
        mode="compose",
        compose_path="docker-compose.yml",
        compose_service=service,
        repo_root=repo,
        inspect=inspect,
    )


class _FakeDispatcher:
    """The API's dispatcher: the context endpoint reads the database itself, so nothing is asked of it."""

    jsonl_path = None

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None, **options: Any) -> dict[str, Any]:
        return {}


def _request(
    server: api.EngineApi, method: str, path: str, token: str, body: Any = None
) -> tuple[int, Any]:
    """One request with `http.client`, against the listener on its own port."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        payload = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Host": f"127.0.0.1:{server.port}", "Authorization": f"Bearer {token}"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        connection.request(method, path, body=payload, headers=headers)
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


def _completed(returncode: int, stdout: str = "", stderr: str = "") -> Any:
    """A ``subprocess.CompletedProcess`` stand-in for the ``docker image inspect`` seam."""
    return subprocess.CompletedProcess(
        args=["docker"], returncode=returncode, stdout=stdout, stderr=stderr
    )


class _ReparsePointOS:
    """The ``os`` module, with ``lstat`` reporting a reparse point for one path.

    That is what a Windows junction looks like on Python 3.11, where ``os.path.isjunction`` does not exist.
    """

    def __init__(self, target: Path) -> None:
        self._target = target

    def __getattr__(self, name: str) -> Any:
        return getattr(os, name)

    def lstat(self, path: Any) -> Any:
        info = os.lstat(path)
        if Path(path) == self._target:
            return types.SimpleNamespace(
                st_mode=info.st_mode, st_size=info.st_size, st_file_attributes=0x0400
            )
        return info


# --- the compose allowlist -------------------------------------------------------------------------------------------

def test_a_realistic_compose_file_parses_to_a_plan() -> None:
    plan = parse_compose(COMPOSE.encode("utf-8"), service="web")

    assert plan.service == "web"
    assert plan.port == 80
    assert [service.name for service in plan.services] == ["db", "web"]
    assert plan.volumes == ["data"]
    assert plan.sha256 == hashlib.sha256(COMPOSE.encode("utf-8")).hexdigest()
    web = plan.services[1]
    assert web.image == "python:3.12-slim"
    assert web.command == ["python", "app.py"]
    assert web.working_dir == "/app"
    assert web.environment == {"DEBUG": "false"}
    assert web.depends_on == {"db": "service_healthy"}
    assert [(mount.name, mount.target, mount.read_only) for mount in web.volumes] == [
        ("data", "/data", True)
    ]


def test_a_top_level_version_and_name_are_accepted_and_ignored() -> None:
    document = "version: '3.9'\nname: fixture\nservices:\n  web:\n    image: x\n    ports: [\"80\"]\n"

    plan = parse_compose(document.encode("utf-8"), service="web")

    assert plan.port == 80


def test_an_unknown_top_level_key_is_refused() -> None:
    with pytest.raises(ComposeError, match="top-level key"):
        parse_compose(b"networks: {}\nservices:\n  web:\n    image: x\n", service="web")


@pytest.mark.parametrize("key", FORBIDDEN_SERVICE_KEYS)
def test_each_forbidden_service_key_is_refused_and_named(key: str) -> None:
    document = f"services:\n  web:\n    image: x\n    {key}: y\n"

    with pytest.raises(ComposeError) as raised:
        parse_compose(document.encode("utf-8"), service="web")

    assert key in str(raised.value)
    assert 'service "web"' in str(raised.value)


@pytest.mark.parametrize("option", ["driver", "driver_opts", "external", "name"])
def test_a_top_level_volume_option_is_refused(option: str) -> None:
    document = f"services:\n  web:\n    image: x\nvolumes:\n  data:\n    {option}: y\n"

    with pytest.raises(ComposeError) as raised:
        parse_compose(document.encode("utf-8"), service="web")

    assert option in str(raised.value)
    assert "data" in str(raised.value)


@pytest.mark.parametrize(
    "mount",
    [
        "./data:/data",
        "/var/run/docker.sock:/var/run/docker.sock",
        "C:\\x:/x",
        "~/data:/data",
        "../data:/data",
    ],
)
def test_a_bind_mount_is_refused(mount: str) -> None:
    document = "services:\n  web:\n    image: x\n    volumes:\n      - " + json.dumps(mount) + "\n"

    with pytest.raises(ComposeError, match="bind mount"):
        parse_compose(document.encode("utf-8"), service="web")


def test_a_long_form_bind_mount_is_refused() -> None:
    document = (
        "services:\n  web:\n    image: x\n    volumes:\n"
        "      - type: bind\n        source: ./data\n        target: /data\n"
    )

    with pytest.raises(ComposeError, match="bind"):
        parse_compose(document.encode("utf-8"), service="web")


def test_an_anonymous_volume_is_refused() -> None:
    document = "services:\n  web:\n    image: x\n    volumes:\n      - /data\n"

    with pytest.raises(ComposeError, match="anonymous volume"):
        parse_compose(document.encode("utf-8"), service="web")


def test_an_undeclared_named_volume_is_refused() -> None:
    document = "services:\n  web:\n    image: x\n    volumes:\n      - data:/data\n"

    with pytest.raises(ComposeError, match="not declared"):
        parse_compose(document.encode("utf-8"), service="web")


def _single_quoted(text: str) -> str:
    """``text`` inside a YAML single-quoted scalar: a quote is doubled, every other character is literal."""
    return text.replace("'", "''")


@pytest.mark.parametrize(
    "target",
    [
        "/data,volume-driver=local",
        "/data,volume-opt=type=none",
        "/data=x",
        '/data"',
        "/data'",
        "/data with space",
    ],
)
def test_a_volume_target_a_mount_option_cannot_carry_is_refused(target: str) -> None:
    # The target is interpolated into `--mount type=volume,src=...,dst=<target>`: a comma or an `=` would add an
    # option of its own (a volume driver, a bind source), so the allowlist refuses it.
    document = (
        "services:\n"
        "  web:\n"
        "    image: x\n"
        "    volumes:\n"
        f"      - '{_single_quoted('data:' + target)}'\n"
        "volumes:\n"
        "  data: {}\n"
    )

    with pytest.raises(ComposeError) as raised:
        parse_compose(document.encode("utf-8"), service="web")

    assert "volumes.target" in str(raised.value)
    assert 'service "web"' in str(raised.value)


@pytest.mark.parametrize(
    "workdir",
    ["/app,volume-driver=local", "/app=x", '/app"', "/app'", "/app with space"],
)
def test_a_working_dir_a_mount_option_cannot_carry_is_refused(workdir: str) -> None:
    document = f"services:\n  web:\n    image: x\n    working_dir: '{_single_quoted(workdir)}'\n"

    with pytest.raises(ComposeError) as raised:
        parse_compose(document.encode("utf-8"), service="web")

    assert "working_dir" in str(raised.value)


def test_a_valueless_environment_entry_is_refused_in_both_forms() -> None:
    mapping = "services:\n  web:\n    image: x\n    environment:\n      DB_PASSWORD:\n"
    with pytest.raises(ComposeError, match="no value"):
        parse_compose(mapping.encode("utf-8"), service="web")

    listed = "services:\n  web:\n    image: x\n    environment:\n      - DB_PASSWORD\n"
    with pytest.raises(ComposeError, match="no value"):
        parse_compose(listed.encode("utf-8"), service="web")


def test_interpolation_is_refused_and_the_escape_is_kept() -> None:
    for document in (
        "services:\n  web:\n    image: x\n    environment:\n      PORT: ${PORT}\n",
        'services:\n  web:\n    image: x\n    command: ["$HOME"]\n',
    ):
        with pytest.raises(ComposeError, match="interpolation is not supported"):
            parse_compose(document.encode("utf-8"), service="web")

    escaped = 'services:\n  web:\n    image: x\n    environment:\n      PRICE: "$$5"\n'
    plan = parse_compose(escaped.encode("utf-8"), service="web", port=80)
    assert plan.services[0].environment == {"PRICE": "$5"}


def test_a_depends_on_cycle_is_refused() -> None:
    document = (
        "services:\n"
        "  a:\n    image: x\n    depends_on: [b]\n"
        "  b:\n    image: x\n    depends_on: [a]\n"
    )

    with pytest.raises(ComposeError, match="cycle"):
        parse_compose(document.encode("utf-8"), service="a")


def test_an_unknown_dependency_is_refused() -> None:
    document = "services:\n  a:\n    image: x\n    depends_on: [nope]\n"

    with pytest.raises(ComposeError, match="unknown service"):
        parse_compose(document.encode("utf-8"), service="a")


def _chain(count: int) -> str:
    """A chain of ``count`` services, each depending on the previous one."""
    lines = ["services:"]
    for index in range(count):
        lines.append(f"  s{index}:")
        lines.append("    image: x")
        if index:
            lines.append(f"    depends_on: [s{index - 1}]")
    return "\n".join(lines) + "\n"


def test_six_services_in_the_started_set_are_refused_while_five_pass() -> None:
    five = parse_compose(_chain(5).encode("utf-8"), service="s4", port=80)
    assert [service.name for service in five.services] == ["s0", "s1", "s2", "s3", "s4"]

    with pytest.raises(ComposeError, match="at most 5"):
        parse_compose(_chain(6).encode("utf-8"), service="s5", port=80)


def test_a_service_outside_the_started_set_with_build_still_refuses() -> None:
    document = (
        "services:\n"
        '  web:\n    image: x\n    ports: ["80"]\n'
        "  builder:\n    build: .\n"
    )

    with pytest.raises(ComposeError) as raised:
        parse_compose(document.encode("utf-8"), service="web")

    assert 'service "builder"' in str(raised.value)
    assert "build" in str(raised.value)


def test_the_port_is_inferred_from_one_declared_port() -> None:
    published = parse_compose(
        b'services:\n  web:\n    image: x\n    ports: ["8080:80"]\n', service="web"
    )
    assert published.port == 80

    exposed = parse_compose(b'services:\n  web:\n    image: x\n    expose: ["5432"]\n', service="web")
    assert exposed.port == 5432


def test_a_duration_keeps_its_two_letter_units() -> None:
    # `m` must not win over `ms`: before the unit order was fixed, every `500ms` was refused as unparsable.
    assert compose_module._duration("500ms", service="web", key="healthcheck.interval") == 0.5
    assert compose_module._duration("1m30s", service="web", key="healthcheck.start_period") == 90.0

    plan = parse_compose(
        b"services:\n  web:\n    image: x\n    ports: [\"80\"]\n    healthcheck:\n"
        b"      interval: 500ms\n      start_period: 1m30s\n",
        service="web",
    )
    healthcheck = plan.services[0].healthcheck or {}
    assert healthcheck["interval"] == 0.5
    assert healthcheck["start_period"] == 90.0


def test_no_port_and_two_distinct_ports_are_refused() -> None:
    with pytest.raises(ComposeError, match="no container port"):
        parse_compose(b"services:\n  web:\n    image: x\n", service="web")

    with pytest.raises(ComposeError, match="2 distinct container ports"):
        parse_compose(b'services:\n  web:\n    image: x\n    ports: ["80", "443"]\n', service="web")

    # The same container port twice is one distinct port.
    plan = parse_compose(
        b'services:\n  web:\n    image: x\n    ports: ["80", "8080:80"]\n', service="web"
    )
    assert plan.port == 80


@pytest.mark.parametrize(
    "document",
    [
        "services:\n  web:\n    image: x\n    environment:\n      DB_PASSWORD: hunter2\n",
        "services:\n  web:\n    image: x\n    environment:\n      API_KEY: abc\n",
        "services:\n  web:\n    image: x\n    environment:\n      TOKEN: abc\n",
        'services:\n  web:\n    image: x\n    environment:\n      PLAIN: "password=hunter2"\n',
        'services:\n  web:\n    image: x\n    command: ["app", "--password", "hunter2"]\n',
        'services:\n  web:\n    image: x\n    entrypoint: ["app", "--token=abc"]\n',
        'services:\n  web:\n    image: x\n    healthcheck:\n      test: ["CMD", "curl", "-H", "Authorization: x"]\n',
    ],
)
def test_a_credential_is_refused(document: str) -> None:
    with pytest.raises(ComposeError, match="refused"):
        parse_compose(document.encode("utf-8"), service="web")


@pytest.mark.parametrize("name", ["-web", "web app", "web\n", "a" * 64, ".web", "web/1"])
def test_a_service_name_outside_the_identifier_pattern_is_refused(name: str) -> None:
    document = "services:\n  " + json.dumps(name) + ':\n    image: x\n    ports: ["80"]\n'

    with pytest.raises(ComposeError, match="service name"):
        parse_compose(document.encode("utf-8"), service="web")


@pytest.mark.parametrize("name", ["-data", "data dir", "a" * 64, "data/1"])
def test_a_volume_name_outside_the_identifier_pattern_is_refused(name: str) -> None:
    document = (
        'services:\n  web:\n    image: x\n    ports: ["80"]\nvolumes:\n  '
        + json.dumps(name)
        + ": {}\n"
    )

    with pytest.raises(ComposeError, match="volume name"):
        parse_compose(document.encode("utf-8"), service="web")


@pytest.mark.parametrize(
    "image", ["-python:3.12", "--format=x", "python 3.12", "a" * 256]
)
def test_an_image_reference_outside_the_pattern_is_refused(image: str) -> None:
    document = (
        'services:\n  web:\n    image: ' + json.dumps(image) + '\n    ports: ["80"]\n'
    )

    with pytest.raises(ComposeError, match="image reference"):
        parse_compose(document.encode("utf-8"), service="web")


def test_an_image_reference_with_a_newline_is_refused() -> None:
    document = 'services:\n  web:\n    image: "x\\ny"\n    ports: ["80"]\n'

    with pytest.raises(ComposeError, match="newline"):
        parse_compose(document.encode("utf-8"), service="web")


def test_a_port_string_with_a_newline_is_refused() -> None:
    document = 'services:\n  web:\n    image: x\n    ports: ["80\\n"]\n'

    with pytest.raises(ComposeError, match="newline"):
        parse_compose(document.encode("utf-8"), service="web")


def test_a_duplicate_environment_key_in_the_list_form_is_refused() -> None:
    document = (
        'services:\n  web:\n    image: x\n    ports: ["80"]\n'
        "    environment:\n      - A=1\n      - A=2\n"
    )

    with pytest.raises(ComposeError, match="twice"):
        parse_compose(document.encode("utf-8"), service="web")


@pytest.mark.parametrize(
    "name", ["PGPASSWORD", "MYSQL_PWD", "REDIS_PASS", "PASSWORDS", "SECRETS"]
)
def test_a_credential_name_without_an_underscore_is_refused(name: str) -> None:
    document = (
        'services:\n  web:\n    image: x\n    ports: ["80"]\n'
        f"    environment:\n      {name}: value\n"
    )

    with pytest.raises(ComposeError, match="refused"):
        parse_compose(document.encode("utf-8"), service="web")


def test_a_cmd_shell_healthcheck_is_split_and_checked() -> None:
    document = (
        'services:\n  web:\n    image: x\n    ports: ["80"]\n'
        '    healthcheck:\n      test: ["CMD-SHELL", "app --password hunter2"]\n'
    )

    with pytest.raises(ComposeError) as raised:
        parse_compose(document.encode("utf-8"), service="web")

    assert "healthcheck.test" in str(raised.value)
    assert "hunter2" not in str(raised.value)


def test_a_string_command_is_split_and_checked() -> None:
    document = (
        'services:\n  web:\n    image: x\n    ports: ["80"]\n'
        '    command: "app --password hunter2"\n'
    )

    with pytest.raises(ComposeError) as raised:
        parse_compose(document.encode("utf-8"), service="web")

    assert "command" in str(raised.value)
    assert "hunter2" not in str(raised.value)


def test_a_refused_credential_is_never_echoed() -> None:
    document = (
        'services:\n  web:\n    image: x\n    ports: ["80"]\n'
        '    command: ["app", "--token=hunter2"]\n'
    )

    with pytest.raises(ComposeError) as raised:
        parse_compose(document.encode("utf-8"), service="web")

    message = str(raised.value)
    assert "hunter2" not in message
    assert "command" in message
    assert "refused" in message


def test_a_reparse_point_is_refused_without_os_path_isjunction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    monkeypatch.setattr(compose_module, "os", _ReparsePointOS(repo / "docker-compose.yml"))
    monkeypatch.setattr(os.path, "isjunction", lambda path: False, raising=False)

    with pytest.raises(ComposeError, match="link"):
        load_compose(repo, "docker-compose.yml", service="web")


def test_a_compose_path_outside_the_repository_is_refused(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})

    for bad in (
        "../docker-compose.yml",
        "/etc/passwd",
        "C:\\x\\docker-compose.yml",
        "a/../../docker-compose.yml",
        "",
    ):
        with pytest.raises(ComposeError):
            load_compose(repo, bad, service="web")


def test_a_compose_path_through_a_symlinked_directory_is_refused(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"real/docker-compose.yml": COMPOSE})
    link = repo / "link"
    try:
        link.symlink_to(repo / "real", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("this OS cannot create a symlink")

    with pytest.raises(ComposeError, match="link"):
        load_compose(repo, "link/docker-compose.yml", service="web")


def test_a_directory_is_not_a_regular_file(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "compose").mkdir()

    with pytest.raises(ComposeError, match="not a regular file"):
        load_compose(repo, "compose", service="web")


def test_a_compose_file_larger_than_64_kb_is_refused(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"big.yml": "a: " + "x" * 70000})

    with pytest.raises(ComposeError, match="larger than"):
        load_compose(repo, "big.yml", service="web")


def test_a_missing_compose_file_is_refused(tmp_path: Path) -> None:
    repo = _repo(tmp_path)

    with pytest.raises(ComposeError, match="cannot be read"):
        load_compose(repo, "nope.yml", service="web")


def test_load_compose_returns_the_plan_and_the_sha256(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})

    plan = load_compose(repo, "docker-compose.yml", service="web")

    assert plan.path == "docker-compose.yml"
    assert plan.sha256 == hashlib.sha256(COMPOSE.encode("utf-8")).hexdigest()
    assert plan.port == 80


# --- the declaration -------------------------------------------------------------------------------------------------

def test_image_mode_needs_an_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    calls, inspect = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID})

    with pytest.raises(DeclarationError, match="argv is required"):
        build_declaration(
            project_key="svc", mode="image", image="python:3.12-slim", port=8000, inspect=inspect
        )

    assert calls == []


def test_the_default_image_is_the_project_test_image(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID})

    decl = build_declaration(
        project_key="svc",
        mode="image",
        argv=["python", "app.py"],
        port=8000,
        default_image="python:3.12-slim",
        inspect=inspect,
    )

    assert decl.image == "python:3.12-slim"
    assert decl.image_ids == {"python:3.12-slim": IMAGE_ID}
    assert decl.argv == ["python", "app.py"]
    assert decl.port == 8000
    assert decl.ready_path == "/"
    assert decl.start_timeout_seconds == 120
    assert decl.probe_interval_seconds == 2
    assert decl.probe_timeout_seconds == 5
    assert decl.context_cpus == 4.0
    assert decl.context_memory_mb == 4096


def test_neither_an_image_nor_a_default_image_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch)

    with pytest.raises(DeclarationError, match="an image is required"):
        build_declaration(project_key="svc", mode="image", argv=["x"], port=8000, inspect=inspect)


def test_a_missing_image_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch, {})

    with pytest.raises(DeclarationError, match="not present locally"):
        build_declaration(
            project_key="svc",
            mode="image",
            image="python:3.12-slim",
            argv=["x"],
            port=8000,
            inspect=inspect,
        )


def test_docker_unreachable_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ci_check, "docker_runtime", lambda **kwargs: None)

    with pytest.raises(DeclarationError, match="Docker is not reachable"):
        resolve_image_id("python:3.12-slim", inspect=lambda argv: IMAGE_ID)


def test_the_inspection_argv_is_the_documented_one(monkeypatch: pytest.MonkeyPatch) -> None:
    calls, inspect = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID})

    assert resolve_image_id("python:3.12-slim", inspect=inspect) == IMAGE_ID
    assert calls == [
        ["docker", "image", "inspect", "--format", "{{.Id}}", "--", "python:3.12-slim"]
    ]


def test_a_non_sha256_answer_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch, {"x": "not-an-id"})

    with pytest.raises(DeclarationError, match="not a sha256"):
        resolve_image_id("x", inspect=inspect)


def test_a_short_sha256_answer_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch, {"x": "sha256:" + "a" * 63})

    with pytest.raises(DeclarationError, match="not a sha256"):
        resolve_image_id("x", inspect=inspect)


def test_an_image_reference_that_starts_with_a_dash_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls, inspect = _docker(monkeypatch, {"--help": IMAGE_ID})

    with pytest.raises(DeclarationError, match="image reference"):
        resolve_image_id("--help", inspect=inspect)

    assert calls == []


def test_a_missing_image_is_absent_not_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, _inspect = _docker(monkeypatch, {})
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: _completed(
            1, stderr="Error response from daemon: No such image: x"
        ),
    )

    assert resolve_image_id("x") is None


def test_a_docker_failure_is_not_a_missing_image(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, _inspect = _docker(monkeypatch, {})
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: _completed(
            1, stderr="Cannot connect to the Docker daemon at unix:///var/run/docker.sock"
        ),
    )

    with pytest.raises(DeclarationError, match="Docker could not inspect the image"):
        resolve_image_id("x")


def test_a_docker_failure_message_is_redacted_and_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _calls, _inspect = _docker(monkeypatch, {})
    stderr = "permission denied for https://user:hunter2@example.invalid/x " + "y" * 400
    monkeypatch.setattr(
        subprocess, "run", lambda *args, **kwargs: _completed(1, stderr=stderr)
    )

    with pytest.raises(DeclarationError) as raised:
        resolve_image_id("x")

    message = str(raised.value)
    assert "hunter2" not in message
    assert len(message) <= len("Docker could not inspect the image: ") + 200


def test_the_readiness_path_and_the_start_timeout_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch, {"x": IMAGE_ID})

    for bad in ("relative", "//host/path", "http://x/", "/a b", "/a\x00b", "/" + "a" * 600):
        with pytest.raises(DeclarationError):
            build_declaration(
                project_key="svc",
                mode="image",
                image="x",
                argv=["x"],
                port=8000,
                ready_path=bad,
                inspect=inspect,
            )

    for bad_timeout in (0, 601, -1):
        with pytest.raises(DeclarationError, match="start timeout"):
            build_declaration(
                project_key="svc",
                mode="image",
                image="x",
                argv=["x"],
                port=8000,
                start_timeout_seconds=bad_timeout,
                inspect=inspect,
            )

    decl = build_declaration(
        project_key="svc",
        mode="image",
        image="x",
        argv=["x"],
        port=8000,
        ready_path="/health",
        start_timeout_seconds=600,
        inspect=inspect,
    )
    assert decl.ready_path == "/health"
    assert decl.start_timeout_seconds == 600


def test_the_port_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch, {"x": IMAGE_ID})

    for bad in (0, 65536, -1):
        with pytest.raises(DeclarationError, match="port"):
            build_declaration(
                project_key="svc", mode="image", image="x", argv=["x"], port=bad, inspect=inspect
            )


def test_divide_caps_keeps_the_sum_within_the_cap() -> None:
    for count in (1, 2, 3, 4, 5):
        shares = divide_caps(4.0, 4096, count)

        assert len(shares) == count
        assert sum(cpus for cpus, _memory in shares) <= 4.0
        assert sum(memory for _cpus, memory in shares) <= 4096
        assert all(cpus <= 2.0 and memory <= 2048 for cpus, memory in shares)
        assert all(cpus >= 0.1 and memory >= 64 for cpus, memory in shares)


def test_divide_caps_refuses_a_context_that_cannot_fit() -> None:
    with pytest.raises(DeclarationError, match="cannot fit"):
        divide_caps(0.4, 4096, 5)
    with pytest.raises(DeclarationError, match="cannot fit"):
        divide_caps(4.0, 300, 5)
    with pytest.raises(DeclarationError, match="at least one container"):
        divide_caps(4.0, 4096, 0)


def test_declaration_lines_name_every_image_and_the_sandbox_sentence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    decl = _compose_declaration(monkeypatch, repo)

    text = "\n".join(declaration_lines(decl))

    assert IMAGE_ID in text and OTHER_ID in text
    assert "python:3.12-slim" in text and "postgres:16" in text
    assert "Port: 80" in text
    assert "Readiness: GET / every 2 s, 5 s timeout, start timeout 120 s" in text
    assert "Caps: 4.0 CPUs and 4096 MB" in text
    assert SANDBOX_SENTENCE in text


def test_compose_mode_refuses_an_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _calls, inspect = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})

    with pytest.raises(DeclarationError, match="refused in compose mode"):
        build_declaration(
            project_key="svc",
            mode="compose",
            compose_path="docker-compose.yml",
            compose_service="web",
            repo_root=repo,
            environment=["A=1"],
            inspect=inspect,
        )


def test_compose_mode_refuses_an_image_and_an_argv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _calls, inspect = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})

    with pytest.raises(DeclarationError, match="image is refused in compose mode"):
        build_declaration(
            project_key="svc",
            mode="compose",
            image="python:3.12-slim",
            compose_path="docker-compose.yml",
            compose_service="web",
            repo_root=repo,
            inspect=inspect,
        )
    with pytest.raises(DeclarationError, match="argv is refused in compose mode"):
        build_declaration(
            project_key="svc",
            mode="compose",
            argv=["python", "app.py"],
            compose_path="docker-compose.yml",
            compose_service="web",
            repo_root=repo,
            inspect=inspect,
        )


def test_an_image_reference_that_starts_with_a_dash_is_refused_in_image_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls, inspect = _docker(monkeypatch, {"--help": IMAGE_ID})

    with pytest.raises(DeclarationError, match="image reference"):
        build_declaration(
            project_key="svc", mode="image", image="--help", argv=["x"], port=8000, inspect=inspect
        )

    assert calls == []


def test_divide_caps_rounds_down_in_integer_milli_cpus() -> None:
    assert divide_caps(0.3, 1024, 3) == [(0.1, 341)] * 3
    assert divide_caps(0.6, 1024, 3) == [(0.2, 341)] * 3
    assert divide_caps(4.0, 4096, 3) == [(1.3, 1365)] * 3


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), 0.0, -1.0])
def test_divide_caps_refuses_a_non_finite_or_non_positive_cpu_cap(bad: float) -> None:
    with pytest.raises(DeclarationError, match="positive"):
        divide_caps(bad, 4096, 1)


@pytest.mark.parametrize("bad", [0, -1])
def test_divide_caps_refuses_a_non_positive_memory_cap(bad: int) -> None:
    with pytest.raises(DeclarationError, match="positive"):
        divide_caps(4.0, bad, 1)


def test_a_credential_in_the_environment_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch, {"x": IMAGE_ID})

    with pytest.raises(DeclarationError, match="refused"):
        build_declaration(
            project_key="svc",
            mode="image",
            image="x",
            argv=["x"],
            port=8000,
            environment=["DB_PASSWORD=hunter2"],
            inspect=inspect,
        )


def test_a_credential_in_the_argv_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _calls, inspect = _docker(monkeypatch, {"x": IMAGE_ID})

    with pytest.raises(DeclarationError, match="refused"):
        build_declaration(
            project_key="svc",
            mode="image",
            image="x",
            argv=["app", "--token=abc"],
            port=8000,
            inspect=inspect,
        )


# --- the store -------------------------------------------------------------------------------------------------------

def test_save_load_and_remove(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)

    with connect(db) as conn:
        stored = save_context(conn, decl, "owner")
        conn.commit()

        assert stored["mode"] == "compose"
        assert stored["compose_path"] == "docker-compose.yml"
        assert stored["compose_sha256"] == hashlib.sha256(COMPOSE.encode("utf-8")).hexdigest()
        assert stored["image_ids"] == {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID}
        assert stored["approved_by"] == "owner"
        assert stored["approved_at"]
        assert load_context(conn, "svc") == stored

        removed = remove_context(conn, "svc")
        conn.commit()

        assert removed == {"removed": True, "project_key": "svc"}
        assert load_context(conn, "svc") is None
        with pytest.raises(ContextError, match="has no runtime context"):
            remove_context(conn, "svc")


def test_an_image_declaration_round_trips(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path)
    _project(db, repo, test_image="python:3.12-slim")
    _calls, inspect = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID})

    decl = build_declaration(
        project_key="svc",
        mode="image",
        argv=["python", "app.py"],
        port=8000,
        environment=["DEBUG=false", "PORT=8000"],
        ready_path="/health",
        default_image="python:3.12-slim",
        inspect=inspect,
    )
    with connect(db) as conn:
        stored = save_context(conn, decl, "owner")
        conn.commit()

    assert stored["spec"]["image"] == "python:3.12-slim"
    assert stored["spec"]["argv"] == ["python", "app.py"]
    assert stored["spec"]["port"] == 8000
    assert stored["spec"]["environment"] == {"DEBUG": "false", "PORT": "8000"}
    assert stored["spec"]["readiness"] == {
        "path": "/health",
        "interval_seconds": 2,
        "timeout_seconds": 5,
        "start_timeout_seconds": 120,
    }
    assert stored["spec"]["caps"] == {"cpus": 4.0, "memory_mb": 4096}
    assert stored["compose_path"] is None
    assert stored["compose_sha256"] is None


def test_the_row_goes_with_its_project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)

    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()
        conn.execute("DELETE FROM projects WHERE project_key='svc'")
        conn.commit()

        assert conn.execute("SELECT COUNT(*) FROM runtime_contexts").fetchone()[0] == 0


def test_a_project_without_a_context_reads_none(tmp_path: Path) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path)
    _project(db, repo)

    document = context_document(db)

    assert document["count"] == 1
    entry = document["contexts"][0]
    assert entry["state"] == "none"
    assert entry["mode"] is None
    assert entry["spec"] is None
    assert entry["reasons"] == []
    assert document["images_checked"] is False


def test_an_unknown_project_is_refused(tmp_path: Path) -> None:
    db = _db(tmp_path)

    with pytest.raises(ContextError, match="not registered"):
        context_document(db, "nope")


# --- the pins --------------------------------------------------------------------------------------------------------

def test_the_compose_pin_goes_stale_after_an_edit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()

    ready = context_document(db, "svc")
    assert ready["contexts"][0]["state"] == "ready"
    assert ready["images_checked"] is False

    (repo / "docker-compose.yml").write_text(COMPOSE + "# edited\n", encoding="utf-8")

    entry = context_document(db, "svc")["contexts"][0]
    assert entry["state"] == "stale"
    assert entry["reasons"][0].startswith(
        "context approval stale; run agimaestro context set --project svc"
    )
    assert "changed" in entry["reasons"][0]


def test_the_compose_pin_goes_stale_when_the_file_becomes_a_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()

    target = repo / "docker-compose.yml"
    moved = repo / "moved.yml"
    moved.write_text(COMPOSE, encoding="utf-8")
    target.unlink()
    try:
        target.symlink_to(moved)
    except (OSError, NotImplementedError):
        pytest.skip("this OS cannot create a symlink")

    entry = context_document(db, "svc")["contexts"][0]
    assert entry["state"] == "stale"
    assert "link" in entry["reasons"][0]


def test_the_compose_pin_goes_stale_when_the_file_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()

    (repo / "docker-compose.yml").unlink()

    entry = context_document(db, "svc")["contexts"][0]
    assert entry["state"] == "stale"
    assert "cannot be read" in entry["reasons"][0]


def test_check_pins_reports_a_changed_image_id(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()
        context = load_context(conn, "svc")

    _calls, changed = _docker(monkeypatch, {"python:3.12-slim": OTHER_ID, "postgres:16": OTHER_ID})
    reasons = check_pins(context, repo_root=repo, inspect=changed)
    assert any("now has ID" in reason for reason in reasons)

    _calls, same = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    assert check_pins(context, repo_root=repo, inspect=same) == []


def test_context_show_check_images_reports_a_changed_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()

    _calls, changed = _docker(monkeypatch, {"python:3.12-slim": OTHER_ID, "postgres:16": OTHER_ID})
    document = context_document(db, "svc", check_images=True, inspect=changed)

    assert document["images_checked"] is True
    assert document["contexts"][0]["state"] == "stale"
    assert any("now has ID" in reason for reason in document["contexts"][0]["reasons"])


def test_a_missing_compose_sha256_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.execute("UPDATE runtime_contexts SET compose_sha256=NULL WHERE project_key='svc'")
        conn.commit()

    entry = context_document(db, "svc")["contexts"][0]

    assert entry["state"] == "stale"
    assert any("no sha256" in reason for reason in entry["reasons"])


def test_an_empty_image_ids_mapping_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.execute("UPDATE runtime_contexts SET image_ids_json='{}' WHERE project_key='svc'")
        conn.commit()

    entry = context_document(db, "svc")["contexts"][0]

    assert entry["state"] == "stale"
    assert any("no image IDs" in reason for reason in entry["reasons"])


def test_a_malformed_image_ids_mapping_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.execute("UPDATE runtime_contexts SET image_ids_json='[]' WHERE project_key='svc'")
        conn.commit()

    entry = context_document(db, "svc")["contexts"][0]

    assert entry["state"] == "stale"
    assert any("no image IDs" in reason for reason in entry["reasons"])


def test_an_image_the_pins_do_not_cover_is_stale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path)
    _project(db, repo, test_image="python:3.12-slim")
    _calls, inspect = _docker(monkeypatch, {"python:3.12-slim": IMAGE_ID})
    decl = build_declaration(
        project_key="svc",
        mode="image",
        argv=["python", "app.py"],
        port=8000,
        default_image="python:3.12-slim",
        inspect=inspect,
    )
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.execute(
            "UPDATE runtime_contexts SET image_ids_json=? WHERE project_key='svc'",
            (json.dumps({"other:1": IMAGE_ID}),),
        )
        conn.commit()

    entry = context_document(db, "svc")["contexts"][0]

    assert entry["state"] == "stale"
    assert any("has no pinned ID" in reason for reason in entry["reasons"])


def test_a_declaration_error_while_checking_images_is_appended(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()
        context = load_context(conn, "svc")

    (repo / "docker-compose.yml").write_text(COMPOSE + "# edited\n", encoding="utf-8")

    def failing(argv: list[str]) -> str | None:
        raise DeclarationError("Docker could not inspect the image: daemon is down")

    reasons = check_pins(context, repo_root=repo, inspect=failing)

    assert any("changed" in reason for reason in reasons)
    assert any("daemon is down" in reason for reason in reasons)


# --- the surfaces ----------------------------------------------------------------------------------------------------

def test_the_cli_the_mcp_tool_and_the_api_return_the_same_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()

    _patch_cli(tmp_path, monkeypatch, db, ["context", "show", "--json"])
    cli.main()
    from_cli = json.loads(capsys.readouterr().out)

    from_mcp = AuditorMCPDispatcher(db_path=db, app_home=tmp_path).call_tool(
        "agimaestro_runtime_context", {}
    )

    api.ensure_token(tmp_path)
    server = api.start_server(
        home=tmp_path, db_path=db, dispatcher=_FakeDispatcher(), ensure=lambda *args, **kwargs: {}
    )
    try:
        status, from_api = _request(server, "GET", "/api/v1/context", api.read_token(tmp_path))
    finally:
        server.stop()

    assert status == 200
    assert _without_the_clock(from_cli) == _without_the_clock(from_mcp) == _without_the_clock(from_api)
    assert from_cli["contexts"][0]["state"] == "ready"
    assert from_cli["contexts"][0]["approved_by"] == "owner"


def test_the_mcp_tool_is_declared_with_the_document_shape() -> None:
    tool = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_runtime_context")

    assert tool["outputSchema"]["required"] == [
        "generated_at",
        "project_key",
        "count",
        "images_checked",
        "contexts",
    ]
    assert tool["inputSchema"]["properties"]["project_key"]["nullable"] is True


def test_no_api_route_and_no_mcp_tool_exist_for_set_or_remove(tmp_path: Path) -> None:
    names = {tool["name"] for tool in TOOL_DEFINITIONS}
    assert "agimaestro_runtime_context" in names
    assert not any("context_set" in name or "context_remove" in name for name in names)

    db = _db(tmp_path)
    api.ensure_token(tmp_path)
    server = api.start_server(
        home=tmp_path, db_path=db, dispatcher=_FakeDispatcher(), ensure=lambda *args, **kwargs: {}
    )
    try:
        token = api.read_token(tmp_path)
        status, _body = _request(server, "POST", "/api/v1/context", token, {})
        set_status, _set_body = _request(server, "POST", "/api/v1/context/set", token, {})
    finally:
        server.stop()

    assert status == 404
    assert set_status == 404


def test_context_set_refuses_without_a_tty_before_any_inspection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    calls = _patch_inspection(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    _patch_cli(
        tmp_path,
        monkeypatch,
        db,
        ["context", "set", "--project", "svc", "--compose", "docker-compose.yml", "--service", "web"],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)

    with pytest.raises(NeedsHuman, match="interactive terminal"):
        cli.main()

    assert calls == []


def test_context_set_refuses_under_the_advisor_role_before_any_inspection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    calls = _patch_inspection(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    _patch_cli(
        tmp_path,
        monkeypatch,
        db,
        ["context", "set", "--project", "svc", "--compose", "docker-compose.yml", "--service", "web"],
    )
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    with pytest.raises(NeedsHuman, match="human-only"):
        cli.main()

    assert calls == []


def test_a_wrong_typed_confirmation_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    _patch_inspection(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    _patch_cli(
        tmp_path,
        monkeypatch,
        db,
        ["context", "set", "--project", "svc", "--compose", "docker-compose.yml", "--service", "web"],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "context set other")

    with pytest.raises(NeedsHuman, match="did not match"):
        cli.main()

    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM runtime_contexts").fetchone()[0] == 0


def test_context_set_warns_about_the_docker_28_requirement_at_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    # `_patch_inspection` resolves a Docker 27 server: the start would refuse it, and the plan says so first.
    _patch_inspection(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    _patch_cli(
        tmp_path,
        monkeypatch,
        db,
        ["context", "set", "--project", "svc", "--compose", "docker-compose.yml", "--service", "web"],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "context set svc")

    cli.main()

    out = capsys.readouterr().out
    assert "Docker 27.0 cannot isolate the sandbox's network from the host; Docker 28.0 or newer is needed" in out
    # The warning never blocks saving.
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM runtime_contexts").fetchone()[0] == 1


def test_context_set_stores_the_declaration_and_prints_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    calls = _patch_inspection(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    _patch_cli(
        tmp_path,
        monkeypatch,
        db,
        ["context", "set", "--project", "svc", "--compose", "docker-compose.yml", "--service", "web"],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "context set svc")

    cli.main()

    out = capsys.readouterr().out
    assert SANDBOX_SENTENCE in out
    assert IMAGE_ID in out
    assert "svc | ready" in out
    assert len(calls) == 2
    with connect(db) as conn:
        row = conn.execute("SELECT * FROM runtime_contexts WHERE project_key='svc'").fetchone()
    assert row is not None
    assert row["mode"] == "compose"
    assert row["approved_by"]


def test_context_set_json_prints_one_document_on_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    _patch_inspection(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    _patch_cli(
        tmp_path,
        monkeypatch,
        db,
        [
            "context",
            "set",
            "--project",
            "svc",
            "--compose",
            "docker-compose.yml",
            "--service",
            "web",
            "--json",
        ],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "context set svc")

    cli.main()

    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["contexts"][0]["state"] == "ready"
    assert SANDBOX_SENTENCE in captured.err


def test_context_set_refuses_an_image_in_compose_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    calls = _patch_inspection(monkeypatch, {"python:3.12-slim": IMAGE_ID, "postgres:16": OTHER_ID})
    _patch_cli(
        tmp_path,
        monkeypatch,
        db,
        [
            "context",
            "set",
            "--project",
            "svc",
            "--compose",
            "docker-compose.yml",
            "--service",
            "web",
            "--image",
            "python:3.12-slim",
        ],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    with pytest.raises(Usage, match="--image is refused"):
        cli.main()

    assert calls == []


def test_the_cli_never_echoes_a_refused_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path)
    _project(db, repo, test_image="python:3.12-slim")
    _patch_inspection(monkeypatch, {"python:3.12-slim": IMAGE_ID})
    _patch_cli(
        tmp_path,
        monkeypatch,
        db,
        [
            "context",
            "set",
            "--project",
            "svc",
            "--image",
            "python:3.12-slim",
            "--port",
            "8000",
            "--json",
            "--argv",
            "app",
            "--token=hunter2",
        ],
    )
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)

    with pytest.raises(SystemExit) as raised:
        cli.run()

    captured = capsys.readouterr()
    assert raised.value.code == 4
    assert "hunter2" not in captured.out
    assert "hunter2" not in captured.err
    assert "refused" in captured.out


def test_context_remove_needs_the_typed_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()

    _patch_cli(tmp_path, monkeypatch, db, ["context", "remove", "--project", "svc"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(builtins, "input", lambda prompt="": "context remove other")

    with pytest.raises(NeedsHuman, match="did not match"):
        cli.main()

    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM runtime_contexts").fetchone()[0] == 1

    monkeypatch.setattr(builtins, "input", lambda prompt="": "context remove svc")
    cli.main()

    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM runtime_contexts").fetchone()[0] == 0


def test_context_show_is_read_only_without_a_tty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _db(tmp_path)
    repo = _repo(tmp_path, {"docker-compose.yml": COMPOSE})
    _project(db, repo)
    decl = _compose_declaration(monkeypatch, repo)
    with connect(db) as conn:
        save_context(conn, decl, "owner")
        conn.commit()

    _patch_cli(tmp_path, monkeypatch, db, ["context", "show", "--project", "svc", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["contexts"][0]["state"] == "ready"


# --- the migration ---------------------------------------------------------------------------------------------------

def test_migration_37_applies_on_a_fresh_and_an_existing_database(tmp_path: Path) -> None:
    fresh = tmp_path / "fresh" / "agi-maestro.db"
    initialize(fresh)

    assert SCHEMA_VERSION >= 37
    assert schema_version(fresh) == SCHEMA_VERSION
    with connect(fresh) as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(runtime_contexts)")}
    assert "runtime_contexts" in tables
    assert {
        "project_key",
        "mode",
        "spec_json",
        "compose_path",
        "compose_sha256",
        "image_ids_json",
        "approved_by",
        "approved_at",
        "updated_at",
    } <= columns

    older = tmp_path / "older" / "agi-maestro.db"
    initialize(older)
    with connect(older) as conn:
        conn.execute("DROP TABLE runtime_contexts")
        conn.execute("PRAGMA user_version = 36")
        conn.commit()
    assert schema_version(older) == 36

    result = initialize(older, backup=False)

    assert [migration["version"] for migration in result["applied"]] == list(
        range(37, SCHEMA_VERSION + 1)
    )
    assert schema_version(older) == SCHEMA_VERSION
    with connect(older) as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "runtime_contexts" in tables


def test_the_compose_pin_ignores_line_endings_and_nothing_else() -> None:
    """``core.autocrlf`` can give the working tree CRLF and ``git archive`` LF for the same file: one pin for both."""
    lf = COMPOSE.encode("utf-8")
    crlf = lf.replace(b"\n", b"\r\n")
    assert compose_module.compose_digest(lf) == compose_module.compose_digest(crlf)
    assert parse_compose(crlf, service="web", port=8000).sha256 == compose_module.compose_digest(lf)
    assert compose_module.compose_digest(lf + b"#") != compose_module.compose_digest(lf)
    assert compose_module.compose_digest(lf.replace(b"\n", b"\r")) != compose_module.compose_digest(lf)
