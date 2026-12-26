"""ADR 0019 §2.1, part 6a: the downloads, the installs and the registrations from the GUI.

Every test here is hermetic. The API tests start the real server in a thread on port 0 against a `tmp_path` home and
call it with `http.client`; the twin tests run the terminal command on a second database and data directory with the
same seed, so "the GUI runs the terminal's own code path" is a comparison of calls and rows and not a claim. No test
starts a real Engine, an agent CLI, a browser, Docker, a download or a network call: the container runtime, the image
probes, the pulls, the holders, the asset downloads, the Ollama runtime, the platform's autostart mechanism and the
client CLIs are all module-level seams, and the Engine's start is the API's own injected `ensure`.

What is pinned:

- every family of this part is `offmachine`, and the preview answers `class` and `critical == (class != "routine")`;
- each preview names exactly what the confirmation must name: the registry, the size and the pinned digest of every
  image and the URL, the length and the SHA-256 of every asset, with what is already present and skipped; the provider
  and the Ollama model it pulls if missing or that it uses an installed one; the platform mechanism, the task name or
  unit file, the environment names the entry keeps and the GUI shortcut; and the client program, the configuration
  file it writes into and that a bearer token is created there;
- each commit equals the terminal path's effect through the seams, on a twin database and data directory;
- no secret appears in a preview, a commit answer, a job result or a log — the MCP token and the Engine's token;
- the password is required for every family, and a wrong one is the sign-in's own refusal;
- the terminal's human-only gate is unchanged: no TTY and the advisor role still refuse every one of these commands.
"""

from __future__ import annotations

import argparse
import builtins
import http.client
import json
import re
import subprocess
import sys
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_setup import password_payload  # noqa: E402

from agi_maestro import (  # noqa: E402
    ci_check,
    cli,
    cli_exit,
    gui_auth,
    gui_decisions,
    local_models,
    mcp_auth,
    osplatform,
    paths,
    tool_runner,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api, kinds, runner, tools_pull  # noqa: E402

PASSWORD = "mango-tuesday-42"
# The tool whose assets the tests exercise: the one entry of `tools.json` with pinned files.
BROWSER = "playwright"
# The images the fake container store already holds, and the ones it does not.
PRESENT_IMAGES = ("ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:"
                  "c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",)


@pytest.fixture(autouse=True)
def _cli_process_state() -> Any:
    """`cli.main()` pins process state: never let this file's terminal run reach the next test."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- the environment -------------------------------------------------------------------------------------------------

class _Clock:
    """A clock a test moves by hand: the sessions, the lock and the preview tokens read it."""

    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc).replace(microsecond=0)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: Any) -> None:
        self.now = self.now + timedelta(**kwargs)


class _EngineControl:
    """The Engine's two seams and its start: they record their call and start or stop nothing.

    ``order`` is the fixture's platform-call list, so a test reads one ordered list of what the commit did: the
    platform's own calls and the Engine's control in the order they happened.
    """

    def __init__(self, order: list[str] | None = None) -> None:
        self.order = order if order is not None else []
        self.restarts: list[dict[str, Any]] = []
        self.stops: list[dict[str, Any]] = []
        self.ensures: list[dict[str, Any]] = []

    def restart(self, home: Path, *, db_path: Path | None = None, **kwargs: Any) -> dict[str, Any]:
        self.order.append("restart")
        self.restarts.append({"home": Path(home), "db_path": Path(db_path) if db_path else None})
        return {"status": "RESTARTING", "stop": {"running": True, "stopped": False}, "helper_pid": 4242}

    def stop(self, home: Path, *, wait: bool = True) -> dict[str, Any]:
        self.order.append("stop")
        self.stops.append({"home": Path(home), "wait": bool(wait)})
        return {"stop_file": str(Path(home) / "engine.stop"), "running": True, "stopped": False,
                "waited_seconds": 0.0}

    def ensure(self, home: Path, *, db_path: Path | None = None) -> dict[str, Any]:
        self.order.append("ensure")
        self.ensures.append({"home": Path(home), "db_path": Path(db_path) if db_path else None})
        return {"pid": 4321, "started": True}


class _Runtime:
    """A container runtime that answers, and never runs anything: the seam `ci_check.docker_runtime` returns."""

    command = ("docker",)
    server_version = "27.0.0"
    translate_paths = False


class _ToolFakes:
    """The container store, the pulls, the holders and the asset downloads: every one of them recorded, none run."""

    def __init__(self, *, present: tuple[str, ...] = PRESENT_IMAGES, assets_present: tuple[str, ...] = (),
                 arch: str = "amd64") -> None:
        self.present = set(present)
        self.assets_present = set(assets_present)
        self.arch = arch
        self.pulled: list[str] = []
        self.holders: list[str] = []
        self.assets: list[tuple[str, tuple[str, ...]]] = []
        self.fail_pull: dict[str, str] = {}

    def runtime(self) -> _Runtime:
        return _Runtime()

    def image_present(self, runtime: Any, image: str) -> bool:
        return image in self.present

    def pull_image(self, runtime: Any, image: str) -> str | None:
        self.pulled.append(image)
        return self.fail_pull.get(image)

    def ensure_holder(self, runtime: Any, spec: Any) -> dict[str, Any]:
        self.holders.append(spec.name)
        return {"tool": spec.name, "holder": f"agimaestro-keep-{spec.name}", "image": spec.image,
                "status": "ok", "error": ""}

    def ensure_assets(self, runtime: Any, specs: list[Any], *, home: Path) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for spec in specs:
            if not getattr(spec, "assets", ()):
                continue
            # The browser's wheels are the ones its Docker server's architecture selects, as the real path does.
            selected = tuple(
                asset.name
                for asset in spec.assets
                if not asset.platform or asset.platform == f"linux/{self.arch}"
            )
            self.assets.append((spec.name, selected))
            records.extend(
                {"tool": spec.name, "asset": name, "version": spec.version, "kind": "file", "platform": "",
                 "status": "downloaded", "error": ""}
                for name in selected
            )
        return records

    def verify_asset(self, home: Path, asset: Any) -> str | None:
        return None if asset.name in self.assets_present else f"the pinned asset {asset.name} is missing"

    def docker_runner(self, runtime: Any) -> Any:
        def run(args: list[str], timeout: float) -> Any:
            if args[:1] == ["version"]:
                return types.SimpleNamespace(returncode=0, stdout=self.arch + "\n", stderr="")
            return types.SimpleNamespace(returncode=1, stdout="", stderr=f"unexpected call: {args}")

        return run


class _RecordingRunner:
    """A stand-in for `subprocess.run`: records every argv list and never starts a client CLI."""

    def __init__(self, *, fail_on: str | None = None, stderr: str = "") -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.fail_on = fail_on
        self.stderr = stderr

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        self.calls.append((list(argv), dict(kwargs)))
        failed = self.fail_on is not None and self.fail_on in argv
        return subprocess.CompletedProcess(argv, 1 if failed else 0, stdout="",
                                           stderr=self.stderr if failed else "")

    @property
    def argvs(self) -> list[list[str]]:
        return [argv for argv, _ in self.calls]


def _install_tool_fakes(monkeypatch: pytest.MonkeyPatch, fakes: _ToolFakes) -> None:
    """Point every tool seam at ``fakes``: no image is inspected, pulled, held or downloaded."""
    monkeypatch.setattr(ci_check, "docker_runtime", fakes.runtime)
    monkeypatch.setattr(tool_runner, "image_present", fakes.image_present)
    monkeypatch.setattr(tool_runner, "pull_image", fakes.pull_image)
    monkeypatch.setattr(tool_runner, "ensure_holder", fakes.ensure_holder)
    monkeypatch.setattr(tool_runner, "verify_asset", fakes.verify_asset)
    monkeypatch.setattr(cli, "_ensure_tool_assets", fakes.ensure_assets)
    monkeypatch.setattr(cli, "_docker_runner", fakes.docker_runner)


def _install_platform_fakes(monkeypatch: pytest.MonkeyPatch, calls: list[str], *, platform: str = "windows",
                            tmp_path: Path | None = None) -> None:
    """Point every autostart seam at a recorder: no task, unit, plist or shortcut is ever created."""
    home = Path(tmp_path) if tmp_path is not None else Path(".")

    def plan(entry: Any, **kwargs: Any) -> dict[str, Any]:
        document: dict[str, Any] = {
            "platform": platform,
            "entry": "\\AGIMaestro\\Engine" if platform == "windows" else str(home / "agimaestro-engine.service"),
            "label": "AGI Maestro Engine",
            "command": [r"C:\Python313\pythonw.exe", "-m", "agi_maestro", "engine", "run"],
            "home": str(home),
            "environment": dict(entry.environment),
        }
        if platform == "windows":
            document["env_file"] = str(home / "engine-env.json")
        elif platform == "macos":
            document["log_dir"] = str(home / "logs" / "engine")
        else:
            document["unit"] = "agimaestro-engine.service"
            document["linger"] = "loginctl enable-linger tester (optional)"
        return document

    monkeypatch.setattr(osplatform, "autostart_plan", plan)
    monkeypatch.setattr(
        osplatform, "autostart_install",
        lambda entry, **kwargs: calls.append("install") or {"status": "INSTALLED", "entry": "\\AGIMaestro\\Engine"},
    )
    monkeypatch.setattr(
        osplatform, "autostart_uninstall",
        lambda entry, **kwargs: calls.append("uninstall") or {"status": "REMOVED", "entry": "\\AGIMaestro\\Engine"},
    )
    monkeypatch.setattr(
        osplatform, "autostart_status",
        lambda entry, **kwargs: calls.append("status") or {"installed": True, "enabled": True},
    )

    def launcher_plan(entry: Any, **kwargs: Any) -> dict[str, Any]:
        if platform == "macos":
            # macOS creates no launcher: the plan names the command the owner runs instead.
            return {"platform": platform, "supported": False, "path": None, "label": "AGI Maestro",
                    "command": ["pythonw.exe", "-m", "agi_maestro", "gui"], "environment": {},
                    "reason": "macOS has no launcher this command creates; run `agimaestro gui`."}
        return {"platform": platform, "supported": True, "path": str(home / "AGI Maestro.lnk"),
                "label": "AGI Maestro", "command": ["pythonw.exe", "-m", "agi_maestro", "gui"],
                "environment": {}}

    monkeypatch.setattr(osplatform, "gui_launcher_plan", launcher_plan)
    monkeypatch.setattr(
        osplatform, "gui_launcher_install",
        lambda entry, **kwargs: calls.append("launcher") or {"status": "INSTALLED",
                                                             "path": str(home / "AGI Maestro.lnk")},
    )
    monkeypatch.setattr(
        osplatform, "gui_launcher_uninstall",
        lambda entry, **kwargs: calls.append("launcher-remove") or {"status": "REMOVED",
                                                                    "path": str(home / "AGI Maestro.lnk")},
    )
    monkeypatch.setattr(
        osplatform, "tray_launcher_uninstall",
        lambda **kwargs: calls.append("tray-remove") or {
            "status": "REMOVED", "path": str(home / "Startup" / osplatform.TRAY_LAUNCHER_NAME)},
    )
    monkeypatch.setattr(
        "agi_maestro.tray.launch.stop_tray",
        lambda home_path, **kwargs: {"running": False, "stopped": True},
    )
    monkeypatch.setattr(
        runner, "stop_engine",
        lambda home_path, **kwargs: calls.append("stop") or {"running": True, "stopped": True},
    )
    monkeypatch.setattr(
        runner, "wait_for_engine",
        lambda home_path, **kwargs: calls.append("wait") or {"pid": 4321, "started": True},
    )
    monkeypatch.setattr(
        runner, "ensure_engine",
        lambda home_path, **kwargs: calls.append("ensure") or {"pid": 4321, "started": True},
    )
    monkeypatch.setattr(
        "agi_maestro.weekly_scheduler.remove",
        lambda home_path: calls.append("weekly") or {"status": "REMOVED"},
    )
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda home=None: None)


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A throw-away database, the fake tool and platform seams, and the real API server on it."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    clock = _Clock()
    platform_calls: list[str] = []
    engine = _EngineControl(platform_calls)
    fakes = _ToolFakes()
    _install_tool_fakes(monkeypatch, fakes)
    _install_platform_fakes(monkeypatch, platform_calls, tmp_path=tmp_path)
    # The configuration is this test's own: no `[budget]` and no `[quota.reserve]` from the developer's machine.
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: {})
    api.ensure_token(tmp_path)
    log: list[tuple[str, dict[str, Any]]] = []
    server = api.start_server(
        home=tmp_path,
        db_path=db_path,
        clock=clock,
        log=lambda event, **fields: log.append((event, fields)),
        ensure=engine.ensure,
        engine_control={"restart": engine.restart, "stop": engine.stop},
    )
    environment = {
        "home": tmp_path,
        "db": db_path,
        "server": server,
        "clock": clock,
        "cookie": _cookie(server),
        "log": log,
        "engine": engine,
        "fakes": fakes,
        "platform": platform_calls,
    }
    try:
        yield environment
    finally:
        server.stop()


# --- HTTP helpers ----------------------------------------------------------------------------------------------------

def _request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    cookie: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One request with `http.client`; the headers come back lower-cased."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": f"127.0.0.1:{server.port}"}
        if cookie is not None:
            sent["Cookie"] = cookie
        if body is not None:
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        raw = response.read()
        return response.status, {name.lower(): value for name, value in response.getheaders()}, raw
    finally:
        connection.close()


def _json(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8")) if raw else None


def _origin(server: api.EngineApi) -> str:
    return f"http://127.0.0.1:{server.port}"


def _gui_post(
    server: api.EngineApi,
    path: str,
    payload: Any,
    *,
    cookie: str | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    """One `/ui/api` POST with the same-origin `Origin` and the custom header."""
    sent = {"Origin": _origin(server), "X-AGI-Maestro": "1"}
    sent.update(headers or {})
    status, response_headers, raw = _request(
        server, "POST", path, cookie=cookie, headers=sent, body=json.dumps(payload).encode("utf-8")
    )
    return status, response_headers, _json(raw)


def _cookie(server: api.EngineApi, password: str = PASSWORD) -> str:
    """Set the GUI password on the first call and sign in on the next, and answer the `Cookie` header."""
    status, headers, raw = _request(
        server,
        "POST",
        "/ui/api/password",
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps(password_payload(server.home, password)).encode("utf-8"),
    )
    if status == 409:
        status, headers, raw = _request(
            server,
            "POST",
            "/ui/api/session",
            headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
            body=json.dumps({"password": password}).encode("utf-8"),
        )
    assert status == 200, raw
    return headers["set-cookie"].split(";", 1)[0]


def _preview(env: dict[str, Any], family: str, payload: Any, *, cookie: str | None = None) -> dict[str, Any]:
    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": family, "payload": payload},
        cookie=cookie or env["cookie"],
    )
    assert status == 200, body
    return body


def _preview_status(
    env: dict[str, Any], family: str, payload: Any, *, cookie: str | None = None
) -> tuple[int, Any]:
    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": family, "payload": payload},
        cookie=cookie or env["cookie"],
    )
    return status, body


def _commit(
    env: dict[str, Any],
    family: str,
    payload: Any,
    token: Any,
    *,
    password: Any = None,
    cookie: str | None = None,
) -> tuple[int, Any]:
    body: dict[str, Any] = {"family": family, "payload": payload, "preview_token": token}
    if password is not None:
        body["password"] = password
    status, _, answer = _gui_post(env["server"], "/ui/api/ops/commit", body, cookie=cookie or env["cookie"])
    return status, answer


def _commit_ok(env: dict[str, Any], family: str, payload: Any) -> dict[str, Any]:
    """Preview and commit one family with the password, and answer the commit's result."""
    preview = _preview(env, family, payload)
    status, answer = _commit(env, family, payload, preview["preview_token"], password=PASSWORD)
    assert status == 200, answer
    return answer["result"]


def _items(body: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [item for item in body["items"] if item["kind"] == kind]


def _rows(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _context(db_path: Path, home: Path, job: dict[str, Any]) -> kinds.JobContext:
    """The job context the Engine's child builds, without a child: the handler runs in this process."""
    return kinds.JobContext(
        job=dict(job), db_path=Path(db_path), app_home=Path(home), set_step=lambda step: None
    )


def _tty(monkeypatch: pytest.MonkeyPatch, *, typed: str = "y") -> None:
    """A simulated interactive terminal, answering every prompt with ``typed``."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda prompt="": typed)


def _no_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)


def _cli_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the terminal command at a throw-away database and data directory, and answer its database path."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr(cli, "MCP_CONFIG_PATH", tmp_path / "gemini" / "config" / "mcp_config.json")
    return db


# --- the class of every family ---------------------------------------------------------------------------------------

PAYLOADS: dict[str, dict[str, Any]] = {
    "tools.pull": {"tools": ["gitleaks", BROWSER]},
    "embeddings.set": {"provider": "deterministic"},
    "engine.install": {"shortcut": False},
    "engine.uninstall": {},
    "mcp.register": {"client": "codex"},
    "mcp.revoke": {"name": "laptop"},
}
# The two families ADR 0021 §2 adds to this part. Their previews reach a provider, so they are not in PAYLOADS: the
# tests that drive a preview of every family of the part would need a provider to answer. Their own previews and
# commits are `tests/test_remote_embeddings.py`.
REMOTE_PROVIDER_FAMILIES: tuple[str, ...] = ("embeddings.provider_set", "embeddings.provider_remove")


def test_the_families_of_this_part_are_the_ones_adr_0019_gives_it() -> None:
    """The static table: the six Off-machine families of ADR 0019 §2.1 and the two of ADR 0021 §2, and no other
    group holds them."""
    assert set(gui_decisions.OFFMACHINE_FAMILIES) == {
        "tools.pull",
        "embeddings.set",
        "embeddings.provider_set",
        "embeddings.provider_remove",
        "engine.install",
        "engine.uninstall",
        "mcp.register",
        "mcp.revoke",
    }
    assert set(PAYLOADS) | set(REMOTE_PROVIDER_FAMILIES) == set(gui_decisions.OFFMACHINE_FAMILIES)
    for family in (*PAYLOADS, *REMOTE_PROVIDER_FAMILIES):
        assert family in gui_decisions.ALL_FAMILIES
        assert family not in gui_decisions.FAMILIES
        assert family not in gui_decisions.OPERATION_FAMILIES
        assert family not in gui_decisions.SETTINGS_FAMILIES
        assert family not in gui_decisions.MODEL_FAMILIES
        assert family not in gui_decisions.ENGINE_FAMILIES
        assert family in gui_decisions.OPERATION_LABELS
    assert gui_decisions.CLASS_OFFMACHINE in gui_decisions.CLASSES


def test_every_family_of_this_part_is_offmachine(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0019 §2.1: a download, an install or a registration is `offmachine`, and the preview says so."""
    # `mcp.register` previews the `codex` client: its CLI lookup is a seam, so no machine needs `codex` on PATH.
    _fake_client_cli(monkeypatch, _RecordingRunner())
    _seed_mcp_client(env["db"], "laptop", "codex")
    for family, payload in PAYLOADS.items():
        body = _preview(env, family, payload)
        assert body["family"] == family
        assert body["class"] == gui_decisions.CLASS_OFFMACHINE, (family, body)
        assert body["critical"] is True, (family, body)
        assert body["title"], family
        assert body["items"], family


# --- tools.pull: what the confirmation names -------------------------------------------------------------------------

def test_a_pull_of_another_tool_is_refused_while_one_is_queued(env: dict[str, Any]) -> None:
    """One pull is one queued job: a second row's Pull was dropped while the answer named its tool."""
    queued = _commit_ok(env, "tools.pull", {"tools": ["gitleaks"]})
    other = {"tools": [BROWSER]}
    preview = _preview(env, "tools.pull", other)

    status, body = _commit(env, "tools.pull", other, preview["preview_token"], password=PASSWORD)

    assert status == 400, body
    assert f"already queued as {queued['job_id']}" in body["message"]
    repeated = _commit_ok(env, "tools.pull", {"tools": ["gitleaks"]})
    assert repeated["deduplicated"] is True and repeated["job_id"] == queued["job_id"]

def test_the_tools_pull_preview_names_every_image_its_registry_size_and_digest(env: dict[str, Any]) -> None:
    """Every image to download: its registry, its approximate size and its pinned digest, from `tools.json`."""
    body = _preview(env, "tools.pull", {"tools": ["gitleaks", BROWSER]})

    specs = tool_runner.load_tools()
    images = {item["id"]: item for item in _items(body, "image")}
    # gitleaks is present in the fake store, so only the browser is downloaded.
    assert set(images) == {"gitleaks", BROWSER}
    assert images["gitleaks"]["after"] == "skipped"
    assert "already present locally" in images["gitleaks"]["detail"]
    browser = images[BROWSER]
    assert browser["after"] == "downloaded"
    assert "mcr.microsoft.com" in browser["detail"]
    assert specs[BROWSER].image in browser["detail"]
    assert "about 1050 MB" in browser["detail"]
    assert "sha256:480ed4660a817474a498c4d4f8cd58871a6d4354e57aa048d8ed53c3f2cc17f6" in browser["detail"]
    # The dialog lists them from fields, not from the text: what is fetched, from where, how big, against which pin.
    assert browser["download"] is True
    assert browser["source"] == "mcr.microsoft.com"
    assert browser["size_bytes"] == 1050 * 1024 * 1024
    assert browser["digest"] == "sha256:480ed4660a817474a498c4d4f8cd58871a6d4354e57aa048d8ed53c3f2cc17f6"
    assert images["gitleaks"]["download"] is False
    # The pull runs as an Engine job, and the confirmation says so.
    job = _items(body, "job")
    assert [item["id"] for item in job] == ["tools_pull"]
    assert "Engine job" in job[0]["detail"]


def test_the_tools_pull_preview_names_every_asset_its_url_size_and_sha256(env: dict[str, Any]) -> None:
    """Every pinned asset to download: the URL it comes from, its exact length and its SHA-256."""
    body = _preview(env, "tools.pull", {"tools": [BROWSER]})

    specs = tool_runner.load_tools()
    pinned = {(asset.name, asset.platform): asset for asset in specs[BROWSER].assets}
    assets = _items(body, "asset")
    # The axe file and the two wheels of the platform the fake Docker server runs (linux/amd64).
    assert [item["id"] for item in assets] == [
        f"{BROWSER}:axe-core",
        f"{BROWSER}:playwright",
        f"{BROWSER}:greenlet",
    ]
    axe = assets[0]
    assert pinned[("axe-core", "")].url in axe["detail"]
    assert "registry.npmjs.org" in axe["detail"]
    assert f"{pinned[('axe-core', '')].size} bytes" in axe["detail"]
    assert pinned[("axe-core", "")].sha256 in axe["detail"]
    assert axe["download"] is True
    assert axe["source"] == "registry.npmjs.org"
    assert axe["size_bytes"] == pinned[("axe-core", "")].size
    assert axe["digest"] == f"sha256:{pinned[('axe-core', '')].sha256}"
    wheel = assets[1]
    assert "files.pythonhosted.org" in wheel["detail"]
    assert "linux/amd64" in wheel["detail"]
    assert pinned[("playwright", "linux/amd64")].sha256 in wheel["detail"]
    assert any("bytes of pinned assets" in warning for warning in body["warnings"])


def test_the_tools_pull_preview_names_what_is_already_present(env: dict[str, Any]) -> None:
    """An image the store already holds is named as skipped, and no asset is pending when the cache matches."""
    env["fakes"].present = {spec.image for spec in tool_runner.load_tools().values()}
    env["fakes"].assets_present = {"axe-core", "playwright", "greenlet"}

    body = _preview(env, "tools.pull", {"tools": ["gitleaks", BROWSER]})

    images = _items(body, "image")
    assert {item["id"] for item in images} == {"gitleaks", BROWSER}
    assert all(item["after"] == "skipped" for item in images)
    assert _items(body, "asset") == []
    assert body["title"].startswith("Nothing to download")


def test_the_tools_pull_preview_without_assets_names_no_asset(env: dict[str, Any]) -> None:
    """`assets: false` downloads the images and their holders only, and the confirmation says so."""
    body = _preview(env, "tools.pull", {"tools": [BROWSER], "assets": False})

    assert _items(body, "asset") == []
    assert any("pinned assets are not downloaded" in warning for warning in body["warnings"])


def test_the_tools_pull_preview_without_assets_counts_no_asset(env: dict[str, Any]) -> None:
    """`assets: false` downloads no asset, so no asset's size is part of the total the confirmation names."""
    body = _preview(env, "tools.pull", {"tools": [BROWSER], "assets": False})

    assert _items(body, "asset") == []
    # The images are counted; the pinned assets that are not downloaded are not.
    assert "About 1050 MB of images will be downloaded." in body["warnings"]
    assert not any("bytes of pinned assets" in warning for warning in body["warnings"])
    assert any("pinned assets are not downloaded" in warning for warning in body["warnings"])


def test_the_tools_pull_preview_refuses_an_unknown_tool(env: dict[str, Any]) -> None:
    """The command's own refusal, before the password is asked."""
    status, body = _preview_status(env, "tools.pull", {"tools": ["not-a-tool"]})

    assert status == 400
    assert body["error"] == "invalid"
    assert "Unknown tool 'not-a-tool'" in body["message"]
    assert "gitleaks" in body["message"]


def test_the_tools_pull_preview_refuses_without_a_container_runtime(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """No reachable runtime: the command's own refusal, and nothing is downloaded."""
    monkeypatch.setattr(ci_check, "docker_runtime", lambda *args, **kwargs: None)

    status, body = _preview_status(env, "tools.pull", {"tools": ["gitleaks"]})

    assert status == 400
    assert body["message"] == "No container runtime is reachable; cannot pull tool images."


# --- tools.pull: the commit runs the command's own path --------------------------------------------------------------

def test_the_tools_pull_commit_enqueues_the_job_the_terminal_pull_runs(env: dict[str, Any]) -> None:
    """The job's payload is the confirmation's tools and assets, and the handler pulls exactly those images."""
    result = _commit_ok(env, "tools.pull", {"tools": ["gitleaks", BROWSER]})

    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='tools_pull'")[0]
    assert json.loads(job["payload_json"]) == {
        "tools": ["gitleaks", BROWSER],
        "assets": True,
        "trigger": "gui",
    }
    assert job["dedupe_key"] == "tools_pull"
    assert result["job_id"] == job["job_id"]
    assert result["status"] == "STARTED"
    assert result["log_path"].endswith(f"job-{job['job_id']}.log")
    # The Engine was started through the API's own seam, never a real one.
    assert env["engine"].ensures and env["engine"].ensures[0]["home"] == env["home"]

    outcome = tools_pull.tools_pull_handler(_context(env["db"], env["home"], job))
    assert outcome.outcome == kinds.OUTCOME_SUCCEEDED, outcome
    specs = tool_runner.load_tools()
    assert env["fakes"].pulled == [specs[BROWSER].image]
    # The browser's holder is created with its site volume, so only the other present image gets one here.
    assert env["fakes"].holders == ["gitleaks"]
    assert env["fakes"].assets == [(BROWSER, ("axe-core", "playwright", "greenlet"))]
    assert outcome.result["pulled"] == [BROWSER]
    assert outcome.result["skipped"] == ["gitleaks"]


def test_the_tools_pull_job_downloads_what_the_terminal_pull_downloads(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's job and `agimaestro tools pull` pull the same images and the same assets, on twin directories."""
    _commit_ok(env, "tools.pull", {"tools": ["gitleaks", BROWSER]})
    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='tools_pull'")[0]
    tools_pull.tools_pull_handler(_context(env["db"], env["home"], job))
    gui_pulled = list(env["fakes"].pulled)
    gui_assets = list(env["fakes"].assets)
    env["fakes"].pulled.clear()
    env["fakes"].assets.clear()

    twin = tmp_path / "twin"
    twin.mkdir()
    _cli_paths(twin, monkeypatch)
    _tty(monkeypatch, typed="pull 1 tool image(s)")
    cli.tools_command(argparse.Namespace(tools_command="pull", tools=["gitleaks", BROWSER]))

    assert env["fakes"].pulled == gui_pulled
    assert env["fakes"].assets == gui_assets


def test_the_tools_pull_job_reports_a_failed_image_and_keeps_the_others(env: dict[str, Any]) -> None:
    """A failed pull is the job's error, and the images after it are still pulled."""
    specs = tool_runner.load_tools()
    env["fakes"].fail_pull = {specs[BROWSER].image: "docker pull exited 1: denied"}
    _commit_ok(env, "tools.pull", {"tools": ["gitleaks", BROWSER]})
    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='tools_pull'")[0]

    outcome = tools_pull.tools_pull_handler(_context(env["db"], env["home"], job))

    assert outcome.outcome == kinds.OUTCOME_FAILED
    assert "1 tool image(s) could not be pulled" in outcome.error
    assert env["fakes"].holders == ["gitleaks"]


def test_the_tools_pull_job_refuses_an_unknown_tool_without_downloading(env: dict[str, Any]) -> None:
    """The command's own refusal is the job's error, and nothing is pulled."""
    outcome = tools_pull.tools_pull_handler(
        _context(env["db"], env["home"],
                 {"job_id": "JOB-pull", "payload_json": json.dumps({"tools": ["not-a-tool"]}), "wake_count": 0})
    )

    assert outcome.outcome == kinds.OUTCOME_FAILED
    assert "Unknown tool 'not-a-tool'" in outcome.error
    assert env["fakes"].pulled == []


# --- embeddings.set: what the confirmation names ---------------------------------------------------------------------

def _local_plan(monkeypatch: pytest.MonkeyPatch, *, present: bool = False, model: Any = None) -> Any:
    """The runtime, the install plan and the model a `local` answer would use, without touching the machine."""
    chosen = model if model is not None else local_models.model_by_ref("nomic-embed-text:latest")
    runtime = local_models.RuntimeStatus(present=present, base_url="http://127.0.0.1:11434")
    monkeypatch.setattr(cli, "_local_consent_plan", lambda: (runtime, None, chosen))
    return chosen


def test_the_embeddings_set_preview_names_the_provider_and_the_model_it_pulls(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`local`: the provider, and the Ollama model it pulls — its name, its size and its registry."""
    model = _local_plan(monkeypatch)
    monkeypatch.setattr(local_models, "verify_model", lambda *args, **kwargs: (False, "not pulled"))

    body = _preview(env, "embeddings.set", {"provider": "local"})

    assert [item["id"] for item in _items(body, "provider")] == ["local"]
    models = _items(body, "model")
    assert [item["id"] for item in models] == [model.ref]
    assert "Ollama registry" in models[0]["detail"]
    assert f"{model.size_bytes} bytes" in models[0]["detail"]
    assert model.digest in models[0]["detail"]
    assert models[0]["before"] == "not installed"
    assert models[0]["after"] == "pulled and verified"
    assert [item["id"] for item in _items(body, "runtime")] == ["ollama"]


def test_the_embeddings_set_preview_says_when_the_model_is_already_installed(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A model the program pulled and verified before is used as it is, and nothing is downloaded again."""
    model = _local_plan(monkeypatch, present=True)
    monkeypatch.setattr(local_models, "verify_model", lambda *args, **kwargs: (True, ""))

    body = _preview(env, "embeddings.set", {"provider": "local", "model": model.ref})

    models = _items(body, "model")
    assert [item["id"] for item in models] == [model.ref]
    assert "already installed and verified" in models[0]["detail"]
    assert models[0]["before"] == "installed and verified"
    assert models[0]["after"] == "used as it is"
    # Nothing is pulled, so the warning does not claim a pull: it says the installed model is used as it is.
    assert not any("pulled from the Ollama registry" in warning for warning in body["warnings"])
    assert any("already installed and verified" in warning for warning in body["warnings"])


def test_the_embeddings_set_preview_of_the_deterministic_method_downloads_nothing(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`deterministic`: no model, no provider, no key, and nothing is downloaded."""
    monkeypatch.setattr(
        cli, "_local_consent_plan", lambda: pytest.fail("the deterministic method probes no runtime")
    )

    body = _preview(env, "embeddings.set", {"provider": "deterministic"})

    assert [item["id"] for item in _items(body, "provider")] == ["deterministic"]
    assert _items(body, "model") == []
    assert any("no text of a finding leaves this machine" in warning for warning in body["warnings"])


def test_the_embeddings_set_preview_refuses_an_unknown_model(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A model the pinned registry does not know has no digest to verify, so it is refused."""
    _local_plan(monkeypatch)

    status, body = _preview_status(env, "embeddings.set", {"provider": "local", "model": "not-a-model:1"})

    assert status == 400
    assert "Unknown embedding model 'not-a-model:1'" in body["message"]
    assert "nomic-embed-text:latest" in body["message"]


def test_the_embeddings_set_preview_refuses_a_model_for_the_deterministic_method(env: dict[str, Any]) -> None:
    """`model` names the Ollama model a `local` provider pulls; `deterministic` and `remote` take none."""
    status, body = _preview_status(
        env, "embeddings.set", {"provider": "deterministic", "model": "nomic-embed-text:latest"}
    )

    assert status == 400
    assert "'deterministic' and 'remote' take none" in body["message"]


# --- embeddings.set: the commit runs the command's own path ----------------------------------------------------------

def test_the_embeddings_set_commit_records_the_choice_the_terminal_records(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro embeddings set` write the same `app_settings` rows."""
    _local_plan(monkeypatch)
    monkeypatch.setattr(local_models, "verify_model", lambda *args, **kwargs: (False, "not pulled"))
    monkeypatch.setattr(cli, "_install_local", lambda **kwargs: "")

    result = _commit_ok(env, "embeddings.set", {"provider": "local"})

    assert result["choice"] == "local"
    gui_rows = _rows(env["db"], "SELECT setting_key, setting_value FROM app_settings ORDER BY setting_key")

    twin = tmp_path / "twin"
    twin.mkdir()
    twin_db = _cli_paths(twin, monkeypatch)
    _tty(monkeypatch, typed="yes")
    cli._embedding_question()

    assert _rows(twin_db, "SELECT setting_key, setting_value FROM app_settings ORDER BY setting_key") == gui_rows
    assert [row["setting_key"] for row in gui_rows] == ["embedding_model", "embedding_provider"]


def test_the_embeddings_set_commit_of_the_deterministic_method_records_it(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`deterministic` records the choice and downloads nothing, exactly as the terminal's `no` does."""
    result = _commit_ok(env, "embeddings.set", {"provider": "deterministic"})

    assert result["choice"] == "deterministic"
    assert result["provider"] == "deterministic"
    gui_rows = _rows(env["db"], "SELECT setting_key, setting_value FROM app_settings ORDER BY setting_key")

    twin = tmp_path / "twin"
    twin.mkdir()
    twin_db = _cli_paths(twin, monkeypatch)
    _tty(monkeypatch, typed="no")
    cli._embedding_question()

    assert _rows(twin_db, "SELECT setting_key, setting_value FROM app_settings ORDER BY setting_key") == gui_rows


def test_the_embeddings_set_commit_does_not_pull_a_model_that_is_installed(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A model the program pulled and verified before is used as it is: the commit downloads nothing."""
    model = _local_plan(monkeypatch, present=True)
    monkeypatch.setattr(local_models, "verify_model", lambda *args, **kwargs: (True, ""))
    monkeypatch.setattr(
        local_models, "pull_model",
        lambda *args, **kwargs: pytest.fail("a model that is installed and verified is never pulled again"),
    )

    result = _commit_ok(env, "embeddings.set", {"provider": "local", "model": model.ref})

    assert result["choice"] == "local"
    rows = _rows(env["db"], "SELECT setting_value FROM app_settings WHERE setting_key='embedding_model'")
    assert [row["setting_value"] for row in rows] == [f"{model.ref}@{model.digest}"]


def test_the_terminal_embeddings_set_does_not_pull_a_model_that_is_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The terminal's own path checks the verification first too, so a `yes` downloads nothing."""
    model = _local_plan(monkeypatch, present=True)
    monkeypatch.setattr(local_models, "verify_model", lambda *args, **kwargs: (True, ""))
    monkeypatch.setattr(
        local_models, "pull_model",
        lambda *args, **kwargs: pytest.fail("a model that is installed and verified is never pulled again"),
    )
    db = _cli_paths(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="yes")

    document = cli._embedding_question()

    assert document["choice"] == "local"
    rows = _rows(db, "SELECT setting_value FROM app_settings WHERE setting_key='embedding_model'")
    assert [row["setting_value"] for row in rows] == [f"{model.ref}@{model.digest}"]


# --- engine.install and engine.uninstall: what the confirmation names -------------------------------------------------

def test_the_engine_install_preview_names_the_mechanism_the_entry_and_the_environment_names(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The platform mechanism, the task name, the exact command and the environment's names — never its values."""
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(env["home"]))
    monkeypatch.setenv("AGI_MAESTRO_DB", str(env["db"]))

    body = _preview(env, "engine.install", {"shortcut": False})

    platform = _items(body, "platform")
    assert [item["id"] for item in platform] == ["windows"]
    assert "Task Scheduler task named \\AGIMaestro\\Engine" in platform[0]["detail"]
    assert "engine-env.json" in platform[0]["detail"]
    assert "contents are never shown" in platform[0]["detail"]
    entry = _items(body, "entry")
    assert [item["id"] for item in entry] == ["\\AGIMaestro\\Engine"]
    assert "engine run" in entry[0]["detail"]
    environment = _items(body, "environment")
    assert [item["id"] for item in environment] == ["environment"]
    assert "AGI_MAESTRO_HOME" in environment[0]["detail"]
    assert str(env["home"]) not in environment[0]["detail"]  # the names, never the values
    assert _items(body, "shortcut") == []
    assert any("weekly task" in warning for warning in body["warnings"])


def test_the_engine_install_preview_names_the_gui_shortcut_when_asked(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`shortcut: true` names the launcher it creates, and where."""
    body = _preview(env, "engine.install", {"shortcut": True})

    shortcut = _items(body, "shortcut")
    assert [item["id"] for item in shortcut] == ["gui"]
    assert "AGI Maestro.lnk" in shortcut[0]["detail"]
    assert shortcut[0]["after"] == "created"


def test_the_engine_install_preview_names_no_shortcut_where_none_is_created(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """macOS creates no launcher: no shortcut item claims one, and the warning names the command to run instead."""
    _install_platform_fakes(monkeypatch, env["platform"], platform="macos", tmp_path=env["home"])

    body = _preview(env, "engine.install", {"shortcut": True})

    assert _items(body, "shortcut") == []
    assert any(
        "creates no launcher" in warning and "agi_maestro gui" in warning for warning in body["warnings"]
    )


def test_the_engine_install_preview_refuses_a_redirected_data_directory(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command's own refusal: an entry registered from a redirected view would run against a directory no login
    sees."""
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda home=None: str(env["home"] / "redirected"))

    status, body = _preview_status(env, "engine.install", {})

    assert status == 400
    assert "data directory is redirected" in body["message"]


def test_the_engine_uninstall_preview_names_the_entry_it_removes(env: dict[str, Any]) -> None:
    """The platform mechanism, the entry it removes, the GUI shortcut and the stop."""
    body = _preview(env, "engine.uninstall", {})

    assert [item["id"] for item in _items(body, "platform")] == ["windows"]
    assert [item["id"] for item in _items(body, "entry")] == ["\\AGIMaestro\\Engine"]
    assert [item["id"] for item in _items(body, "shortcut")] == ["gui"]
    assert [item["id"] for item in _items(body, "engine")] == ["stop"]
    assert any("comes back only from the terminal" in warning for warning in body["warnings"])
    assert any("environment file" in warning for warning in body["warnings"])


def test_the_login_entry_of_another_installation_is_not_removed(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A computer has one login entry; a second installation has nothing to remove, and says whose it is (ADR 0026)."""
    from agi_maestro import osplatform

    monkeypatch.setattr(osplatform, "autostart_status", lambda entry, **kwargs: {
        "installed": True, "enabled": True, "home": "/other/home", "other_installation": True,
    })

    status, body = _preview_status(env, "engine.uninstall", {})
    assert status in (400, 409), body
    assert "belongs to another installation (/other/home)" in json.dumps(body)
    assert _changes(env["platform"]) == []

    body = _preview(env, "engine.install", {})
    assert "installing replaces it" in body["warnings"][0]


# --- engine.install and engine.uninstall: the commit runs the command's own path --------------------------------------

def _changes(calls: list[str]) -> list[str]:
    """The platform calls that change something: reading whose login entry it is changes nothing."""
    return [call for call in calls if call != "status"]


def test_the_engine_install_commit_installs_what_the_terminal_installs(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro engine install` make the same platform calls, in the same order."""
    result = _commit_ok(env, "engine.install", {"shortcut": False})

    assert result["status"] == "INSTALLED"
    assert result["autostart"]["status"] == "INSTALLED"
    gui_calls = _changes(env["platform"])
    env["platform"].clear()

    twin = tmp_path / "twin"
    twin.mkdir()
    _cli_paths(twin, monkeypatch)
    _tty(monkeypatch, typed="install engine")
    cli._engine_install()

    assert _changes(env["platform"]) == gui_calls
    assert gui_calls == ["install", "weekly", "ensure"]


def test_the_engine_install_commit_creates_the_shortcut_when_asked(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`shortcut: true` creates the launcher, exactly as the terminal's own yes does."""
    result = _commit_ok(env, "engine.install", {"shortcut": True})

    assert result["gui_launcher"]["status"] == "INSTALLED"
    assert "launcher" in env["platform"]


@pytest.mark.parametrize("platform", ["linux", "macos"])
def test_the_engine_install_commit_writes_the_entry_before_the_engine_stops(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    """The GUI's install never waits for the stop: the entry is written whole, then the detached helper restarts.

    The request is served by the very Engine a waiting stop would end, so the family installs the entry first and
    hands the stop and the start to the helper `engine.restart` uses (ADR 0019 §2.1).
    """
    _install_platform_fakes(monkeypatch, env["platform"], platform=platform, tmp_path=env["home"])

    result = _commit_ok(env, "engine.install", {"shortcut": False})

    assert result["status"] == "INSTALLED"
    assert result["autostart"]["status"] == "INSTALLED"
    # One ordered list: the entry is installed, and only then is the stop handed to the helper.
    assert _changes(env["platform"]) == ["install", "restart"]
    # Nothing waited for the Engine to stop, and the supervised Engine was not waited for either.
    assert env["engine"].stops == []
    assert env["engine"].restarts == [{"home": env["home"], "db_path": env["db"]}]
    assert result["engine"]["status"] == "RESTARTING"


def test_the_engine_uninstall_commit_removes_the_entry_before_the_engine_stops(env: dict[str, Any]) -> None:
    """The GUI's removal never waits for the stop: the entry and the launcher go first, the stop is written last."""
    result = _commit_ok(env, "engine.uninstall", {})

    assert result["status"] == "REMOVED"
    assert _changes(env["platform"]) == ["uninstall", "launcher-remove", "tray-remove", "stop"]
    # The stop is the Engine's own control seam, written without waiting: the answer reaches the browser first.
    assert env["engine"].stops == [{"home": env["home"], "wait": False}]
    assert result["engine"]["stopped"] is False


def test_the_engine_uninstall_commit_removes_what_the_terminal_removes(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro engine uninstall` make the same platform calls, in the same order.

    The stop is the one difference the GUI needs: it is written without waiting, so the answer reaches the browser
    before the Engine that serves it stops, while the terminal waits for the Engine.
    """
    result = _commit_ok(env, "engine.uninstall", {})

    assert result["status"] == "REMOVED"
    assert result["engine"]["stopped"] is False
    gui_calls = _changes(env["platform"])
    env["platform"].clear()

    twin = tmp_path / "twin"
    twin.mkdir()
    _cli_paths(twin, monkeypatch)
    _tty(monkeypatch, typed="uninstall engine")
    cli._engine_uninstall()

    assert _changes(env["platform"]) == gui_calls
    assert gui_calls == ["uninstall", "launcher-remove", "tray-remove", "stop"]
    # The GUI's stop is the Engine's own control seam and does not wait; the terminal's waits for the Engine.
    assert env["engine"].stops == [{"home": env["home"], "wait": False}]


def test_the_shared_install_helper_returns_the_unsupported_document_without_printing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The helper answers the document and writes nothing: the command prints it and refuses."""
    db = _cli_paths(tmp_path, monkeypatch)
    _install_platform_fakes(monkeypatch, [], platform="linux", tmp_path=tmp_path)
    monkeypatch.setattr(
        osplatform, "autostart_install",
        lambda entry, **kwargs: {"status": "UNSUPPORTED", "reason": "no user systemd instance"},
    )
    entry = osplatform.autostart_entry(tmp_path)
    plan = osplatform.autostart_plan(entry)

    document = cli.install_engine_autostart(entry, plan, home=tmp_path, db_path=db, wait_stop=False)

    assert document["status"] == "UNSUPPORTED"
    assert document["autostart"]["reason"] == "no user systemd instance"
    assert capsys.readouterr().out == ""


def test_the_engine_install_command_prints_the_unsupported_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`engine install --json` prints the document the helper returned, then refuses with exit 4."""
    _cli_paths(tmp_path, monkeypatch)
    _install_platform_fakes(monkeypatch, [], platform="linux", tmp_path=tmp_path)
    monkeypatch.setattr(
        osplatform, "autostart_install",
        lambda entry, **kwargs: {"status": "UNSUPPORTED", "reason": "no user systemd instance"},
    )
    monkeypatch.setattr(cli, "JSON_MODE", True)
    _tty(monkeypatch, typed="install engine")

    with pytest.raises(SystemExit) as raised:
        cli._engine_install()

    assert raised.value.code == cli_exit.REFUSED == 4
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "UNSUPPORTED"
    assert payload["autostart"]["reason"] == "no user systemd instance"


# --- mcp.register and mcp.revoke: what the confirmation names --------------------------------------------------------

def _seed_mcp_client(db_path: Path, name: str, kind: str) -> str:
    """One active MCP client row, and the token it was issued."""
    _, token = mcp_auth.issue_token(db_path, name=name, kind=kind)
    return token


def _fake_client_cli(monkeypatch: pytest.MonkeyPatch, runner_: _RecordingRunner) -> None:
    monkeypatch.setattr(cli, "MCP_CLIENT_RUNNER", runner_)
    monkeypatch.setattr(cli, "MCP_CLIENT_WHICH", lambda name: f"/opt/bin/{name}")


def test_the_mcp_register_preview_names_the_client_the_file_and_the_token(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client program, the configuration file it writes into, and that a bearer token is created there."""
    _fake_client_cli(monkeypatch, _RecordingRunner())

    body = _preview(env, "mcp.register", {"client": "codex"})

    client = _items(body, "client")
    assert [item["id"] for item in client] == ["codex"]
    assert "agi-maestro" in client[0]["detail"]
    config = _items(body, "config")
    assert [item["id"] for item in config] == ["the Codex configuration"]
    assert "belongs to another program" in config[0]["detail"]
    token = _items(body, "token")
    assert [item["id"] for item in token] == ["token"]
    assert mcp_auth.ENV_TOKEN in token[0]["detail"]
    assert "never shown" in token[0]["detail"]
    commands = _items(body, "command")
    assert commands and "/opt/bin/codex" in commands[0]["detail"]
    assert "<token>" in commands[0]["detail"]
    assert "agm_" not in json.dumps(body)


def test_the_mcp_register_preview_names_the_antigravity_configuration_path(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Antigravity client's file is a path, and the confirmation shows it: registering edits another program."""
    monkeypatch.setattr(cli, "MCP_CONFIG_PATH", env["home"] / "gemini" / "config" / "mcp_config.json")

    body = _preview(env, "mcp.register", {"client": "antigravity"})

    config = _items(body, "config")
    assert [item["id"] for item in config] == [str(cli.MCP_CONFIG_PATH)]
    assert str(cli.MCP_CONFIG_PATH) in config[0]["detail"]


def test_the_mcp_register_preview_refuses_the_generic_client(env: dict[str, Any]) -> None:
    """The `generic` client's token is shown once, and the GUI never shows a secret."""
    status, body = _preview_status(env, "mcp.register", {"client": "generic"})

    assert status == 400
    assert "never shows a secret" in body["message"]
    assert "mcp register --client generic" in body["message"]


def test_the_mcp_register_preview_refuses_a_client_cli_that_is_not_installed(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command's own refusal, before a token is issued."""
    monkeypatch.setattr(cli, "MCP_CLIENT_WHICH", lambda name: None)

    status, body = _preview_status(env, "mcp.register", {"client": "claude-code"})

    assert status == 400
    assert "claude" in body["message"]
    assert mcp_auth.list_clients(env["db"]) == []


def _masked_argvs(argvs: list[list[str]], home: Path) -> list[list[str]]:
    """The client argv with the token and the data directory masked: two runs differ only in those two."""
    masked: list[list[str]] = []
    for argv in argvs:
        masked.append(
            [
                re.sub(r"agm_[A-Za-z0-9_-]+", "<token>", part).replace(str(home), "<home>")
                for part in argv
            ]
        )
    return masked


def test_the_mcp_register_commit_writes_what_the_terminal_writes(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro mcp register` run the same client argv, and neither answer carries a token."""
    runner_ = _RecordingRunner()
    _fake_client_cli(monkeypatch, runner_)

    result = _commit_ok(env, "mcp.register", {"client": "codex"})

    assert result["client"] == "codex"
    assert result["server_name"] == "agi-maestro"
    assert "token" not in result
    gui_argvs = _masked_argvs(runner_.argvs, env["home"])
    assert len(gui_argvs) == 2
    assert gui_argvs[0] == ["/opt/bin/codex", "mcp", "remove", "agi-maestro"]
    assert gui_argvs[1][:4] == ["/opt/bin/codex", "mcp", "add", "agi-maestro"]
    assert "AGI_MAESTRO_MCP_TOKEN=<token>" in gui_argvs[1]
    gui_rows = [(row["name"], row["kind"]) for row in mcp_auth.list_clients(env["db"])]
    assert gui_rows == [("codex", "codex")]
    runner_.calls.clear()

    twin = tmp_path / "twin"
    twin.mkdir()
    twin_db = _cli_paths(twin, monkeypatch)
    _tty(monkeypatch, typed="y")
    cli.mcp_register_command("codex")

    assert _masked_argvs(runner_.argvs, twin) == gui_argvs
    assert [(row["name"], row["kind"]) for row in mcp_auth.list_clients(twin_db)] == gui_rows


def test_the_mcp_register_commit_revokes_the_token_when_the_write_fails(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed write revokes the token it just issued, and the answer carries no token."""
    _fake_client_cli(monkeypatch, _RecordingRunner(fail_on="add", stderr="the client refused the entry"))

    status, answer = _commit(env, "mcp.register", {"client": "codex"},
                             _preview(env, "mcp.register", {"client": "codex"})["preview_token"],
                             password=PASSWORD)

    assert status == 400
    assert "revoked again" in answer["message"]
    assert "agm_" not in json.dumps(answer)
    rows = mcp_auth.list_clients(env["db"])
    assert len(rows) == 1 and rows[0]["revoked_at"] is not None


def test_the_mcp_revoke_preview_names_the_token_that_stops_working(env: dict[str, Any]) -> None:
    """The client, its programs and the ids of the rows whose tokens stop working — never the token."""
    token = _seed_mcp_client(env["db"], "laptop", "codex")

    body = _preview(env, "mcp.revoke", {"name": "laptop"})

    client = _items(body, "client")
    assert [item["id"] for item in client] == ["laptop"]
    assert "codex" in client[0]["detail"]
    tokens = _items(body, "token")
    assert [item["id"] for item in tokens] == ["token"]
    assert "stop working at once" in tokens[0]["detail"]
    assert "MCPC-" in tokens[0]["detail"]
    assert token not in json.dumps(body)
    assert any("--remove-config" in warning for warning in body["warnings"])


def test_the_mcp_revoke_preview_refuses_a_name_with_no_active_token(env: dict[str, Any]) -> None:
    """There is no token to revoke, so the confirmation would claim one: `400 invalid`."""
    status, body = _preview_status(env, "mcp.revoke", {"name": "nobody"})

    assert status == 400
    assert "No active MCP client is named 'nobody'" in body["message"]


def test_the_mcp_revoke_commit_revokes_what_the_terminal_revokes(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro mcp revoke` revoke the same row, and the token stops working."""
    token = _seed_mcp_client(env["db"], "laptop", "codex")

    result = _commit_ok(env, "mcp.revoke", {"name": "laptop"})

    assert result["revoked"] == 1
    assert mcp_auth.authenticate(env["db"], token) is None

    twin = tmp_path / "twin"
    twin.mkdir()
    twin_db = _cli_paths(twin, monkeypatch)
    twin_token = _seed_mcp_client(twin_db, "laptop", "codex")
    cli.mcp_revoke_command("laptop")

    assert mcp_auth.authenticate(twin_db, twin_token) is None
    assert [(row["name"], row["revoked_at"] is not None) for row in mcp_auth.list_clients(twin_db)] == [
        ("laptop", True)
    ]


# --- no secret anywhere ----------------------------------------------------------------------------------------------

def test_no_answer_of_this_part_carries_a_secret(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """The MCP token and the Engine's token never appear in a preview, a commit answer, a job result or a log."""
    _fake_client_cli(monkeypatch, _RecordingRunner())
    _local_plan(monkeypatch)
    monkeypatch.setattr(local_models, "verify_model", lambda *args, **kwargs: (False, "not pulled"))
    monkeypatch.setattr(cli, "_install_local", lambda **kwargs: "")
    _seed_mcp_client(env["db"], "laptop", "codex")
    engine_token = api.read_token(env["home"])
    assert engine_token

    answers: list[Any] = []
    for family, payload in PAYLOADS.items():
        preview = _preview(env, family, payload)
        answers.append(preview)
        status, answer = _commit(env, family, payload, preview["preview_token"], password=PASSWORD)
        assert status == 200, (family, answer)
        answers.append(answer)
    # The registration's own token: the row's hash is stored, and the token is nowhere in any answer.
    issued = [row for row in mcp_auth.list_clients(env["db"]) if row["name"] == "codex"]
    assert issued and issued[0]["revoked_at"] is None
    job = _rows(env["db"], "SELECT * FROM engine_jobs WHERE kind='tools_pull'")[0]
    outcome = tools_pull.tools_pull_handler(_context(env["db"], env["home"], job))
    answers.append(outcome.result)
    answers.append([fields for _, fields in env["log"]])

    text = json.dumps(answers, default=str)
    assert engine_token not in text
    assert "agm_" not in text
    assert "agm_engine_" not in text
    assert mcp_auth.ENV_TOKEN in text  # the variable's name is named; its value never is


# --- the password ----------------------------------------------------------------------------------------------------

def test_the_password_is_required_for_every_family(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR 0019 §2.1: an `offmachine` family asks for the GUI password, and a missing one is `401`."""
    _fake_client_cli(monkeypatch, _RecordingRunner())
    laptop = _seed_mcp_client(env["db"], "laptop", "codex")
    previews = {family: _preview(env, family, payload) for family, payload in PAYLOADS.items()}
    for family, payload in PAYLOADS.items():
        status, answer = _commit(env, family, payload, previews[family]["preview_token"])
        assert status == 401, (family, answer)
        assert answer["error"] == "password_required", family
    # Nothing was done by any of them.
    assert _rows(env["db"], "SELECT job_id FROM engine_jobs WHERE kind='tools_pull'") == []
    assert _changes(env["platform"]) == []
    assert env["fakes"].pulled == []
    # The token the previews named is still valid: no family ran without the password.
    assert mcp_auth.authenticate(env["db"], laptop) is not None

    for family, payload in PAYLOADS.items():
        status, answer = _commit(env, family, payload, previews[family]["preview_token"], password=PASSWORD)
        assert status == 200, (family, answer)


def test_a_wrong_password_is_refused_and_counted(env: dict[str, Any]) -> None:
    """A wrong password is the sign-in's own refusal, and it counts toward the same persisted lock."""
    preview = _preview(env, "engine.install", {"shortcut": False})

    status, answer = _commit(env, "engine.install", {"shortcut": False}, preview["preview_token"],
                             password="wrong-password")

    assert status == 403
    assert answer["error"] == "wrong_password"
    assert gui_auth.attempts_left(env["home"]) == gui_auth.MAX_ATTEMPTS - 1
    assert _changes(env["platform"]) == []


def test_the_bearer_token_alone_reaches_no_family_of_this_part(env: dict[str, Any]) -> None:
    """The bearer token never reaches an operation route: a session is what a family needs."""
    token = api.read_token(env["home"])
    assert token

    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": "tools.pull", "payload": {"tools": ["gitleaks"]}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert status == 401
    assert body["error"] == "A GUI session is required."


# --- the terminal's human-only gate is unchanged ---------------------------------------------------------------------

TERMINAL_COMMANDS: tuple[tuple[str, list[str]], ...] = (
    ("tools pull", ["tools", "pull", "--tool", "gitleaks"]),
    ("embeddings set", ["embeddings", "set"]),
    ("engine install", ["engine", "install"]),
    ("engine uninstall", ["engine", "uninstall"]),
    ("mcp register", ["mcp", "register", "--client", "codex"]),
)


@pytest.mark.parametrize("label,argv", TERMINAL_COMMANDS)
def test_the_terminal_keeps_its_human_only_gate(
    label: str, argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No TTY is exit 3 and nothing happens, exactly as before the GUI had a route for the same command."""
    _cli_paths(tmp_path, monkeypatch)
    _no_tty(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    # `mcp register` builds its plan before the gate asks for a terminal: the client CLI lookup is a seam, so the
    # gate is what refuses on a machine without `codex`, not a missing program.
    monkeypatch.setattr(cli, "MCP_CLIENT_WHICH", lambda name: f"/opt/bin/{name}")
    monkeypatch.setattr(tool_runner, "pull_image",
                        lambda *args, **kwargs: pytest.fail("nothing may be pulled without a terminal"))
    monkeypatch.setattr(osplatform, "autostart_install",
                        lambda *args, **kwargs: pytest.fail("nothing may be installed without a terminal"))
    monkeypatch.setattr(mcp_auth, "issue_token",
                        lambda *args, **kwargs: pytest.fail("no token may be issued without a terminal"))

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3, label


@pytest.mark.parametrize("label,argv", TERMINAL_COMMANDS)
def test_the_terminal_keeps_its_advisor_refusal(
    label: str, argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The advisor role is refused before anything else, exactly as before."""
    _cli_paths(tmp_path, monkeypatch)
    _tty(monkeypatch, typed="y")
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(tool_runner, "pull_image",
                        lambda *args, **kwargs: pytest.fail("the advisor must never pull an image"))
    monkeypatch.setattr(osplatform, "autostart_install",
                        lambda *args, **kwargs: pytest.fail("the advisor must never install the Engine"))
    monkeypatch.setattr(mcp_auth, "issue_token",
                        lambda *args, **kwargs: pytest.fail("the advisor must never issue a token"))

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3, label


def test_the_mcp_clients_read_names_every_client_and_never_a_token(tmp_path: Path) -> None:
    """`GET /api/v1/mcp/clients` is `mcp_auth.list_clients`: the public columns, no token and no hash."""
    from agi_maestro import db as db_module
    from agi_maestro import mcp_auth
    from agi_maestro.engine.api import EngineApi

    db_path = tmp_path / "state.sqlite"
    db_module.initialize(db_path, backup=False)
    _client_id, token = mcp_auth.issue_token(db_path, name="desk", kind="claude-code")
    document = EngineApi(home=tmp_path, db_path=db_path).mcp_clients_document()

    assert [row["name"] for row in document["clients"]] == ["desk"]
    text = json.dumps(document)
    assert "token_hash" not in text
    assert token not in text
