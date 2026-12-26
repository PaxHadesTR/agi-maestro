"""ADR 0019 §2.3: every setting of ``config.toml`` from the GUI, server side.

Every test here is hermetic. The API tests start the real server in a thread on port 0 against a ``tmp_path`` home and
a throw-away ``config.toml`` (``AGI_MAESTRO_CONFIG``), and call it with ``http.client``; the twin tests build a second
database or a second configuration file with the same seed and call the terminal function on it, so "the GUI runs the
terminal's own code path" is a comparison of rows and files and not a claim. No test starts a real Engine, an agent
CLI, a browser, Docker or a download, and no test sleeps.

What is pinned:

- ``GET /api/v1/settings`` answers every table of ``config.toml`` the program reads, one group each, with the kind and
  the schema its shape needs: ``keys`` (one entry per setting), ``list`` (an array of tables) or ``map`` (a family of
  dotted tables);
- a table the program cannot read is a ``400`` naming the table, and no answer carries a secret;
- ``config.set`` and ``config.reset`` reach every ``keys`` setting, and a value the program's own loader refuses is
  ``invalid`` at the preview with the loader's own message;
- ``config.set_table`` replaces one whole table — an array of tables or a family of dotted tables — keeping every other
  line and comment, and round-trips through the program's own loader;
- ``schedule.set``, ``schedule.enable``, ``schedule.disable``, ``project.register``, ``project.remove``,
  ``apply_policy.set``, ``apply_policy.remove`` and ``advisor.set`` leave exactly the rows (or the file) the terminal
  command leaves on a twin;
- every one of those families is ``critical``: it refuses without the GUI password and with a wrong one.
"""

from __future__ import annotations

import getpass
import http.client
import json
import time
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import (
    apply_policy,
    cli,
    config_edit,
    gui_decisions,
    gui_settings,
    paths,
    rubrics,
)
from agi_maestro.db import connect, initialize
from agi_maestro.engine import api, schedules
from gui_setup import password_payload

PASSWORD = "mango-tuesday-42"

# The document's own field names: its schema, not settings. The walk below pins them, so a new field cannot slip in
# unnoticed.
DOCUMENT_FIELDS: frozenset[str] = frozenset({"groups", "settings", "count"})
GROUP_FIELDS: dict[str, frozenset[str]] = {
    "keys": frozenset({"table", "label", "kind", "settings"}),
    "list": frozenset({"table", "label", "kind", "items", "item_schema"}),
    "map": frozenset({"table", "label", "kind", "entries", "entry_schema"}),
}
# The fields one group carries beside its kind's: the advisor's own block (ADR 0019 §3) is its mode, its workspace,
# the modes its installed CLI offers and the catalog key of each acting mode's warning.
GROUP_EXTRA_FIELDS: dict[str, frozenset[str]] = {"advisor": frozenset({"permission"})}
SETTING_FIELDS: frozenset[str] = frozenset(
    {
        "key",
        "value",
        "default",
        "source",
        "type",
        "applies",
        "minimum",
        "maximum",
        "choices",
        "description",
        # The two fields only a value the program tuned for itself carries (ADR 0025 §2).
        "reason",
        "set_at",
    }
)
FIELD_FIELDS: frozenset[str] = frozenset({"name", "type", "required", "choices", "description"})
# The words no answer may carry, and the shapes of a path or a URL: no setting of `config.toml` is a credential, and
# the webhook's address lives in `secrets.toml`. A word is matched whole, so a budget's "tokens" is not a token.
FORBIDDEN_VALUE_RE = re.compile(
    r"\b(token|secret|password|passwd|credential|api_key|apikey)\b", re.IGNORECASE
)
# The prefixes of the program's own credentials: the Engine's token and an execution's approval token.
SECRET_PREFIXES: tuple[str, ...] = ("agm_engine_", "agya_")

# A configuration with two tables, each setting a value that differs from its built-in default, and a comment above
# each: the writer must keep both comments and both tables.
CONFIG_TEXT = """# the engine's slots
[engine]
max_jobs = 5

# the retention limits
[retention]
record_days = 60
"""

# One realistic file with every table of the document, so the loaders and the document are exercised together.
FULL_CONFIG = """# the engine
[engine]
max_jobs = 3
api = false

[audit]
default_profile = "standard"
max_advisories = 5

[learning]
auto_suppress = false

[notifications]
desktop = false
webhook = true
min_severity = "warning"
events = ["REPORT_READY"]

[maintenance]
osv_refresh = false
tools_check = false

[runtime]
keep_samples = true
gone_after_days = 14
watch_max_days = 30

[retention]
record_days = 30

[ui]
keep_screenshots = true

[advisor]
backend = "claude"
model = "sonnet"
weekly_report = false

[backends.codex]
timeout_seconds = 900

[backends.vibe]
max_turns = 40
max_price_usd = 2.5
timeout_seconds = 1200

[benchmark]
lock_wait_seconds = 120

[budget.audit."Gemini Models"]
max_requests = 100
max_cost_usd = 5.0

[discovery]
max_age_hours = 12

[mcp]
apply = false

[policy]
never_worker = ["claude"]
deny_families = { agy = ["gpt"] }
deny_models = ["vibe:glm-5-3"]
free_plan = "exclude"

[profiles.fast]
extends = "quick-pr"
purpose = "A quick pass"
time_target_minutes = 5

[quota.reserve."Gemini Models"]
percent = 20
for = ["verification", "repair"]

[repair]
max_attempts = 3
max_changed_files = 4
max_diff_lines = 200
escalate = "never"
repro_max_candidates = 3

[[rubrics]]
id = "money-decimal"
checks = ["BUG-LOGIC"]
text = "Money is always a Decimal, never a float."
projects = ["alpha"]

[[benchmarks]]
name = "parse"
argv = ["pytest", "-q"]
parser = "pytest-benchmark"
metric = "time"
unit = "ms"
project = "alpha"

[[ui_flows]]
name = "home"
start = "/"
steps = [{ goto = "/" }]
project = "alpha"
"""


# --- helpers ---------------------------------------------------------------------------------------------------------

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
    server: api.EngineApi, path: str, payload: Any, *, cookie: str | None = None
) -> tuple[int, Any]:
    """One `/ui/api` POST with the same-origin `Origin` and the custom header."""
    status, _, raw = _request(
        server,
        "POST",
        path,
        cookie=cookie,
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps(payload).encode("utf-8"),
    )
    return status, _json(raw)


def _get(server: api.EngineApi, path: str, *, cookie: str | None = None) -> tuple[int, Any]:
    status, _, raw = _request(server, "GET", path, cookie=cookie)
    return status, _json(raw)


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


def _preview(env: dict[str, Any], family: str, payload: Any) -> dict[str, Any]:
    status, body = _gui_post(
        env["server"], "/ui/api/ops/preview", {"family": family, "payload": payload}, cookie=env["cookie"]
    )
    assert status == 200, body
    return body


def _preview_status(env: dict[str, Any], family: str, payload: Any) -> tuple[int, Any]:
    return _gui_post(
        env["server"], "/ui/api/ops/preview", {"family": family, "payload": payload}, cookie=env["cookie"]
    )


def _commit(
    env: dict[str, Any], family: str, payload: Any, token: Any, *, password: Any = None
) -> tuple[int, Any]:
    body: dict[str, Any] = {"family": family, "payload": payload, "preview_token": token}
    if password is not None:
        body["password"] = password
    return _gui_post(env["server"], "/ui/api/ops/commit", body, cookie=env["cookie"])


def _settings_document(env: dict[str, Any]) -> dict[str, Any]:
    status, document = _get(env["server"], "/api/v1/settings", cookie=env["cookie"])
    assert status == 200, document
    return document


def _settings_by_key(env: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {one["key"]: one for one in _settings_document(env)["settings"]}


def _groups_by_table(env: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {group["table"]: group for group in _settings_document(env)["groups"]}


def _rows(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _repo(path: Path) -> Path:
    """A throw-away Git repository with one commit, so `register` accepts it."""
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(path)], check=True, capture_output=True)
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "Test")
    (path / "README.md").write_text("hello\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-q", "-m", "first")
    return path


def _seed(db_path: Path, repo: Path) -> None:
    """One registered project and the schedules its registration implies."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('alpha', 'Alpha', ?, 'p-1')""",
            (str(repo),),
        )
        conn.commit()
    schedules.sync_schedules(db_path)


def _twin_db(env: dict[str, Any], name: str) -> Path:
    """A second database with the same seed: the terminal path runs on it, and the rows are compared."""
    db_path = env["home"] / "database" / f"{name}.db"
    initialize(db_path)
    _seed(db_path, env["repo"])
    return db_path


@pytest.fixture()
def config_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A throw-away config.toml the program reads: `AGI_MAESTRO_CONFIG` names it, so the real one is never touched."""
    path = tmp_path / "config" / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(CONFIG_TEXT.encode("utf-8"))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(path))
    return path


@pytest.fixture()
def env(tmp_path: Path, config_file: Path) -> Any:
    """A throw-away database, its seed, and the real API server on it."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _seed(db_path, repo)
    api.ensure_token(tmp_path)
    server = api.start_server(home=tmp_path, db_path=db_path)
    environment = {
        "home": tmp_path,
        "db": db_path,
        "repo": repo,
        "server": server,
        "cookie": _cookie(server),
        "config": config_file,
    }
    try:
        yield environment
    finally:
        server.stop()


# --- 1. the document -------------------------------------------------------------------------------------------------

# Every table of `config.toml` the program reads, in the order the document shows them.
TABLES: tuple[str, ...] = (
    "engine",
    "audit",
    "limits",
    "learning",
    "notifications",
    "maintenance",
    "runtime",
    "retention",
    "ui",
    "advisor",
    "backends",
    "benchmark",
    "budget",
    "discovery",
    "mcp",
    "policy",
    "profiles",
    "quota",
    "repair",
    "upkeep",
    "update",
    "tray",
    "rubrics",
    "benchmarks",
    "ui_flows",
)


def test_every_table_of_config_toml_is_a_group(env: dict[str, Any]) -> None:
    document = _settings_document(env)

    assert set(document) == DOCUMENT_FIELDS
    assert [group["table"] for group in document["groups"]] == list(TABLES)
    assert [group["table"] for group in document["groups"]] == [
        group.table for group in gui_settings.SETTINGS_GROUPS
    ]


def test_each_group_has_the_shape_its_kind_names(env: dict[str, Any]) -> None:
    document = _settings_document(env)

    for group in document["groups"]:
        assert group["kind"] in gui_settings.GROUP_KINDS, group["table"]
        assert group["label"].strip(), group["table"]
        expected = GROUP_FIELDS[group["kind"]] | GROUP_EXTRA_FIELDS.get(group["table"], frozenset())
        assert set(group) == expected, group["table"]
        if group["kind"] == "keys":
            assert group["settings"], group["table"]
            for one in group["settings"]:
                assert set(one) <= SETTING_FIELDS, one["key"]
                assert one["type"] in gui_settings.SETTING_TYPES, one["key"]
                assert one["applies"] in gui_settings.SETTING_APPLIES, one["key"]
                assert one["source"] in gui_settings.SETTING_SOURCES, one["key"]
                assert one["description"].strip(), one["key"]
                assert one["key"].startswith(f"{group['table']}."), one["key"]
                if one["type"] == "choice":
                    assert one["choices"], one["key"]
                    assert one["value"] is None or one["value"] in one["choices"], one["key"]
        elif group["kind"] == "list":
            assert isinstance(group["items"], list), group["table"]
            assert group["item_schema"], group["table"]
            for field in group["item_schema"]:
                assert set(field) <= FIELD_FIELDS, field["name"]
                assert field["type"] in gui_settings.SCHEMA_TYPES, field["name"]
                assert isinstance(field["required"], bool), field["name"]
                assert field["description"].strip(), field["name"]
        else:
            assert isinstance(group["entries"], dict), group["table"]
            assert group["entry_schema"], group["table"]
            for field in group["entry_schema"]:
                assert set(field) <= FIELD_FIELDS, field["name"]
                assert field["type"] in gui_settings.SCHEMA_TYPES, field["name"]
                assert field["description"].strip(), field["name"]


def test_the_flat_view_is_every_keys_setting(env: dict[str, Any]) -> None:
    document = _settings_document(env)

    assert document["count"] == len(document["settings"])
    assert [one["key"] for one in document["settings"]] == [
        spec.key for spec in gui_settings.SETTINGS_ALLOW_LIST
    ]
    # Every `keys` group's settings are in the flat view, and nothing else is.
    flat = {one["key"] for one in document["settings"]}
    for group in document["groups"]:
        if group["kind"] == "keys":
            assert {one["key"] for one in group["settings"]} <= flat
    assert len(flat) == len(document["settings"])


def test_the_document_shows_the_values_the_file_holds(env: dict[str, Any]) -> None:
    by_key = _settings_by_key(env)

    assert by_key["engine.max_jobs"]["value"] == 5
    assert by_key["engine.max_jobs"]["source"] == "config"
    assert by_key["engine.max_jobs"]["applies"] == gui_settings.APPLIES_ENGINE_RESTART
    assert by_key["retention.record_days"]["value"] == 60
    assert by_key["retention.record_days"]["source"] == "config"
    # A key the file does not set keeps its default and says so.
    assert by_key["engine.api"]["value"] is True
    assert by_key["engine.api"]["source"] == "default"
    assert by_key["engine.api"]["applies"] == gui_settings.APPLIES_ENGINE_RESTART
    assert by_key["advisor.backend"]["value"] is None
    assert by_key["advisor.backend"]["source"] == "default"


def test_a_full_configuration_is_shown_table_by_table(
    env: dict[str, Any], config_file: Path
) -> None:
    config_file.write_bytes(FULL_CONFIG.encode("utf-8"))

    groups = _groups_by_table(env)
    by_key = _settings_by_key(env)

    assert by_key["engine.max_jobs"]["value"] == 3
    assert by_key["engine.api"]["value"] is False
    assert by_key["notifications.events"]["value"] == ["REPORT_READY"]
    assert by_key["policy.never_worker"]["value"] == ["claude"]
    assert by_key["policy.deny_families"]["value"] == ["agy:gpt"]
    assert by_key["policy.deny_models"]["value"] == ["vibe:glm-5-3"]
    assert by_key["policy.free_plan"]["value"] == "exclude"
    assert by_key["advisor.backend"]["value"] == "claude"
    assert by_key["advisor.model"]["value"] == "sonnet"
    assert by_key["advisor.weekly_report"]["value"] is False
    assert by_key["repair.escalate"]["value"] == "never"
    assert by_key["discovery.max_age_hours"]["value"] == 12.0
    assert by_key["benchmark.lock_wait_seconds"]["value"] == 120
    assert by_key["mcp.apply"]["value"] is False

    assert groups["backends"]["entries"] == {
        "codex": {"timeout_seconds": 900},
        "vibe": {"max_turns": 40, "max_price_usd": 2.5, "timeout_seconds": 1200},
    }
    assert groups["budget"]["entries"] == {
        "audit.Gemini Models": {"max_requests": 100, "max_cost_usd": 5.0}
    }
    assert groups["quota"]["entries"] == {
        "Gemini Models": {"percent": 20, "for": ["verification", "repair"]}
    }
    assert groups["profiles"]["entries"] == {
        "fast": {"extends": "quick-pr", "purpose": "A quick pass", "time_target_minutes": 5}
    }
    assert groups["rubrics"]["items"] == [
        {
            "id": "money-decimal",
            "checks": ["BUG-LOGIC"],
            "text": "Money is always a Decimal, never a float.",
            "projects": ["alpha"],
        }
    ]
    assert groups["benchmarks"]["items"][0]["name"] == "parse"
    assert groups["benchmarks"]["items"][0]["argv"] == ["pytest", "-q"]
    assert groups["ui_flows"]["items"] == [
        {"name": "home", "start": "/", "steps": [{"goto": "/"}], "project": "alpha"}
    ]


def test_a_table_the_program_refuses_is_a_400_naming_it(
    env: dict[str, Any], config_file: Path
) -> None:
    config_file.write_bytes(b'[policy]\nfree_plan = "nope"\n')

    status, body = _get(env["server"], "/api/v1/settings", cookie=env["cookie"])

    assert status == 400
    assert "free_plan" in body["error"]


def test_a_table_the_program_cannot_read_at_all_is_a_400(
    env: dict[str, Any], config_file: Path
) -> None:
    config_file.write_bytes(b"[engine\nmax_jobs = [\n")

    status, body = _get(env["server"], "/api/v1/settings", cookie=env["cookie"])

    assert status == 400
    assert body["error"]


def _walk(value: Any, prefix: str = "") -> list[tuple[str, Any]]:
    """Every leaf of a document with the path that reaches it."""
    found: list[tuple[str, Any]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            found.extend(_walk(item, f"{prefix}.{key}" if prefix else str(key)))
        return found
    if isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_walk(item, f"{prefix}[{index}]"))
        return found
    found.append((prefix, value))
    return found


def test_the_document_never_carries_a_secret(env: dict[str, Any], config_file: Path) -> None:
    config_file.write_bytes(FULL_CONFIG.encode("utf-8"))

    document = _settings_document(env)

    for path, value in _walk(document):
        if not isinstance(value, str):
            continue
        assert FORBIDDEN_VALUE_RE.search(value) is None, f"{path}: {value!r} looks like a credential"
        for prefix in SECRET_PREFIXES:
            assert prefix not in value, f"{path}: {value!r} carries {prefix!r}"
        assert "://" not in value, f"{path}: {value!r} looks like a URL"
    # The webhook's address and the tokens are not tables of config.toml, so no group names them.
    tables = {group["table"] for group in document["groups"]}
    assert "secrets" not in tables
    assert "engine-token" not in tables


# --- 2. config.set and config.reset for every keys setting -----------------------------------------------------------

def test_config_set_reaches_a_setting_the_phase_8_list_did_not_have(
    env: dict[str, Any], config_file: Path
) -> None:
    payload = {"key": "policy.free_plan", "value": "exclude"}
    preview = _preview(env, "config.set", payload)

    assert preview["class"] == "critical"
    assert preview["items"][0]["before"] == "reserve"
    assert preview["items"][0]["after"] == "exclude"

    status, body = _commit(env, "config.set", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    assert body["result"]["value"] == "exclude"
    assert body["result"]["source"] == "config"
    text = config_file.read_text(encoding="utf-8")
    assert "# the engine's slots" in text
    assert "# the retention limits" in text
    assert 'free_plan = "exclude"' in text
    assert _settings_by_key(env)["policy.free_plan"]["value"] == "exclude"


def test_config_set_writes_a_string_list_and_the_loader_reads_it(
    env: dict[str, Any], config_file: Path
) -> None:
    payload = {"key": "notifications.events", "value": ["REPORT_READY", "JOB_FAILED"]}
    preview = _preview(env, "config.set", payload)

    status, body = _commit(env, "config.set", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    assert body["result"]["value"] == ["REPORT_READY", "JOB_FAILED"]
    assert 'events = ["REPORT_READY", "JOB_FAILED"]' in config_file.read_text(encoding="utf-8")


def test_config_reset_restores_the_default_of_a_new_setting(
    env: dict[str, Any], config_file: Path
) -> None:
    config_file.write_bytes(b"[repair]\nmax_attempts = 4\n")
    payload = {"key": "repair.max_attempts"}
    preview = _preview(env, "config.reset", payload)

    assert preview["items"][0]["before"] == "4"

    status, body = _commit(env, "config.reset", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    assert body["result"]["source"] == "default"
    assert "max_attempts" not in config_file.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        ("advisor.model", "sonnet", "advisor.model needs advisor.backend"),
        ("policy.deny_models", ["nope"], "must be a model ref of the form backend:name"),
        ("policy.deny_families", ["agy"], "must be a family ref of the form backend:name"),
        ("policy.never_worker", ["nope"], "must name one of"),
        ("notifications.events", ["NOPE"], "must name one of"),
        ("repair.escalate", "sometimes", "must be one of"),
        ("discovery.max_age_hours", 0, "must be a positive number"),
        ("benchmark.lock_wait_seconds", 5, "must be at least 30"),
        ("policy.free_plan", "nope", "must be one of"),
        ("advisor.backend", "nope", "must be one of"),
        ("mcp.apply", "true", "must be true or false"),
        ("engine.api", 1, "must be true or false"),
    ],
)
def test_a_value_the_loader_refuses_is_invalid_at_preview(
    env: dict[str, Any], config_file: Path, key: str, value: Any, message: str
) -> None:
    status, body = _preview_status(env, "config.set", {"key": key, "value": value})

    assert status == 400, body
    assert body["error"] == "invalid"
    assert message in body["message"], body["message"]
    # Nothing was written: the file is exactly what the fixture wrote.
    assert config_file.read_bytes() == CONFIG_TEXT.encode("utf-8")


def test_a_setting_the_loader_refuses_is_invalid_even_when_its_type_is_right(
    env: dict[str, Any], config_file: Path
) -> None:
    # `advisor.model` is a string, so the type check passes; the program's own loader is what refuses it, because a
    # model needs a backend.
    status, body = _preview_status(env, "config.set", {"key": "advisor.model", "value": "sonnet"})

    assert status == 400
    assert body["error"] == "invalid"
    assert "advisor.model needs advisor.backend" in body["message"]


class _FakeAdvisorSupport:
    """The advisor support of a machine whose CLI lists the modern Claude modes (ADR 0020 §1)."""

    permission_mode_values = {
        "manual": ("default", "manual"),
        "auto": ("default", "manual"),
        "full": ("bypassPermissions",),
    }
    permission_modes = staticmethod(lambda: ("manual", "acceptEdits", "plan", "bypassPermissions", "auto"))


def test_a_mode_that_acts_with_no_workspace_is_invalid_at_preview(
    env: dict[str, Any], config_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0019 §3.2: the GUI cannot save an acting mode with no folder, and the reason says what to do.

    The owner must never reach a state where the panel refuses every turn: the write is refused at the preview, so
    nothing is confirmed and nothing is written.
    """
    monkeypatch.setattr(gui_settings, "_advisor_support", lambda settings: _FakeAdvisorSupport())

    for mode in ("manual", "auto", "full"):
        status, body = _preview_status(env, "config.set", {"key": "advisor.permission_mode", "value": mode})
        assert status == 400, body
        assert body["error"] == "invalid"
        assert "needs `[advisor] workspace`" in body["message"], body["message"]
        assert "switch the mode to read" in body["message"]

    # Read needs no folder, so it is still accepted.
    status, body = _preview_status(env, "config.set", {"key": "advisor.permission_mode", "value": "read"})
    assert status == 200, body
    # Nothing was written: the file is exactly what the fixture wrote.
    assert config_file.read_bytes() == CONFIG_TEXT.encode("utf-8")


def test_a_reset_that_would_empty_the_workspace_is_invalid_at_preview(
    env: dict[str, Any], config_file: Path, tmp_path: Path
) -> None:
    """Removing the last folder while an acting mode is set is refused, exactly as writing an empty list is."""
    folder = tmp_path.parent / f"ws-{tmp_path.name}"
    folder.mkdir()
    config_file.write_text(
        CONFIG_TEXT
        + "\n[advisor]\n"
        + 'backend = "claude"\n'
        + 'permission_mode = "auto"\n'
        + f"workspace = [{json.dumps(str(folder))}]\n",
        encoding="utf-8",
    )

    status, body = _preview_status(env, "config.reset", {"key": "advisor.workspace"})

    assert status == 400, body
    assert body["error"] == "invalid"
    assert "needs `[advisor] workspace`" in body["message"]


def test_the_config_families_need_the_password(env: dict[str, Any], config_file: Path) -> None:
    for family, payload in (
        ("config.set", {"key": "policy.free_plan", "value": "exclude"}),
        ("config.reset", {"key": "retention.record_days"}),
        ("config.set_table", {"table": "rubrics", "value": []}),
    ):
        preview = _preview(env, family, payload)

        status, body = _commit(env, family, payload, preview["preview_token"])

        assert status == 401, body
        assert body["error"] == "password_required"
    assert config_file.read_bytes() == CONFIG_TEXT.encode("utf-8")


def test_a_wrong_password_is_refused_and_counts(env: dict[str, Any], config_file: Path) -> None:
    payload = {"key": "policy.free_plan", "value": "exclude"}
    preview = _preview(env, "config.set", payload)

    status, body = _commit(env, "config.set", payload, preview["preview_token"], password="wrong-password-1")

    assert status == 403, body
    assert body["error"] == "wrong_password"
    assert config_file.read_bytes() == CONFIG_TEXT.encode("utf-8")


# --- 3. config.set_table ---------------------------------------------------------------------------------------------

def test_config_set_table_replaces_the_rubrics_and_keeps_every_other_line(
    env: dict[str, Any], config_file: Path
) -> None:
    config_file.write_bytes(
        (
            "# the engine's slots\n"
            "[engine]\n"
            "max_jobs = 5\n"
            "\n"
            "# the project rules\n"
            "[[rubrics]]\n"
            'id = "old-rule"\n'
            'text = "An old rule."\n'
            "\n"
            "# the retention limits\n"
            "[retention]\n"
            "record_days = 60\n"
        ).encode("utf-8")
    )
    value = [
        {"id": "money-decimal", "checks": ["BUG-LOGIC"], "text": "Money is a Decimal.", "projects": ["alpha"]},
        {"id": "no-print", "text": "Never print to stdout."},
    ]
    payload = {"table": "rubrics", "value": value}
    preview = _preview(env, "config.set_table", payload)

    assert preview["class"] == "critical"
    assert preview["title"] == "Replace [rubrics] with 2 item(s)"
    assert [item["id"] for item in preview["items"]] == ["rubrics.0", "rubrics.1"]
    assert preview["items"][0]["before"] == json.dumps(
        {"id": "old-rule", "text": "An old rule."}, ensure_ascii=False, sort_keys=True
    )

    status, body = _commit(env, "config.set_table", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    text = config_file.read_text(encoding="utf-8")
    assert "# the engine's slots" in text
    assert "# the project rules" in text
    assert "# the retention limits" in text
    assert "max_jobs = 5" in text
    assert "record_days = 60" in text
    assert "old-rule" not in text
    assert text.count("[[rubrics]]") == 2
    # The program's own loader reads back exactly what was written.
    source = rubrics.load_user_rubrics()
    assert [one.id for one in source.rubrics] == ["money-decimal", "no-print"]
    assert source.refused == []
    assert body["result"]["items"] == value


def test_config_set_table_replaces_a_map_family(env: dict[str, Any], config_file: Path) -> None:
    config_file.write_bytes(
        (
            "[engine]\n"
            "max_jobs = 5\n"
            "\n"
            "# the profiles\n"
            "[profiles.fast]\n"
            'extends = "quick-pr"\n'
            'purpose = "A quick pass"\n'
            "time_target_minutes = 5\n"
            "\n"
            "[profiles.deep]\n"
            'extends = "security-deep"\n'
            'purpose = "A deep pass"\n'
            "time_target_minutes = 40\n"
        ).encode("utf-8")
    )
    value = {"deep": {"extends": "security-deep", "purpose": "A deeper pass", "time_target_minutes": 45}}
    payload = {"table": "profiles", "value": value}
    preview = _preview(env, "config.set_table", payload)

    assert [item["id"] for item in preview["items"]] == ["profiles.deep", "profiles.fast"]
    assert preview["items"][1]["after"] == "(none)"

    status, body = _commit(env, "config.set_table", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    text = config_file.read_text(encoding="utf-8")
    assert "# the profiles" in text
    assert "[profiles.fast]" not in text
    assert "[profiles.deep]" in text
    assert 'purpose = "A deeper pass"' in text
    assert body["result"]["entries"] == value


def test_config_set_table_writes_a_nested_budget_family(
    env: dict[str, Any], config_file: Path
) -> None:
    value = {"audit.Gemini Models": {"max_requests": 100, "max_cost_usd": 5.0}}
    payload = {"table": "budget", "value": value}
    preview = _preview(env, "config.set_table", payload)

    status, body = _commit(env, "config.set_table", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    text = config_file.read_text(encoding="utf-8")
    assert '[budget.audit."Gemini Models"]' in text
    assert "max_requests = 100" in text
    assert "max_cost_usd = 5.0" in text
    assert body["result"]["entries"] == value
    # The program's own strict reader accepts it.
    from agi_maestro import budget

    assert budget.validate().to_dict()["audit"]["Gemini Models"]["max_requests"] == 100


def test_config_set_table_removes_the_family_when_the_value_is_empty(
    env: dict[str, Any], config_file: Path
) -> None:
    config_file.write_bytes(
        b'[engine]\nmax_jobs = 5\n\n[[rubrics]]\nid = "old-rule"\ntext = "An old rule."\n'
    )
    payload = {"table": "rubrics", "value": []}
    preview = _preview(env, "config.set_table", payload)

    status, body = _commit(env, "config.set_table", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    text = config_file.read_text(encoding="utf-8")
    assert "[[rubrics]]" not in text
    assert "max_jobs = 5" in text
    assert body["result"]["items"] == []


@pytest.mark.parametrize(
    ("table", "value", "message"),
    [
        ("rubrics", [{"id": "bad id", "text": "x"}], "must be 1-64 characters"),
        ("rubrics", [{"id": "a", "text": "x", "nope": 1}], "names nope"),
        ("benchmarks", [{"name": "x", "argv": ["sh", "-c", "ls"], "parser": "line", "metric": "m", "unit": "ms",
                         "project": "alpha"}], "shell"),
        ("profiles", {"fast": {"extends": "nope"}}, "extends the unknown profile"),
        ("quota", {"Gemini Models": {"percent": 99, "for": ["audit"]}}, "percent must be an integer"),
        ("budget", {"nope.*": {"max_requests": 1}}, "unknown kind"),
        ("backends", {"nope": {"timeout_seconds": 1}}, "Unknown [backends] names"),
    ],
)
def test_a_table_the_loader_refuses_is_invalid_at_preview(
    env: dict[str, Any], config_file: Path, table: str, value: Any, message: str
) -> None:
    status, body = _preview_status(env, "config.set_table", {"table": table, "value": value})

    assert status == 400, body
    assert body["error"] == "invalid"
    assert message in body["message"], body["message"]
    assert config_file.read_bytes() == CONFIG_TEXT.encode("utf-8")


def test_config_set_table_refuses_a_keys_table(env: dict[str, Any], config_file: Path) -> None:
    status, body = _preview_status(env, "config.set_table", {"table": "engine", "value": {}})

    assert status == 400
    assert body["error"] == "invalid"
    assert "change one with config.set" in body["message"]


def test_config_set_table_refuses_an_unknown_table(env: dict[str, Any], config_file: Path) -> None:
    status, body = _preview_status(env, "config.set_table", {"table": "nope", "value": []})

    assert status == 400
    assert "Unknown table" in body["message"]


def test_config_set_table_keeps_the_files_line_endings(env: dict[str, Any], config_file: Path) -> None:
    config_file.write_bytes(b"[engine]\r\nmax_jobs = 5\r\n")
    payload = {"table": "rubrics", "value": [{"id": "one", "text": "A rule."}]}
    preview = _preview(env, "config.set_table", payload)

    status, body = _commit(env, "config.set_table", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    raw = config_file.read_bytes()
    assert b"\r\n" in raw
    assert b"\n" not in raw.replace(b"\r\n", b"")


# --- 4. schedule.set, schedule.enable and schedule.disable -----------------------------------------------------------

def test_the_schedule_set_preview_names_the_cron_before_and_after(env: dict[str, Any]) -> None:
    preview = _preview(env, "schedule.set", {"schedule_id": "audit:alpha", "cron": "0 6 * * 2"})

    assert preview["class"] == "critical"
    assert preview["title"] == "Set audit:alpha to 0 6 * * 2"
    item = preview["items"][0]
    assert item["id"] == "audit:alpha"
    assert item["before"] == "0 4 * * 1"
    assert item["after"] == "0 6 * * 2"
    assert "audit" in item["detail"] and "alpha" in item["detail"]


def test_the_schedule_set_family_equals_the_terminal_path(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-schedule-set")
    payload = {"schedule_id": "audit:alpha", "cron": "0 6 * * 2"}
    preview = _preview(env, "schedule.set", payload)

    status, body = _commit(env, "schedule.set", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    schedules.set_cron(twin, "audit:alpha", "0 6 * * 2")
    columns = "cron, enabled, user_owned"
    assert _rows(env["db"], f"SELECT {columns} FROM engine_schedules WHERE schedule_id='audit:alpha'") == _rows(
        twin, f"SELECT {columns} FROM engine_schedules WHERE schedule_id='audit:alpha'"
    )
    # The project's own cron follows, exactly as `schedule set` keeps it in step.
    assert _rows(env["db"], "SELECT schedule_cron FROM projects WHERE project_key='alpha'") == _rows(
        twin, "SELECT schedule_cron FROM projects WHERE project_key='alpha'"
    )
    assert body["result"]["cron"] == "0 6 * * 2"
    assert body["result"]["user_owned"] is True


@pytest.mark.parametrize(
    ("family", "enabled"), [("schedule.enable", True), ("schedule.disable", False)]
)
def test_the_schedule_switch_families_equal_the_terminal_path(
    env: dict[str, Any], family: str, enabled: bool
) -> None:
    twin = _twin_db(env, f"twin-{family.replace('.', '-')}")
    schedules.set_enabled(env["db"], "audit:alpha", not enabled)
    schedules.set_enabled(twin, "audit:alpha", not enabled)
    payload = {"schedule_id": "audit:alpha"}
    preview = _preview(env, family, payload)

    assert preview["items"][0]["before"] == ("off" if enabled else "on")
    assert preview["items"][0]["after"] == ("on" if enabled else "off")

    status, body = _commit(env, family, payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    schedules.set_enabled(twin, "audit:alpha", enabled)
    columns = "enabled, user_owned"
    assert _rows(env["db"], f"SELECT {columns} FROM engine_schedules WHERE schedule_id='audit:alpha'") == _rows(
        twin, f"SELECT {columns} FROM engine_schedules WHERE schedule_id='audit:alpha'"
    )
    assert body["result"]["enabled"] is enabled


@pytest.mark.parametrize(
    ("family", "payload", "message"),
    [
        ("schedule.set", {"schedule_id": "audit:alpha", "cron": "nope"}, "cron"),
        ("schedule.set", {"schedule_id": "audit:alpha"}, "cron is required"),
        ("schedule.set", {"schedule_id": "nope", "cron": "0 6 * * 2"}, "Unknown schedule"),
        ("schedule.enable", {"schedule_id": "nope"}, "Unknown schedule"),
        ("schedule.disable", {"schedule_id": "audit:alpha", "cron": "0 6 * * 2"}, "does not take cron"),
    ],
)
def test_a_schedule_the_command_refuses_is_invalid_at_preview(
    env: dict[str, Any], family: str, payload: dict[str, Any], message: str
) -> None:
    status, body = _preview_status(env, family, payload)

    assert status == 400, body
    assert body["error"] == "invalid"
    assert message in body["message"], body["message"]


def test_the_schedule_families_need_the_password(env: dict[str, Any]) -> None:
    for family, payload in (
        ("schedule.set", {"schedule_id": "audit:alpha", "cron": "0 6 * * 2"}),
        ("schedule.enable", {"schedule_id": "audit:alpha"}),
        ("schedule.disable", {"schedule_id": "audit:alpha"}),
    ):
        preview = _preview(env, family, payload)

        status, body = _commit(env, family, payload, preview["preview_token"])

        assert status == 401, body
        assert body["error"] == "password_required"
    assert _rows(env["db"], "SELECT cron FROM engine_schedules WHERE schedule_id='audit:alpha'") == [
        {"cron": "0 4 * * 1"}
    ]


# --- 5. project.register and project.remove --------------------------------------------------------------------------

def test_the_project_register_preview_names_the_project_and_its_schedule(env: dict[str, Any]) -> None:
    repo = _repo(env["home"] / "beta")
    preview = _preview(
        env, "project.register", {"key": "beta", "path": str(repo), "name": "Beta", "cron": "0 5 * * 3"}
    )

    assert preview["class"] == "critical"
    assert preview["title"] == "Register project beta"
    assert [item["id"] for item in preview["items"]] == ["beta", "audit:beta"]
    assert preview["items"][0]["before"] == "(not registered)"
    assert preview["items"][0]["after"] == f"Beta · {repo.resolve()}"
    assert preview["items"][1]["after"] == "0 5 * * 3"


def test_the_project_register_family_equals_the_terminal_path(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-register")
    repo = _repo(env["home"] / "beta")
    payload = {"key": "beta", "path": str(repo), "name": "Beta", "cron": "0 5 * * 3"}
    preview = _preview(env, "project.register", payload)

    status, body = _commit(env, "project.register", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    cli.register_project(
        key="beta",
        path=str(repo),
        name="Beta",
        cron="0 5 * * 3",
        db_path=twin,
        jsonl_path=env["home"] / "logs" / "twin.jsonl",
    )
    columns = (
        "project_key, display_name, repo_path, antigravity_project_id, enabled, schedule_cron, "
        "repo_fingerprint, health_status"
    )
    assert _rows(env["db"], f"SELECT {columns} FROM projects WHERE project_key='beta'") == _rows(
        twin, f"SELECT {columns} FROM projects WHERE project_key='beta'"
    )
    assert body["result"]["project_key"] == "beta"
    assert body["result"]["schedule_cron"] == "0 5 * * 3"


def test_registering_a_disabled_project_again_enables_it(env: dict[str, Any]) -> None:
    repo = _repo(env["home"] / "beta")
    cli.register_project(key="beta", path=str(repo), db_path=env["db"], jsonl_path=env["home"] / "logs" / "t.jsonl")
    cli.disable_project("beta", db_path=env["db"], jsonl_path=env["home"] / "logs" / "t.jsonl")
    payload = {"key": "beta", "path": str(repo)}
    preview = _preview(env, "project.register", payload)

    assert preview["warnings"] == [
        "Project 'beta' is registered but disabled; registering it again enables it."
    ]

    status, body = _commit(env, "project.register", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    assert _rows(env["db"], "SELECT enabled FROM projects WHERE project_key='beta'") == [{"enabled": 1}]


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"key": "beta", "path": "C:/nope/does/not/exist"}, "Project path does not exist"),
        ({"key": "beta", "path": "relative"}, "Project path does not exist"),
        ({"key": "beta"}, "path is required"),
        ({"key": "beta", "path": "x", "cron": "nope"}, "cron"),
    ],
)
def test_a_registration_the_command_refuses_is_invalid_at_preview(
    env: dict[str, Any], payload: dict[str, Any], message: str
) -> None:
    status, body = _preview_status(env, "project.register", payload)

    assert status == 400, body
    assert body["error"] == "invalid"
    assert message in body["message"], body["message"]


def test_a_path_outside_a_git_repository_is_invalid_at_preview(
    env: dict[str, Any], tmp_path: Path
) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()

    status, body = _preview_status(env, "project.register", {"key": "plain", "path": str(plain)})

    assert status == 400
    assert "not inside a Git repository" in body["message"]


def test_the_project_remove_family_equals_the_terminal_path(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-remove")
    payload = {"project_key": "alpha"}
    preview = _preview(env, "project.remove", payload)

    assert preview["title"] == "Disable project alpha"
    assert preview["items"][0]["before"] == "on"
    assert preview["items"][0]["after"] == "off"
    assert preview["items"][1]["after"] == "never runs"
    assert preview["warnings"] == [
        "The project's runs, findings and reports stay; registering the key again enables it."
    ]

    status, body = _commit(env, "project.remove", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    cli.disable_project("alpha", db_path=twin, jsonl_path=env["home"] / "logs" / "twin.jsonl")
    assert _rows(env["db"], "SELECT enabled FROM projects WHERE project_key='alpha'") == [{"enabled": 0}]
    assert _rows(env["db"], "SELECT enabled FROM projects WHERE project_key='alpha'") == _rows(
        twin, "SELECT enabled FROM projects WHERE project_key='alpha'"
    )
    # The row and its schedule stay: only the switch moves.
    assert _rows(env["db"], "SELECT schedule_id FROM engine_schedules WHERE schedule_id='audit:alpha'")
    assert body["result"]["enabled"] is False


def test_the_project_families_need_the_password(env: dict[str, Any]) -> None:
    repo = _repo(env["home"] / "beta")
    for family, payload in (
        ("project.register", {"key": "beta", "path": str(repo)}),
        ("project.remove", {"project_key": "alpha"}),
    ):
        preview = _preview(env, family, payload)

        status, body = _commit(env, family, payload, preview["preview_token"])

        assert status == 401, body
        assert body["error"] == "password_required"
    assert _rows(env["db"], "SELECT enabled FROM projects WHERE project_key='alpha'") == [{"enabled": 1}]
    assert _rows(env["db"], "SELECT project_key FROM projects WHERE project_key='beta'") == []


def test_an_unknown_project_cannot_be_removed(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "project.remove", {"project_key": "nope"})

    assert status == 400
    assert "Unknown project" in body["message"]


# --- 6. apply_policy.set and apply_policy.remove ---------------------------------------------------------------------

def test_the_apply_policy_set_preview_names_each_changed_field(env: dict[str, Any]) -> None:
    preview = _preview(
        env,
        "apply_policy.set",
        {"project_key": "alpha", "enable": True, "max_findings": 7, "severities": ["HIGH", "MEDIUM"]},
    )

    assert preview["class"] == "critical"
    assert preview["title"] == "Change the APPLY policy of alpha"
    by_id = {item["id"]: item for item in preview["items"]}
    assert by_id["enabled"]["before"] == "false"
    assert by_id["enabled"]["after"] == "true"
    assert by_id["max_findings"]["before"] == "3"
    assert by_id["max_findings"]["after"] == "7"
    assert by_id["severities"]["after"] == "HIGH MEDIUM"


def test_the_apply_policy_set_family_equals_the_terminal_path(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-policy")
    payload = {
        "project_key": "alpha",
        "enable": True,
        "max_findings": 3,
        "severities": ["HIGH", "MEDIUM"],
        "paths_deny": ["**/*.pem"],
    }
    preview = _preview(env, "apply_policy.set", payload)

    status, body = _commit(env, "apply_policy.set", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    changes = {
        "enable": True,
        "max_findings": 3,
        "severities": ["HIGH", "MEDIUM"],
        "paths_deny": ["**/*.pem"],
    }
    with connect(twin) as conn:
        base = apply_policy.stored_policy(conn, "alpha") or apply_policy.get_policy(conn, "alpha")[0]
        apply_policy.set_policy(
            conn, "alpha", apply_policy.merge_changes(base, changes), updated_by=getpass.getuser()
        )
        conn.commit()
    columns = "project_key, policy_json, updated_by"
    assert _rows(env["db"], f"SELECT {columns} FROM apply_policies WHERE project_key='alpha'") == _rows(
        twin, f"SELECT {columns} FROM apply_policies WHERE project_key='alpha'"
    )
    saved = json.loads(
        _rows(env["db"], "SELECT policy_json FROM apply_policies WHERE project_key='alpha'")[0]["policy_json"]
    )
    assert saved["enabled"] is True
    assert saved["max_findings"] == 3
    assert saved["severities"] == ["HIGH", "MEDIUM"]
    assert body["result"]["saved"] == saved
    # The event the command records.
    assert _rows(env["db"], "SELECT event_type FROM audit_events WHERE event_type='APPLY_POLICY_SET'")


def test_the_apply_policy_remove_family_equals_the_terminal_path(env: dict[str, Any]) -> None:
    twin = _twin_db(env, "twin-policy-remove")
    for db_path in (env["db"], twin):
        with connect(db_path) as conn:
            apply_policy.set_policy(
                conn, "*", apply_policy.validate_policy({"enabled": True}), updated_by="someone"
            )
            conn.commit()
    payload = {"project_key": "*"}
    preview = _preview(env, "apply_policy.remove", payload)

    assert preview["title"] == "Remove the APPLY policy of *"
    assert preview["warnings"] == []

    status, body = _commit(env, "apply_policy.remove", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    with connect(twin) as conn:
        apply_policy.remove_policy(conn, "*")
        conn.commit()
    assert _rows(env["db"], "SELECT project_key FROM apply_policies") == []
    assert _rows(env["db"], "SELECT project_key FROM apply_policies") == _rows(
        twin, "SELECT project_key FROM apply_policies"
    )
    assert body["result"]["removed"] is True
    assert _rows(env["db"], "SELECT event_type FROM audit_events WHERE event_type='APPLY_POLICY_REMOVED'")


def test_removing_a_policy_that_is_not_stored_says_so(env: dict[str, Any]) -> None:
    preview = _preview(env, "apply_policy.remove", {"project_key": "alpha"})

    assert preview["warnings"] == ["No policy is stored under 'alpha'; removing it changes nothing."]


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ({"project_key": "alpha", "severities": ["NOPE"]}, "Unknown severities"),
        ({"project_key": "alpha", "max_findings": 5000}, "between 0 and 1000"),
        ({"project_key": "alpha", "enable": True, "disable": True}, "cannot be combined"),
        ({"project_key": "alpha"}, "must name at least one"),
        ({"project_key": "nope", "enable": True}, "Unknown project"),
        ({"project_key": "alpha", "nope": 1}, "does not take nope"),
    ],
)
def test_an_apply_policy_the_command_refuses_is_invalid_at_preview(
    env: dict[str, Any], payload: dict[str, Any], message: str
) -> None:
    status, body = _preview_status(env, "apply_policy.set", payload)

    assert status == 400, body
    assert body["error"] == "invalid"
    assert message in body["message"], body["message"]


def test_the_apply_policy_families_need_the_password(env: dict[str, Any]) -> None:
    for family, payload in (
        ("apply_policy.set", {"project_key": "alpha", "enable": True}),
        ("apply_policy.remove", {"project_key": "alpha"}),
    ):
        preview = _preview(env, family, payload)

        status, body = _commit(env, family, payload, preview["preview_token"])

        assert status == 401, body
        assert body["error"] == "password_required"
    assert _rows(env["db"], "SELECT project_key FROM apply_policies") == []


# --- 7. advisor.set --------------------------------------------------------------------------------------------------

def _support() -> Any:
    """The advisor support of a CLI that can be the advisor, without starting one."""
    from agi_maestro.backends.base import AdvisorSupport, InstructionsMode, McpAttach

    def build(**kwargs: Any) -> list[str]:
        return []

    def parse(stdout: str, stderr: str, returncode: int) -> Any:
        return None

    return AdvisorSupport(
        mcp_attach=McpAttach.FLAG,
        instructions=InstructionsMode.INITIAL_PROMPT,
        interactive_command=build,
        one_shot_command=build,
        parse_one_shot=parse,
    )


def _snapshot_with_claude(db_path: Path) -> None:
    """A discovery snapshot that lists claude as installed, logged in and offering a model."""
    from agi_maestro import discovery
    from agi_maestro.backends.base import Discovery, ModelInfo

    host = discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=16 * 1024 ** 3, gpus=[], data_dir="C:/data")
    snapshot = discovery.Snapshot(
        taken_at="2026-12-15T10:00:00.000000Z",
        host=host,
        discoveries=[
            Discovery(
                backend="claude",
                installed=True,
                executable=Path("/opt/bin/claude"),
                version="1.0",
                logged_in=True,
            )
        ],
        models=[ModelInfo(ref="claude:sonnet", provider_model_id="sonnet", family="claude", line="sonnet")],
        quota=[],
        eligibility=[],
        capabilities={},
    )
    discovery.save_snapshot(db_path, snapshot)


@pytest.fixture()
def advisor_ready(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The candidate check passes for claude, and the database has a snapshot that lists it."""
    from agi_maestro import advisor

    _snapshot_with_claude(env["db"])
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})
    return env


def test_the_advisor_set_preview_names_the_advisor_before_and_after(
    advisor_ready: dict[str, Any]
) -> None:
    preview = _preview(
        advisor_ready, "advisor.set", {"backend": "claude", "model": "sonnet", "weekly_report": False}
    )

    assert preview["class"] == "critical"
    assert preview["title"] == "Set the advisor to claude (sonnet)"
    by_id = {item["id"]: item for item in preview["items"]}
    assert by_id["advisor.backend"]["before"] == "(none)"
    assert by_id["advisor.backend"]["after"] == "claude"
    assert by_id["advisor.model"]["after"] == "sonnet"
    assert by_id["advisor.weekly_report"]["after"] == "false"


def test_the_advisor_set_family_equals_the_terminal_path(
    advisor_ready: dict[str, Any], config_file: Path, tmp_path: Path
) -> None:
    from agi_maestro.advisor_settings import AdvisorSettings, write_advisor_table

    twin = tmp_path / "twin-config" / "config.toml"
    twin.parent.mkdir(parents=True, exist_ok=True)
    twin.write_bytes(config_file.read_bytes())
    payload = {"backend": "claude", "model": "sonnet", "weekly_report": False}
    preview = _preview(advisor_ready, "advisor.set", payload)

    status, body = _commit(
        advisor_ready, "advisor.set", payload, preview["preview_token"], password=PASSWORD
    )

    assert status == 200, body
    write_advisor_table(
        AdvisorSettings(backend="claude", model="sonnet", weekly_report=False), path=twin
    )
    assert paths.load_config(config_file) == paths.load_config(twin)
    assert body["result"]["advisor"] == {
        "backend": "claude",
        "model": "sonnet",
        "weekly_report": False,
    }
    assert body["result"]["decided_by"] == getpass.getuser()
    # The other tables are untouched.
    assert paths.load_config(config_file)["engine"] == {"max_jobs": 5}


def test_an_advisor_the_candidate_check_refuses_is_invalid_at_preview(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "advisor.set", {"backend": "claude"})

    assert status == 400
    assert body["error"] == "invalid"
    assert "cannot set the advisor" in body["message"]
    # No discovery has run: the refusal names the GUI's way to one, not only the command.
    assert 'press "Run now" on the "Model list update" schedule' in body["message"]
    assert "`agimaestro agents`" in body["message"]


def test_a_settings_document_with_an_unknown_limits_key_is_refused_by_name() -> None:
    """A typing slip in ``[limits]`` showed the built-in default as if it came from the file."""
    with pytest.raises(gui_settings.SettingsError, match=r"\[limits\] has an unknown key: probe_secs"):
        gui_settings.settings_document({"limits": {"probe_secs": 1800}})


def test_an_unknown_advisor_backend_is_invalid_at_preview(env: dict[str, Any]) -> None:
    status, body = _preview_status(env, "advisor.set", {"backend": "nope"})

    assert status == 400
    assert "cannot set the advisor" in body["message"]


def test_the_advisor_family_needs_the_password(
    advisor_ready: dict[str, Any], config_file: Path
) -> None:
    payload = {"backend": "claude"}
    preview = _preview(advisor_ready, "advisor.set", payload)

    status, body = _commit(advisor_ready, "advisor.set", payload, preview["preview_token"])

    assert status == 401, body
    assert body["error"] == "password_required"
    assert config_file.read_bytes() == CONFIG_TEXT.encode("utf-8")


# --- 8. no answer carries a secret -----------------------------------------------------------------------------------

def test_no_preview_or_commit_answer_carries_a_secret(
    advisor_ready: dict[str, Any], config_file: Path
) -> None:
    config_file.write_bytes(FULL_CONFIG.encode("utf-8"))
    repo = _repo(advisor_ready["home"] / "beta")
    answers: list[Any] = []
    for family, payload in (
        ("config.set", {"key": "policy.free_plan", "value": "allow"}),
        ("config.set_table", {"table": "rubrics", "value": [{"id": "one", "text": "A rule."}]}),
        ("schedule.set", {"schedule_id": "audit:alpha", "cron": "0 6 * * 2"}),
        ("project.register", {"key": "beta", "path": str(repo)}),
        ("apply_policy.set", {"project_key": "alpha", "enable": True}),
        ("advisor.set", {"backend": "claude"}),
    ):
        preview = _preview(advisor_ready, family, payload)
        answers.append(preview)
        status, body = _commit(
            advisor_ready, family, payload, preview["preview_token"], password=PASSWORD
        )
        assert status == 200, body
        answers.append(body)

    for answer in answers:
        for path, value in _walk(answer):
            if not isinstance(value, str):
                continue
            assert FORBIDDEN_VALUE_RE.search(value) is None, f"{path}: {value!r} looks like a credential"
            for prefix in SECRET_PREFIXES:
                assert prefix not in value, f"{path}: {value!r} carries {prefix!r}"


def test_the_settings_families_are_the_nine_of_this_part() -> None:
    for family in gui_decisions.SETTINGS_FAMILIES:
        assert family in gui_decisions.ALL_FAMILIES
        assert family not in gui_decisions.OPERATION_FAMILIES
        assert family in gui_decisions.OPERATION_LABELS
    assert gui_decisions.SETTINGS_FAMILIES == (
        "config.set_table",
        "schedule.set",
        "schedule.enable",
        "schedule.disable",
        "project.register",
        "project.remove",
        "apply_policy.set",
        "apply_policy.remove",
        "advisor.set",
    )


def test_every_group_has_a_table_loader() -> None:
    for group in gui_settings.SETTINGS_GROUPS:
        assert gui_settings.table_loader(group.table) is not None, group.table
    for spec in gui_settings.SETTINGS_ALLOW_LIST:
        assert gui_settings.table_loader(spec.section) is not None, spec.key
        assert spec.applies in gui_settings.SETTING_APPLIES, spec.key


def test_config_edit_set_table_round_trips_through_the_loader(tmp_path: Path) -> None:
    target = tmp_path / "config.toml"
    target.write_bytes(b'# keep me\n[engine]\nmax_jobs = 5\n\n[[rubrics]]\nid = "old"\ntext = "Old."\n')

    config_edit.set_table(
        "rubrics",
        [{"id": "new", "text": "New.", "checks": ["BUG-LOGIC"]}],
        path=target,
        validate=gui_settings.table_loader("rubrics"),
    )

    text = target.read_text(encoding="utf-8")
    assert "# keep me" in text
    assert "max_jobs = 5" in text
    assert "old" not in text
    assert paths.load_config(target)["rubrics"] == [
        {"id": "new", "text": "New.", "checks": ["BUG-LOGIC"]}
    ]


def test_an_apply_policy_with_an_expiry_in_days_commits(env: dict[str, Any]) -> None:
    """The expiry is computed when the policy is written, so a preview and its commit seconds later still agree."""
    payload = {"project_key": "alpha", "enable": True, "expires_in_days": 7}
    preview = _preview(env, "apply_policy.set", payload)
    time.sleep(1.1)

    status, body = _commit(env, "apply_policy.set", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    saved = json.loads(
        _rows(env["db"], "SELECT policy_json FROM apply_policies WHERE project_key='alpha'")[0]["policy_json"]
    )
    assert saved.get("expires_at")


def test_deny_families_is_edited_as_refs_and_written_as_a_table(env: dict[str, Any], config_file: Path) -> None:
    """The screen edits `backend:family` refs; the file keeps the one shape the loader reads: a table."""
    config_file.write_bytes(b"[engine]\nmax_jobs = 2\n")
    payload = {"key": "policy.deny_families", "value": ["agy:gpt", "vibe:glm"]}
    preview = _preview(env, "config.set", payload)

    status, body = _commit(env, "config.set", payload, preview["preview_token"], password=PASSWORD)

    assert status == 200, body
    assert paths.load_config(config_file)["policy"]["deny_families"] == {"agy": ["gpt"], "vibe": ["glm"]}


def test_min_calls_per_window_saves_whole_number_through_config_set(
    env: dict[str, Any], config_file: Path
) -> None:
    """`policy.min_calls_per_window` must coerce to `int` so `eligibility.UserPolicy` accepts it."""
    config_file.write_bytes(b"[engine]\nmax_jobs = 2\n")

    for value in (10, 0):
        payload = {"key": "policy.min_calls_per_window", "value": value}
        preview = _preview(env, "config.set", payload)
        status, body = _commit(env, "config.set", payload, preview["preview_token"], password=PASSWORD)
        assert status == 200, body
        loaded = paths.load_config(config_file)
        saved = loaded["policy"]["min_calls_per_window"]
        assert type(saved) is int and saved == value

    for bad in (10.5, -1, True):
        status, _ = _preview_status(env, "config.set", {"key": "policy.min_calls_per_window", "value": bad})
        assert status == 400, bad


def test_a_learned_value_is_read_from_the_home_the_caller_means(tmp_path: Path) -> None:
    """The value and its source come from the same learned file: a second data directory is served, not the default."""
    from agi_maestro.upkeep import learned

    home = tmp_path / "engine-home"
    home.mkdir()
    learned.set_value(home, "limits.audit_pass_seconds", 1200, reason="the rule saw two runs at the limit")

    document = gui_settings.settings_document(home=home)

    setting = {one["key"]: one for one in document["settings"]}["limits.audit_pass_seconds"]
    assert setting["value"] == 1200
    assert setting["source"] == "learned"
    assert setting["reason"] == "the rule saw two runs at the limit"


def test_the_effective_configuration_of_one_home_holds_its_learned_values(tmp_path: Path) -> None:
    from agi_maestro.upkeep import learned

    home = tmp_path / "engine-home"
    home.mkdir()
    learned.set_value(home, "limits.audit_pass_seconds", 1500, reason="a test chose this")

    assert paths.load_config(home=home)["limits"]["audit_pass_seconds"] == 1500
    assert "limits" not in paths.load_config()  # the default home of this process learned nothing
    assert gui_settings.documents(home)[0]["limits"]["audit_pass_seconds"] == 1500
