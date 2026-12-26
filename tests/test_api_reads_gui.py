"""ADR 0018 §2: the GUI's new read endpoints.

Every test starts the real server in a thread on port 0, against a `tmp_path` home with the MCP fixture's database
(`test_mcp_and_review._setup_mcp_env`), and calls it with `http.client`. No test starts a real Engine, a real agent
CLI, a browser, Docker or a download: `conftest.py` sets `AGI_MAESTRO_SKIP_DOCKER` and `AGI_MAESTRO_SKIP_TOOLS`, so
`tools status` probes nothing and runs no binary, and the job tests only read the queue.

The new reads are compared with the builder the CLI and MCP use for the same data, so a surface that drifts from
another fails here: `project_settings.get_settings` (what `project-settings show` prints and
`agimaestro_project_settings` returns), `review.list_project_findings` (what `agimaestro_list_findings` returns),
`jobs.job_document` (what `jobs show --json` prints), `tool_runner.tools_status` (what `tools status --json` prints)
and `gui_settings.settings_document` (the Settings screen's own allow-list).

`GET /api/v1/status`'s `engine` carries the autostart entry and the latest maintenance runs too. The autostart probe
is injected here, exactly as `ensure` and the dispatcher are: the real one runs `powershell.exe`, `systemctl` or
`launchctl`, and no test starts a platform tool. The injected document carries the builder's own path and
command-line fields on purpose, so the test that walks `engine` proves the API leaves them out.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_setup import password_payload  # noqa: E402

from agi_maestro import finding_detail, gui_settings, osplatform, paths, project_settings, tool_runner  # noqa: E402
from agi_maestro.db import connect  # noqa: E402
from agi_maestro.engine import api, jobs  # noqa: E402
from test_engine_api import _insert_canonical_findings, _publish  # noqa: E402
from test_mcp_and_review import _setup_mcp_env  # noqa: E402

PASSWORD = "mango-tuesday-42"
# The four new reads of ADR 0018 §2, with the ids the MCP fixture publishes. The fifth is the job read, whose id
# only exists at run time: `test_the_job_read_accepts_a_token_or_a_session` covers it.
NEW_READS: tuple[str, ...] = (
    "/api/v1/projects/alpha/settings",
    "/api/v1/findings/F-MCP-1",
    "/api/v1/tools",
    "/api/v1/settings",
)
# The document's own field names: its schema, not settings. The walk below pins them, so a new field cannot slip in
# unnoticed, and checks every other key and every value.
DOCUMENT_FIELDS: frozenset[str] = frozenset({"groups", "settings", "count"})
SETTING_FIELDS: frozenset[str] = frozenset(
    {"key", "value", "default", "source", "type", "applies", "minimum", "maximum", "choices", "description"}
)
# The fields of one group, by its kind (ADR 0019 §2.3), and of one schema field.
GROUP_FIELDS: dict[str, frozenset[str]] = {
    "keys": frozenset({"table", "label", "kind", "settings"}),
    "list": frozenset({"table", "label", "kind", "items", "item_schema"}),
    "map": frozenset({"table", "label", "kind", "entries", "entry_schema"}),
}
FIELD_FIELDS: frozenset[str] = frozenset({"name", "type", "required", "choices", "description"})
# The words a setting key may never carry, as whole segments of its dotted name: a credential, a path, a network
# endpoint. A segment is matched whole and by meaning, so `repair.max_changed_files` is a count of files and not a
# file path, `budget.*.max_tokens` is a budget unit and not a token, and `retention.reports_per_project` is fine
# ("reports" is not "port"). `notifications.webhook` is fine too: the address is what is secret, and it is not in the
# answer. The document's own field names (`key`, `value`, `name`) are not settings, and the walk below allows them.
# A value is checked by `_secret_reason` instead: a credential word, a drive letter, `://`, or a leading `/` or `~`.
FORBIDDEN_KEY_SEGMENTS: frozenset[str] = frozenset(
    {
        "token", "secret", "secrets", "password", "passwords", "passwd", "credential", "credentials",
        "key", "keys", "apikey", "api_key", "access_key", "private_key", "auth", "authorization", "cookie",
        "cookies", "session", "sessions", "url", "urls", "uri", "host", "hosts", "port", "ports", "path", "paths",
        "endpoint", "endpoints", "dsn", "proxy",
    }
)
# The words a value may never carry, and the shapes of a path or a URL. A word is matched whole, so a budget's
# "tokens" is not a token.
FORBIDDEN_VALUE_RE = re.compile(
    r"\b(token|secret|password|passwd|credential|api_key|apikey)\b|://", re.IGNORECASE
)
DRIVE_LETTER = re.compile(r"^[A-Za-z]:[\\/]")
# The autostart entry `engine status` reports on a Windows machine, as the builder answers it. The task's own path,
# the environment file, the linger command line and the probe's reason are here on purpose: the API leaves them out.
AUTOSTART_PROBE_DOCUMENT: dict[str, Any] = {
    "platform": "windows",
    "supported": True,
    "installed": True,
    "enabled": True,
    "entry": "\\AGIMaestro\\Engine",
    "task": "\\AGIMaestro\\Engine",
    "env_file": "C:\\Users\\me\\AppData\\Local\\agi-maestro\\engine-env.json",
    "state": "Ready",
    "last_result": 0,
    "last_run": "12/13/2026 4:00:00 AM",
    "next_run": "12/14/2026 4:00:00 AM",
    "linger": "loginctl enable-linger me (optional: keeps the Engine running after you log out)",
    "reason": "powershell.exe -NoProfile -NonInteractive -Command Get-ScheduledTask failed",
}


# --- helpers ---------------------------------------------------------------------------------------------------------

class _Clock:
    """A clock a test moves by hand: the autostart cache and the sessions read it, so a minute passes at once."""

    def __init__(self) -> None:
        self.now = datetime.now(timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: Any) -> None:
        self.now = self.now + timedelta(**kwargs)


class _FakeAutostart:
    """The autostart probe without a platform tool: it counts its calls and answers the builder's document."""

    def __init__(self, document: dict[str, Any] | None = None) -> None:
        self.document = dict(AUTOSTART_PROBE_DOCUMENT if document is None else document)
        self.calls = 0

    def __call__(self, home: Path) -> dict[str, Any]:
        self.calls += 1
        return dict(self.document)


def _start(
    home: Path, db_path: Path, *, clock: Any = None, autostart: Any = None
) -> api.EngineApi:
    """The real server, in a thread, on port 0, with the token the Engine would have created."""
    api.ensure_token(home)
    return api.start_server(home=home, db_path=db_path, clock=clock, autostart=autostart)


def _request(
    server: api.EngineApi,
    method: str,
    path: str,
    *,
    token: str | None = None,
    cookie: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    host: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One request with `http.client`; the headers come back lower-cased."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": host if host is not None else f"127.0.0.1:{server.port}"}
        if token is not None:
            sent["Authorization"] = f"Bearer {token}"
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
    return json.loads(raw.decode("utf-8"))


def _get(
    server: api.EngineApi, path: str, *, token: str | None = None, cookie: str | None = None
) -> tuple[int, dict[str, str], Any]:
    status, headers, raw = _request(server, "GET", path, token=token, cookie=cookie)
    return status, headers, _json(raw) if raw else None


def _origin(server: api.EngineApi) -> str:
    return f"http://127.0.0.1:{server.port}"


def _sign_in(server: api.EngineApi) -> str:
    """Set the GUI password on the first call and return the `Cookie` header of the new session."""
    status, headers, raw = _request(
        server,
        "POST",
        "/ui/api/password",
        headers={"Origin": _origin(server), "X-AGI-Maestro": "1"},
        body=json.dumps(password_payload(server.home, PASSWORD)).encode("utf-8"),
    )
    assert status == 200, raw
    return headers["set-cookie"].split(";", 1)[0]


def _seed_history(db_path: Path) -> None:
    """A decision, a merge, a repair record with its rechecks and a runtime watch on the fixture's findings."""
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO decisions(finding_id, run_id, decision, note, actor, channel)
               VALUES('F-MCP-1', 'RUN-MCP-1', 'DISMISS', 'the token=supersecretvalue123 is rotated', 'user',
                      'terminal')"""
        )
        conn.execute(
            """INSERT INTO decisions(finding_id, run_id, decision, note, actor, channel)
               VALUES('F-MCP-1', 'RUN-MCP-1', 'APPLY', 'second thought', 'user', 'chat')"""
        )
        conn.execute(
            """UPDATE findings SET merge_method='family', merged_sources_json=?
                WHERE finding_id='F-MCP-1'""",
            (json.dumps([{"finding_id": "F-MCP-0", "title": "the source", "evidence_class": "E1"}]),),
        )
        # F-MCP-2 was merged into F-MCP-1: the listing leaves it out, the page still opens it.
        conn.execute(
            "UPDATE findings SET merged_into_finding_id='F-MCP-1' WHERE finding_id='F-MCP-2'"
        )
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids, base_commit,
                   working_tree_hash, expires_at)
               VALUES('APR-1', 'alpha', 'RUN-MCP-1', 'tok-1', '["F-MCP-1"]', '1111aaaa', '2222bbbb',
                      '2099-01-01T00:00:00+00:00')"""
        )
        conn.execute(
            """INSERT INTO execution_runs(
                   exec_id, project_key, run_id, approval_id, status, base_commit, working_tree_hash)
               VALUES('EXEC-1', 'alpha', 'RUN-MCP-1', 'APR-1', 'COMPLETED', '1111aaaa', '2222bbbb')"""
        )
        attempts = [
            {
                "attempt": 1,
                "model": "claude:sonnet",
                "outcome": "TESTS_FAILED",
                "reason": "the tests failed",
                "tool_recheck": "TOOL_STILL_FINDS",
                "tool_recheck_detail": {"tool": "semgrep", "version": "1.0", "rule": "r1", "reason": "still there"},
            },
            {
                "attempt": 2,
                "model": "claude:sonnet",
                "outcome": "VERIFIED",
                "reason": "the tests passed",
                "benchmark_recheck": "passed",
                "benchmark_recheck_detail": {"name": "hot-path", "metric": "p95", "measurement_id": "M-1"},
                "ui_recheck": "passed",
                "ui_recheck_detail": {"kind": "A11Y", "signature": "s1", "pages": ["/"], "flows": ["login"]},
            },
        ]
        conn.execute(
            """INSERT INTO finding_repair_records(
                   exec_id, finding_id, status, attempts_json, final_writer, test_isolation, reviewer,
                   review_verdict, review_issues_json, review_independence, escalated, e3_json)
               VALUES('EXEC-1', 'F-MCP-1', 'VERIFIED', ?, 'claude:sonnet', 'auto', 'codex:gpt', 'approve',
                      '[]', 'FAMILY', 0, '{"eligible": false, "reason": "not E3"}')""",
            (json.dumps(attempts),),
        )
        conn.execute(
            """INSERT INTO runtime_signatures(
                   project_key, signature_hash, template, level, count, first_seen_at, last_seen_at,
                   mapped_location)
               VALUES('alpha', 'sig-1', 'NullPointer at transfer', 'ERROR', 3,
                      '2026-12-01 10:00:00', '2026-12-02 10:00:00', 'src/ledger.py:45')"""
        )
        signature_id = int(
            conn.execute("SELECT signature_id FROM runtime_signatures WHERE signature_hash='sig-1'").fetchone()[0]
        )
        conn.execute(
            """INSERT INTO runtime_watches(
                   project_key, finding_id, signature_id, signature_hash, merged_at)
               VALUES('alpha', 'F-MCP-1', ?, 'sig-1', '2026-12-03 10:00:00')""",
            (signature_id,),
        )
        conn.commit()


def _write_job_log(home: Path, job_id: str, lines: list[str]) -> Path:
    """The job's own log, where the Engine writes its child's stdout and stderr."""
    path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_job_log_bytes(home: Path, job_id: str, content: bytes) -> Path:
    """The job's own log, byte for byte: the read window is measured in bytes, so a test that pins it writes bytes."""
    path = paths.engine_logs_dir(home) / f"job-{job_id}.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def _secret_reason(text: str) -> str | None:
    """Why a value looks like a credential, a path or a URL, or ``None`` when it does not."""
    match = FORBIDDEN_VALUE_RE.search(text)
    if match is not None:
        return f"the value names {match.group(0)!r}"
    if DRIVE_LETTER.match(text):
        return "the value is a drive path"
    if text.startswith("/") or text.startswith("~"):
        return "the value is a filesystem path"
    return None


def _key_reason(key: str) -> str | None:
    """Why a setting key looks like a credential, a path or a network endpoint, or ``None`` when it does not."""
    for segment in re.split(r"[._\-]", key.lower()):
        if segment in FORBIDDEN_KEY_SEGMENTS:
            return f"the key carries {segment!r}"
    return None


def _path_reason(text: str) -> str | None:
    """Why a value looks like a filesystem path, or ``None`` when it does not."""
    if DRIVE_LETTER.match(text):
        return "the value is a drive path"
    if text.startswith("/") or text.startswith("~"):
        return "the value is a filesystem path"
    if "\\" in text:
        return "the value carries a Windows path"
    return None


def _walk(value: Any, prefix: str = "") -> list[tuple[str, Any]]:
    """Every (key, value) pair of a JSON-like document, the keys of a list's items prefixed by their index."""
    out: list[tuple[str, Any]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            out.append((str(key), item))
            out.extend(_walk(item, str(key)))
    elif isinstance(value, list):
        for item in value:
            out.extend(_walk(item, prefix))
    return out


# --- fixtures --------------------------------------------------------------------------------------------------------

@pytest.fixture()
def env(tmp_path: Path) -> Any:
    """The MCP fixture's project, run and findings, plus the real API server on the same database."""
    db_path, dispatcher, _server = _setup_mcp_env(tmp_path)
    _publish(dispatcher)
    clock = _Clock()
    autostart = _FakeAutostart()
    server = _start(tmp_path, db_path, clock=clock, autostart=autostart)
    environment = {
        "home": tmp_path,
        "db": db_path,
        "mcp": dispatcher,
        "server": server,
        "token": api.read_token(tmp_path),
        "clock": clock,
        "autostart": autostart,
    }
    # Publishing leaves the candidates waiting for verification; the verified findings are inserted as the
    # API tests of `test_engine_api` insert them.
    _insert_canonical_findings(environment)
    try:
        yield environment
    finally:
        server.stop()


# --- authentication --------------------------------------------------------------------------------------------------

def test_every_new_read_needs_a_token_or_a_session(env: dict[str, Any]) -> None:
    server = env["server"]
    cookie = _sign_in(server)

    for path in NEW_READS:
        status, headers, _ = _request(server, "GET", path)
        assert status == 401, path
        assert headers["www-authenticate"] == "Bearer"
        assert _get(server, path, token=env["token"])[0] == 200, path
        assert _get(server, path, cookie=cookie)[0] == 200, path


def test_a_wrong_token_is_refused_on_every_new_read(env: dict[str, Any]) -> None:
    for path in NEW_READS:
        assert _get(env["server"], path, token="agm_engine_wrong")[0] == 401, path


def test_the_job_read_accepts_a_token_or_a_session(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})
    path = f"/api/v1/jobs/{job['job_id']}"
    cookie = _sign_in(env["server"])

    assert _request(env["server"], "GET", path)[0] == 401
    assert _get(env["server"], path, token=env["token"])[0] == 200
    assert _get(env["server"], path, cookie=cookie)[0] == 200


# --- 1. a project's settings -----------------------------------------------------------------------------------------

def test_project_settings_agree_with_the_mcp_tool(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/projects/alpha/settings", token=env["token"])

    assert status == 200
    # The MCP tool's own handler, and the function the CLI prints: one builder, three surfaces.
    assert body == env["mcp"].call_tool("agimaestro_project_settings", {"project_key": "alpha"})
    with connect(env["db"]) as conn:
        assert body == project_settings.get_settings(conn, "alpha")
    assert body["project_key"] == "alpha"
    assert body["approval_mode"] in project_settings.APPROVAL_MODES


def test_an_unknown_project_settings_is_404(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/projects/nope/settings", token=env["token"])

    assert status == 404
    assert body["status"] == 404
    assert "nope" in body["error"]


def test_changing_a_project_setting_has_no_route(env: dict[str, Any]) -> None:
    # The read is a route; the change stays human-only, so a POST to it is not a route at all.
    status, _, _ = _request(
        env["server"],
        "POST",
        "/api/v1/projects/alpha/settings",
        token=env["token"],
        body=json.dumps({"approval_mode": "strict"}).encode("utf-8"),
    )

    assert status == 404


# --- 2. one finding --------------------------------------------------------------------------------------------------

def test_the_finding_page_carries_the_list_fields(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/findings/F-MCP-1", token=env["token"])

    assert status == 200
    listed = env["mcp"].call_tool(
        "agimaestro_list_findings", {"project_key": "alpha", "run_id": "RUN-MCP-1"}
    )["findings"]
    one = next(finding for finding in listed if finding["finding_id"] == "F-MCP-1")
    for key, value in one.items():
        assert body[key] == value, key
    # The page's own extras, and the two keys the listing attaches when they exist.
    assert set(body) >= {
        "evidence_sources", "file_pointer", "decisions", "merges", "repairs", "rechecks", "learned_rank",
    }
    assert body["file_pointer"] == {
        "path": "src/ledger.py",
        "symbol": "transfer_funds",
        "line_start": 42,
        "line_end": 58,
        "blob_hash": body["file_blob_hash"],
    }
    assert body["learned_rank"]["check_id"] == "BUG-CONCURRENCY"


def test_the_finding_page_carries_its_history(env: dict[str, Any]) -> None:
    _seed_history(env["db"])

    status, _, body = _get(env["server"], "/api/v1/findings/F-MCP-1", token=env["token"])

    assert status == 200
    # The decisions, oldest first, with their time, their actor, the actor's kind and the channel.
    assert [one["decision"] for one in body["decisions"]] == ["DISMISS", "APPLY"]
    assert [one["actor_kind"] for one in body["decisions"]] == ["terminal", "chat"]
    assert [one["channel"] for one in body["decisions"]] == ["terminal", "chat"]
    assert body["decisions"][0]["created_at"]
    assert body["decisions"][0]["actor"] == "user"
    # A note is repository or model text: it is returned as data, scrubbed.
    assert "supersecretvalue123" not in json.dumps(body)
    assert "<REDACTED>" in body["decisions"][0]["note"]
    # The merge: what it joined, and how it matched.
    assert body["merges"]["into"] is None
    assert body["merges"]["method"] == "family"
    assert [source["finding_id"] for source in body["merges"]["from"]] == ["F-MCP-0"]
    # The repair record, its attempts and the review that judged them.
    assert len(body["repairs"]) == 1
    repair = body["repairs"][0]
    assert repair["exec_id"] == "EXEC-1"
    assert repair["status"] == "VERIFIED"
    assert [attempt["attempt"] for attempt in repair["attempts"]] == [1, 2]
    assert repair["review"]["verdict"] == "approve"
    assert repair["execution"]["run_id"] == "RUN-MCP-1"
    # The rechecks, oldest first, with their result.
    assert [(one["kind"], one["status"]) for one in body["rechecks"]] == [
        ("tool", "TOOL_STILL_FINDS"),
        ("benchmark", "passed"),
        ("ui", "passed"),
    ]
    assert body["rechecks"][0]["detail"]["tool"] == "semgrep"
    # The runtime evidence and the after-deploy watch.
    assert body["runtime_seen"]["count"] == 3
    assert body["runtime_watch"]["merged_at"] == "2026-12-03 10:00:00"


def test_a_decision_recorded_before_channels_has_no_channel(env: dict[str, Any]) -> None:
    _seed_history(env["db"])
    with connect(env["db"]) as conn:
        # A row written before `decisions.channel` existed carries `unknown`, which the page answers as null.
        conn.execute(
            """INSERT INTO decisions(finding_id, run_id, decision, actor, channel)
               VALUES('F-MCP-1', 'RUN-MCP-1', 'DEFER', 'user', 'unknown')"""
        )
        conn.commit()

    status, _, body = _get(env["server"], "/api/v1/findings/F-MCP-1", token=env["token"])

    assert status == 200
    assert [one["channel"] for one in body["decisions"]] == ["terminal", "chat", None]
    assert [one["actor_kind"] for one in body["decisions"]] == ["terminal", "chat", "unknown"]


def test_a_merged_away_finding_still_opens(env: dict[str, Any]) -> None:
    _seed_history(env["db"])

    status, _, body = _get(env["server"], "/api/v1/findings/F-MCP-2", token=env["token"])

    assert status == 200
    assert body["finding_id"] == "F-MCP-2"
    assert body["merges"]["into"] == "F-MCP-1"
    assert body["decisions"] == []
    assert body["repairs"] == []
    assert body["rechecks"] == []


def test_an_unknown_finding_is_404(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/findings/F-NOPE", token=env["token"])

    assert status == 404
    assert body["status"] == 404


def test_the_finding_document_is_the_builder(env: dict[str, Any]) -> None:
    _seed_history(env["db"])

    status, _, body = _get(env["server"], "/api/v1/findings/F-MCP-1", token=env["token"])

    assert status == 200
    assert body == finding_detail.finding_document(env["db"], "F-MCP-1")


# --- 3. a job's steps, budget and log tail ---------------------------------------------------------------------------

def test_the_job_document_carries_the_steps_the_budget_and_the_log_tail(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})
    # Only this job: the fixture's own verification job, if it queued one, is not the one under test.
    jobs.claim(env["db"], "owner-1", kinds=["selftest"], lease_seconds=60)
    jobs.set_step(env["db"], job["job_id"], "middle")
    _write_job_log(env["home"], job["job_id"], ["starting", "middle", "done"])

    status, _, body = _get(env["server"], f"/api/v1/jobs/{job['job_id']}", token=env["token"])

    assert status == 200
    assert body["steps"] == [
        {
            "name": "middle",
            "state": jobs.RUNNING,
            "started_at": body["started_at"],
            "finished_at": None,
        }
    ]
    assert body["log_tail"] == ["starting", "middle", "done"]
    assert "budget" in body
    # The CLI's own document, from the same builder: `jobs show --json` prints exactly this.
    assert body == jobs.job_document(
        jobs.get_job(env["db"], job["job_id"]), db_path=env["db"], home=env["home"]
    )


def test_the_log_tail_is_scrubbed_and_capped(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})
    token = "agm_engine_" + "A" * 43
    lines = [f"line {number}" for number in range(1, 251)]
    lines[249] = f"the request carried Authorization: Bearer {token}"
    _write_job_log(env["home"], job["job_id"], lines)

    status, _, body = _get(env["server"], f"/api/v1/jobs/{job['job_id']}", token=env["token"])

    assert status == 200
    assert len(body["log_tail"]) == jobs.LOG_TAIL_LINES
    assert body["log_tail"][0] == "line 51"
    assert token not in json.dumps(body)
    assert "<REDACTED>" in body["log_tail"][-1]


def test_the_log_tail_keeps_a_complete_first_line_at_the_window_boundary(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})
    # The window is the last LOG_TAIL_MAX_BYTES bytes. Here it starts exactly on a line boundary and fills it, so
    # its first line is complete and must be kept, not dropped as a fragment.
    head = b"first of the window\nmiddle\n"
    filler = b"x" * (jobs.LOG_TAIL_MAX_BYTES - len(head) - len(b"last\n"))
    _write_job_log_bytes(env["home"], job["job_id"], b"header\n" + head + b"last" + filler + b"\n")

    status, _, body = _get(env["server"], f"/api/v1/jobs/{job['job_id']}", token=env["token"])

    assert status == 200
    assert body["log_tail"][:2] == ["first of the window", "middle"]
    assert len(body["log_tail"]) == 3


def test_the_log_tail_drops_a_partial_first_line(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})
    # A window that starts inside a line: its first fragment is not a line of the log.
    _write_job_log_bytes(
        env["home"], job["job_id"], b"x" * (jobs.LOG_TAIL_MAX_BYTES + 10) + b"\nfirst\nlast\n"
    )

    status, _, body = _get(env["server"], f"/api/v1/jobs/{job['job_id']}", token=env["token"])

    assert status == 200
    assert body["log_tail"] == ["first", "last"]


def test_a_job_without_a_log_or_a_step_has_empty_extras(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})

    status, _, body = _get(env["server"], f"/api/v1/jobs/{job['job_id']}", token=env["token"])

    assert status == 200
    assert body["steps"] == []
    assert body["log_tail"] == []


def test_an_unknown_job_is_still_404(env: dict[str, Any]) -> None:
    assert _get(env["server"], "/api/v1/jobs/JOB-NOPE", token=env["token"])[0] == 404


# --- 4. the pinned tools ---------------------------------------------------------------------------------------------

def test_tools_status_agrees_with_the_cli_document(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/tools", token=env["token"])

    assert status == 200
    # `agimaestro tools status --json` prints `tool_runner.tools_status()` for the same data directory.
    assert body == tool_runner.tools_status(env["home"])
    assert body["tools"]
    # Read-only: the test suite disables Docker and the tools, so nothing was probed or run.
    assert body["runtime"]["available"] is False
    for tool in body["tools"]:
        assert tool["mode"] == tool_runner.MODE_NOT_AVAILABLE
        assert tool["image_present"] is None


def test_pulling_a_tool_has_no_route(env: dict[str, Any]) -> None:
    assert _get(env["server"], "/api/v1/tools/pull", token=env["token"])[0] == 404


# --- 5. the effective configuration ----------------------------------------------------------------------------------

def test_the_settings_document_is_the_allow_list(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/settings", token=env["token"])

    assert status == 200
    assert set(body) == DOCUMENT_FIELDS
    assert body["count"] == len(body["settings"])
    assert [one["key"] for one in body["settings"]] == [spec.key for spec in gui_settings.SETTINGS_ALLOW_LIST]
    # One group per table of config.toml, each with the fields its kind names (ADR 0019 §2.3).
    assert [group["table"] for group in body["groups"]] == [
        group.table for group in gui_settings.SETTINGS_GROUPS
    ]
    for group in body["groups"]:
        assert group["kind"] in gui_settings.GROUP_KINDS
        # The advisor group also carries its permission block: the mode, the workspace and the warnings (ADR 0019 §3).
        extra = {"permission"} if group["table"] == "advisor" else set()
        assert set(group) == GROUP_FIELDS[group["kind"]] | extra
        for field in group.get("item_schema") or group.get("entry_schema") or []:
            assert set(field) <= FIELD_FIELDS
            assert field["type"] in gui_settings.SCHEMA_TYPES
    for one in body["settings"]:
        assert set(one) <= SETTING_FIELDS
        assert one["source"] in gui_settings.SETTING_SOURCES
        assert one["type"] in gui_settings.SETTING_TYPES
        # When a change takes effect: the next job the Engine runs, or the next Engine start (ADR 0018 §2).
        assert one["applies"] in gui_settings.SETTING_APPLIES
        value = one["value"]
        if one["type"] == "integer":
            assert isinstance(value, int) and not isinstance(value, bool)
            if "minimum" in one:
                assert value >= one["minimum"]
            if "maximum" in one:
                assert value <= one["maximum"]
        elif one["type"] == "number":
            assert isinstance(value, (int, float)) and not isinstance(value, bool)
        elif one["type"] == "boolean":
            assert isinstance(value, bool)
        elif one["type"] == "string_list":
            assert isinstance(value, list)
            for item in value:
                assert isinstance(item, str)
                if "choices" in one:
                    assert item in one["choices"]
        elif one["type"] == "choice":
            # A choice may have no value yet: the advisor's backend is one before `advisor set`.
            assert value is None or (isinstance(value, str) and value in one["choices"])
        else:
            # `string`, `path` and `url`: text, or `None` when the program has no value for it yet (the advisor's
            # backend and model before `advisor set`).
            assert value is None or isinstance(value, str)
    # The document is the builder's own answer, so the screen and the code read one function.
    assert body == gui_settings.settings_document()


def test_the_settings_document_never_carries_a_secret(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/settings", token=env["token"])

    assert status == 200
    for one in body["settings"]:
        reason = _key_reason(one["key"])
        assert reason is None, f"{one['key']}: {reason}"
        for field in ("value", "default"):
            if isinstance(one[field], str):
                reason = _secret_reason(one[field])
                assert reason is None, f"{one['key']}.{field}: {reason}"
        for choice in one.get("choices") or []:
            reason = _secret_reason(str(choice))
            assert reason is None, f"{one['key']}.choices: {reason}"
    # The whole answer, walked: no key and no string value looks like a credential, a path or a URL.
    for key, value in _walk(body):
        assert _key_reason(key) is None or key in SETTING_FIELDS, key
        if isinstance(value, str):
            reason = _secret_reason(value)
            assert reason is None, f"{key}: {reason}"


def test_a_config_value_reports_its_source(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        paths,
        "load_config",
        lambda *args, **kwargs: {"engine": {"max_jobs": 3}, "retention": {"record_days": 30}},
    )

    status, _, body = _get(env["server"], "/api/v1/settings", token=env["token"])

    assert status == 200
    by_key = {one["key"]: one for one in body["settings"]}
    assert by_key["engine.max_jobs"]["value"] == 3
    assert by_key["engine.max_jobs"]["source"] == "config"
    assert by_key["engine.max_jobs"]["default"] == 2
    assert by_key["retention.record_days"]["value"] == 30
    assert by_key["retention.record_days"]["source"] == "config"
    # A key the file does not set keeps its default and says so.
    assert by_key["engine.max_quota_parks"]["source"] == "default"
    assert by_key["engine.max_quota_parks"]["value"] == by_key["engine.max_quota_parks"]["default"]


def test_a_configuration_the_program_refuses_is_400(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: {"retention": {"record_days": 0}})

    status, _, body = _get(env["server"], "/api/v1/settings", token=env["token"])

    assert status == 400
    assert "record_days" in body["error"]


def test_the_settings_document_never_dumps_the_whole_configuration() -> None:
    document = gui_settings.settings_document(
        {"engine": {"max_jobs": 2, "nope": 1}, "advisor": {"backend": "claude"}, "nope": {"x": 1}}
    )

    tables = [group["table"] for group in document["groups"]]
    # A table the document does not name is not in the answer, whatever the file holds.
    assert "nope" not in tables
    assert tables == [group.table for group in gui_settings.SETTINGS_GROUPS]
    keys = [one["key"] for one in document["settings"]]
    # A key the program does not read is not in the answer either.
    assert "engine.nope" not in keys
    assert keys == [spec.key for spec in gui_settings.SETTINGS_ALLOW_LIST]


# --- 6. the Engine's autostart entry and its maintenance runs ---------------------------------------------------------

def test_the_status_document_carries_the_autostart_entry_and_the_maintenance_runs(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/status", token=env["token"])

    assert status == 200
    autostart = body["engine"]["autostart"]
    # What `agimaestro engine status` reports about the entry: installed, enabled, the mechanism and the last result.
    assert autostart["installed"] is True
    assert autostart["enabled"] is True
    assert autostart["platform"] == "windows"
    assert autostart["last_result"] == 0
    # Exactly the allow-list's fields the builder answered, and nothing else — plus `probe_failed`, the one field the
    # API derives: this builder document carries a reason, so the platform could not answer (engine-a-4).
    derived = {"probe_failed"}
    assert set(autostart) == (set(api.AUTOSTART_FIELDS) & set(AUTOSTART_PROBE_DOCUMENT)) | derived
    assert autostart["probe_failed"] is True
    assert body["engine"]["maintenance_runs"] == []


def test_the_engine_document_never_carries_a_path_or_a_command_line(env: dict[str, Any]) -> None:
    status, _, body = _get(env["server"], "/api/v1/status", token=env["token"])

    assert status == 200
    for key, value in _walk(body["engine"]):
        if isinstance(value, str):
            reason = _path_reason(value)
            assert reason is None, f"{key}: {reason}"
    # The builder's own path and command-line fields are left out, not blanked: the task's path, the environment
    # file, the unit's file, the linger command line and the probe's reason.
    for field in ("entry", "task", "env_file", "unit", "linger", "reason"):
        assert field not in body["engine"]["autostart"], field


def test_the_autostart_probe_is_cached_for_a_minute(env: dict[str, Any]) -> None:
    probe = env["autostart"]
    assert probe.calls == 0

    _get(env["server"], "/api/v1/status", token=env["token"])
    _get(env["server"], "/api/v1/status", token=env["token"])

    # One probe for both reads: a screen that refreshes starts no platform tool per request.
    assert probe.calls == 1

    env["clock"].advance(seconds=api.AUTOSTART_CACHE_SECONDS + 1)
    _, _, body = _get(env["server"], "/api/v1/status", token=env["token"])

    # The old answer is returned at once, and the next one is read behind it: a minute never costs a screen a wait.
    assert body["engine"]["autostart"]["installed"] is True
    deadline = time.monotonic() + 10
    while probe.calls < 2 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert probe.calls == 2


def test_the_engine_reads_the_login_entry_before_the_first_screen_asks(env: dict[str, Any]) -> None:
    env["server"].warm()
    deadline = time.monotonic() + 10
    while env["autostart"].calls < 1 and time.monotonic() < deadline:
        time.sleep(0.02)
    _get(env["server"], "/api/v1/status", token=env["token"])
    assert env["autostart"].calls == 1


def test_a_slow_autostart_probe_never_holds_the_status_read(tmp_path: Path) -> None:
    release = threading.Event()

    def slow_probe(_home: Path) -> dict[str, Any]:
        release.wait(30)
        return dict(AUTOSTART_PROBE_DOCUMENT)

    db_path, _dispatcher, _server = _setup_mcp_env(tmp_path)
    server = _start(tmp_path, db_path, autostart=slow_probe)
    try:
        token = api.read_token(tmp_path)
        started = time.monotonic()
        status, _, body = _get(server, "/api/v1/status", token=token)
        # The read waited for the probe at most the bound, then answered without it.
        assert time.monotonic() - started < api.AUTOSTART_WAIT_SECONDS + 5
        assert status == 200
        assert body["engine"]["autostart"] == {"checking": True}

        release.set()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            _, _, body = _get(server, "/api/v1/status", token=token)
            if "checking" not in body["engine"]["autostart"]:
                break
            time.sleep(0.05)
        assert body["engine"]["autostart"]["installed"] is True
    finally:
        release.set()
        server.stop()


def test_a_maintenance_job_appears_in_the_maintenance_runs(env: dict[str, Any]) -> None:
    job = jobs.enqueue(env["db"], "maintenance", payload={})
    jobs.claim(env["db"], "owner-1", kinds=["maintenance"], lease_seconds=60)
    jobs.complete(env["db"], job["job_id"], result={"counts": {"deleted": 3, "bytes": 1024}})

    status, _, body = _get(env["server"], "/api/v1/status", token=env["token"])

    assert status == 200
    runs = body["engine"]["maintenance_runs"]
    assert [run["job_id"] for run in runs] == [job["job_id"]]
    assert runs[0]["state"] == jobs.SUCCEEDED
    assert runs[0]["started_at"]
    assert runs[0]["finished_at"]
    # The counts the job's result carries, and nothing else of the result.
    assert runs[0]["counts"] == {"deleted": 3, "bytes": 1024}


def test_the_maintenance_runs_are_the_latest_ten_newest_first(env: dict[str, Any]) -> None:
    for _ in range(api.MAINTENANCE_RUNS_LIMIT + 2):
        jobs.enqueue(env["db"], "maintenance", payload={})
    # A job of another kind is not a maintenance run.
    jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})

    status, _, body = _get(env["server"], "/api/v1/status", token=env["token"])

    assert status == 200
    runs = body["engine"]["maintenance_runs"]
    assert len(runs) == api.MAINTENANCE_RUNS_LIMIT == 10
    newest = jobs.list_jobs(env["db"], kind="maintenance", limit=api.MAINTENANCE_RUNS_LIMIT)
    assert [run["job_id"] for run in runs] == [row["job_id"] for row in newest]
    assert [run["state"] for run in runs] == [jobs.QUEUED] * api.MAINTENANCE_RUNS_LIMIT
    assert [run["counts"] for run in runs] == [{}] * api.MAINTENANCE_RUNS_LIMIT


def test_the_apply_policy_read_is_the_show_command(env: dict[str, Any]) -> None:
    from agi_maestro import apply_policy

    status, _, body = _get(env["server"], "/api/v1/apply-policy", token=env["token"])
    assert status == 200
    with connect(env["db"]) as conn:
        assert body == apply_policy.policy_document(conn)

    status, _, body = _get(env["server"], "/api/v1/apply-policy?project=alpha", token=env["token"])
    assert status == 200
    assert body["project_key"] == "alpha" and "effective_policy" in body

    assert _get(env["server"], "/api/v1/apply-policy?project=nope", token=env["token"])[0] == 404
    assert _get(env["server"], "/api/v1/apply-policy")[0] == 401


def test_run_detail_includes_active_execution_approval_metadata_without_token(env: dict[str, Any]) -> None:
    """GET /api/v1/runs/<run_id> returns non-secret approval metadata when active, never the token."""
    from datetime import datetime, timedelta, timezone

    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    secret_token = "agya_super_secret_token_should_never_leak"

    # Without any approval row, execution_approval is null.
    status, _, body = _get(env["server"], "/api/v1/runs/RUN-MCP-1", token=env["token"])
    assert status == 200
    assert body["execution_approval"] is None

    # With an active, unexpired AUTHORIZED approval, metadata is returned and the token is never present.
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO execution_approvals(
                   approval_id, project_key, run_id, approval_token, approved_finding_ids,
                   base_commit, working_tree_hash, status, authorized_by, expires_at
               ) VALUES('APPR-ACTIVE-1', 'alpha', 'RUN-MCP-1', ?, '["F-MCP-1"]',
                        'abc123', 'tree123', 'AUTHORIZED', 'user', ?)""",
            (secret_token, future),
        )
        conn.commit()

    status, _, body = _get(env["server"], "/api/v1/runs/RUN-MCP-1", token=env["token"])
    assert status == 200
    assert body["execution_approval"] == {
        "approval_id": "APPR-ACTIVE-1",
        "status": "AUTHORIZED",
        "expires_at": future,
        "approved_finding_ids": ["F-MCP-1"],
    }
    assert secret_token not in json.dumps(body)
    assert "approval_token" not in body["execution_approval"]

    # An expired approval is not returned.
    with connect(env["db"]) as conn:
        conn.execute(
            "UPDATE execution_approvals SET expires_at=? WHERE approval_id='APPR-ACTIVE-1'",
            (past,),
        )
        conn.commit()
    status, _, body = _get(env["server"], "/api/v1/runs/RUN-MCP-1", token=env["token"])
    assert status == 200
    assert body["execution_approval"] is None

    # A consumed approval is not returned even when unexpired.
    with connect(env["db"]) as conn:
        conn.execute(
            "UPDATE execution_approvals SET expires_at=?, consumed_at=? WHERE approval_id='APPR-ACTIVE-1'",
            (future, past),
        )
        conn.commit()
    status, _, body = _get(env["server"], "/api/v1/runs/RUN-MCP-1", token=env["token"])
    assert status == 200
    assert body["execution_approval"] is None


def test_cancel_job_and_decisions_commit_invalidate_alerts_and_autostart_caches(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelling a job, committing a decision, or answering a permission card drops the alerts cache;
    engine.install/uninstall also drop the autostart cache."""
    server = env["server"]

    # 1. Prime alerts cache, then cancel a job: cache must be cleared immediately.
    status, _, _ = _get(server, "/api/v1/alerts", token=env["token"])
    assert status == 200
    assert server._alerts_cache is not None

    job = jobs.enqueue(env["db"], "selftest", payload={"seconds": 0})
    status, _, _ = _request(
        server,
        "POST",
        f"/api/v1/jobs/{job['job_id']}/cancel",
        token=env["token"],
        body=b"{}",
    )
    assert status == 200
    assert server._alerts_cache is None

    # 2. Prime alerts + autostart caches, then commit engine.install via decisions_commit: both caches drop.
    status, _, _ = _get(server, "/api/v1/alerts", token=env["token"])
    assert status == 200
    status, _, _ = _get(server, "/api/v1/status", token=env["token"])
    assert status == 200
    assert server._alerts_cache is not None
    assert server._autostart_cache is not None

    password = "test-gui-password-123"
    setup_status, setup_headers, _ = _request(
        server,
        "POST",
        "/ui/api/password",
        headers={"Origin": f"http://127.0.0.1:{server.port}", "X-AGI-Maestro": "1"},
        body=json.dumps(password_payload(server.home, password)).encode("utf-8"),
    )
    assert setup_status == 200
    cookie = setup_headers["set-cookie"].split(";", 1)[0]

    # The install itself is another module's test: here it only has to succeed, and it must never reach this machine.
    from agi_maestro import cli

    monkeypatch.setattr(cli, "install_engine_autostart", lambda *args, **kwargs: {"status": "INSTALLED"})
    prev_status, _, prev_body = _request(
        server,
        "POST",
        "/ui/api/ops/preview",
        cookie=cookie,
        headers={"Origin": f"http://127.0.0.1:{server.port}", "X-AGI-Maestro": "1"},
        body=json.dumps({"family": "engine.install", "payload": {}}).encode("utf-8"),
    )
    assert prev_status == 200, prev_body
    preview = json.loads(prev_body.decode("utf-8"))

    commit_status, _, commit_raw = _request(
        server,
        "POST",
        "/ui/api/ops/commit",
        cookie=cookie,
        headers={"Origin": f"http://127.0.0.1:{server.port}", "X-AGI-Maestro": "1"},
        body=json.dumps(
            {
                "family": "engine.install",
                "payload": {},
                "preview_token": preview["preview_token"],
                "password": password,
            }
        ).encode("utf-8"),
    )
    assert commit_status == 200, commit_raw
    assert server._alerts_cache is None
    assert server._autostart_cache is None
