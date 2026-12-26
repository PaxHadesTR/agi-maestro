"""ADR 0019 §2.1 and §2.4, part 6c: the off-machine sends and the credentials from the GUI.

Every test here is hermetic. The API tests start the real server in a thread on port 0 against a `tmp_path` home and
call it with `http.client`; the twin tests run the terminal command on a second database and data directory with the
same seed, so "the GUI runs the terminal's own code path" is a comparison of calls and rows and not a claim. No test
starts a real Engine, an agent CLI, a browser, Docker, a download or a network call: `gh` and `git` are the modules'
own runner seams, and the webhook's POST goes through a fake opener.

What is pinned:

- the five families of this part are `offmachine`, and the preview answers `class` and `critical == (class !=
  "routine")`;
- each preview's items are the ones the GUI renders, with the fields it reads: `report.upload` names the destination,
  the repository, the ref, the commit, the visibility, the SARIF document (its results, rules, files and first paths)
  and the credential by name; `advisories.export` names the repository, the visibility, one `issue` per advisory to
  open and one `skipped` per advisory that already has an issue, each with its labels and its `exported` flag;
  `notify.webhook_set` and `notify.webhook_remove` name the webhook by its origin, its events and its payload fields,
  and there is no `secret` item at all; `engine.rotate_token` names the token with the file it is written to and the
  clients that use it, and the GUI session that stays;
- each commit equals the terminal path's effect through the seams, on a twin database and data directory;
- the webhook's path and its query appear in no preview, commit answer, error, alert, event or job row, and the
  rotated token appears in no answer and no log;
- an unknown run or advisory is refused at preview;
- the webhook read answers the origin and the format and nothing else;
- the password is required for every family of this part, and a wrong one is the sign-in's own refusal;
- the terminal's human-only gate is unchanged: no TTY and the advisor role still refuse every one of these commands.
"""

from __future__ import annotations

import argparse
import base64
import builtins
import getpass
import gzip
import http.client
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_setup import password_payload  # noqa: E402

from agi_maestro import (  # noqa: E402
    advisories,
    alerts,
    cli,
    cli_exit,
    gui_auth,
    gui_decisions,
    mcp_auth,
    notifications,
    paths,
    sarif,
)
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.engine import api  # noqa: E402

PASSWORD = "mango-tuesday-42"
REPOSITORY = "owner/name"
REPOSITORY_NAME = "name"
COMMIT = "a" * 40
# The webhook the tests set: a path and a query that are secrets. Neither may appear in an answer, a log, an event or a
# job row (ADR 0019 §2.4). There is no signing secret: the terminal's `notify webhook set` takes none.
WEBHOOK_HOST = "hooks.example.com"
WEBHOOK_PATH = "/services/T000/B000/abcdefghijklmnopqrstuvwxyz"
WEBHOOK_QUERY = "token=query-secret-42"
WEBHOOK_URL = f"https://{WEBHOOK_HOST}{WEBHOOK_PATH}?{WEBHOOK_QUERY}"
WEBHOOK_ORIGIN = f"https://{WEBHOOK_HOST}"
# The events the fixed `[notifications]` table delivers, so a preview names exactly two.
WEBHOOK_EVENTS = ("REPORT_READY", "JOB_FAILED")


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


def _auth_output(*, scopes: str = "'gist', 'repo', 'security_events'") -> str:
    """A `gh auth status` block as gh prints it: the active account's `Token scopes` line is the one that counts."""
    return "\n".join(
        [
            "github.com",
            "  Logged in to github.com account octocat (keyring)",
            "  - Active account: true",
            "  - Git operations protocol: https",
            "  - Token: gho_************************************",
            f"  - Token scopes: {scopes}",
        ]
    )


class _Gh:
    """A fake `gh`/`git` runner: it records every call and answers from a script, so nothing leaves the machine."""

    def __init__(self, *, visibility: str = "public", auth_ok: bool = True,
                 issue_url: str = "https://github.com/owner/name/issues/7",
                 labels: tuple[str, ...] = ("agimaestro", "advisory", "high", "low", "medium")) -> None:
        self.calls: list[list[str]] = []
        self.bodies: list[dict[str, Any]] = []
        self.visibility = visibility
        self.auth_ok = auth_ok
        self.issue_url = issue_url
        self.labels = list(labels)

    def __call__(self, cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        if "--input" in cmd:
            # The body file exists only for the call: read it now, as `gh` would.
            self.bodies.append(json.loads(Path(cmd[cmd.index("--input") + 1]).read_text(encoding="utf-8")))
        if cmd[:3] == ["gh", "auth", "status"]:
            return subprocess.CompletedProcess(cmd, 0 if self.auth_ok else 1, _auth_output(), "")
        if cmd[:3] == ["gh", "repo", "view"]:
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"nameWithOwner": REPOSITORY, "visibility": self.visibility}), ""
            )
        if cmd[:3] == ["gh", "label", "list"]:
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps([{"name": name} for name in self.labels]), ""
            )
        if cmd[:3] == ["gh", "label", "create"]:
            self.labels.append(str(cmd[3]))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:3] == ["gh", "issue", "create"]:
            return subprocess.CompletedProcess(cmd, 0, f"{self.issue_url}\n", "")
        if cmd[:2] == ["gh", "api"] and any("code-scanning" in part for part in cmd):
            return subprocess.CompletedProcess(
                cmd, 0, json.dumps({"id": "upload-1", "url": "https://example.test/u/1"}), ""
            )
        if cmd[:2] == ["gh", "api"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps({"private": self.visibility != "public", "visibility": self.visibility}),
                "",
            )
        if cmd[:2] == ["git", "-C"] and "symbolic-ref" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "origin/main\n", "")
        if cmd[:2] == ["git", "-C"] and "rev-parse" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "abc123\n", "")
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected call")

    def upload_document(self) -> dict[str, Any]:
        """The SARIF document the fake received in the last body's `sarif` field, decoded as GitHub decodes it."""
        for body in reversed(self.bodies):
            if "sarif" in body:
                raw = base64.b64decode(body["sarif"])
                return json.loads(gzip.decompress(raw).decode("utf-8"))
        raise AssertionError("no upload was sent")

    def issue_commands(self) -> list[list[str]]:
        return [cmd for cmd in self.calls if cmd[:3] == ["gh", "issue", "create"]]

    def preflight_calls(self) -> list[list[str]]:
        """The reads `sarif.preflight_upload` makes: the login, the repository facts and the default branch."""
        return [
            cmd
            for cmd in self.calls
            if cmd[:3] == ["gh", "auth", "status"]
            or (cmd[:2] == ["gh", "api"] and not any("code-scanning" in part for part in cmd))
            or (cmd[:2] == ["git", "-C"])
        ]


class _Response:
    """A fake HTTP response: a status and a small body, usable as a context manager."""

    def __init__(self, status: int = 200, body: bytes = b"ok") -> None:
        self.status = status
        self._body = body

    def read(self, size: int = -1) -> bytes:
        return self._body[:size] if size and size > 0 else self._body

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False


class _Opener:
    """A fake `urllib` opener: it records every request and answers 200, so no POST leaves the machine."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []

    def open(self, request: Any, timeout: float | None = None) -> _Response:
        self.requests.append({"request": request, "timeout": timeout})
        return _Response(200)


def _resolver(*addresses: str) -> Any:
    """A fake DNS resolver: every name resolves to the addresses given, and nothing is looked up."""

    def lookup(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [(2, 1, 6, "", (address, port)) for address in addresses]

    return lookup


def _config() -> dict[str, Any]:
    """The fixed `[notifications]` table the tests read: the webhook on, and exactly two events."""
    return {"notifications": {"webhook": True, "events": list(WEBHOOK_EVENTS)}}


def _findings(key: str, run_id: str) -> list[dict[str, Any]]:
    """Two defects and two advisories: one advisory already has an issue, so an export skips it."""
    base = {
        "project_key": key,
        "run_id": run_id,
        "category": "bugs",
        "check_id": "BUG-LOGIC",
        "evidence_class": "E2",
        "severity": "MEDIUM",
        "confidence": "LIKELY",
        "evidence": "evidence",
        "impact": "impact",
        "recommendation": "recommendation",
        "lifecycle": "OPEN",
        "verification_status": "VERIFIED",
    }
    return [
        {
            **base,
            "finding_id": "F-CRIT",
            "fingerprint": "a" * 32,
            "title": "Unlocked read-modify-write",
            "check_id": "BUG-CONCURRENCY",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "file_path": "src/ledger.py",
            "line_start": 42,
            "line_end": 58,
        },
        {
            **base,
            "finding_id": "F-MED",
            "fingerprint": "b" * 32,
            "title": "Timeout is not bounded",
            "check_id": "BUG-ERRORS",
            "file_path": "src/client.py",
            "line_start": 10,
            "line_end": 12,
        },
        {
            **base,
            "finding_id": "F-ADV",
            "fingerprint": "c" * 32,
            "title": "Tenant isolation could be tighter",
            "category": "security",
            "check_id": "SEC-AUTHZ",
            "evidence_class": "E4",
            "advisory_origin": "candidate",
            "severity": "HIGH",
            "confidence": "SPECULATIVE",
            "file_path": "src/auth.py",
            "line_start": 7,
            "line_end": 9,
        },
        {
            **base,
            "finding_id": "F-ADV-DONE",
            "fingerprint": "d" * 32,
            "title": "The refund path has no effective test",
            "category": "tests",
            "check_id": "TEST-REFUND",
            "evidence_class": "E4",
            "advisory_origin": "advisory",
            "severity": "LOW",
            "confidence": "SPECULATIVE",
            "file_path": None,
            "line_start": None,
            "line_end": None,
            "issue_url": "https://github.com/owner/name/issues/3",
        },
    ]


def _insert_finding(conn: Any, finding: dict[str, Any]) -> None:
    row = dict(finding)
    columns = ", ".join(row)
    placeholders = ", ".join("?" for _ in row)
    conn.execute(f"INSERT INTO findings({columns}) VALUES({placeholders})", tuple(row.values()))


def _seed(db_path: Path, tmp_path: Path, *, key: str = "alpha", run_id: str = "RUN-1") -> Path:
    """One registered project with a repository, one run ready for review, and its findings."""
    repo = tmp_path / f"repo-{key}"
    repo.mkdir(parents=True, exist_ok=True)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES(?, ?, ?, ?)",
            (key, key.title(), str(repo), f"p-{key}"),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash, started_at) "
            "VALUES(?, ?, 'READY_FOR_REVIEW', ?, 'tree-hash', '2026-12-01 10:00:00')",
            (run_id, key, COMMIT),
        )
        for finding in _findings(key, run_id):
            _insert_finding(conn, finding)
        conn.commit()
    return repo


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A throw-away database, the fake `gh`/`git` seam, and the real API server on it."""
    db_path = tmp_path / "database" / "agi-maestro.db"
    initialize(db_path)
    _seed(db_path, tmp_path)
    clock = _Clock()
    gh = _Gh()
    monkeypatch.setattr(sarif, "RUN", gh)
    monkeypatch.setattr(advisories, "RUN", gh)
    # The configuration is this test's own: no `[notifications]` and no `[budget]` from the developer's machine, and
    # the secrets file lives in this test's own directory, so one test's webhook never reaches the next.
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: _config())
    monkeypatch.setattr(paths, "secrets_path", lambda *args, **kwargs: tmp_path / "config" / "secrets.toml")
    api.ensure_token(tmp_path)
    log: list[tuple[str, dict[str, Any]]] = []
    server = api.start_server(
        home=tmp_path, db_path=db_path, clock=clock, log=lambda event, **fields: log.append((event, fields))
    )
    environment = {
        "home": tmp_path,
        "db": db_path,
        "server": server,
        "clock": clock,
        "cookie": _cookie(server),
        "log": log,
        "gh": gh,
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


def _commit_ok(env: dict[str, Any], family: str, payload: Any, *, password: Any = PASSWORD) -> dict[str, Any]:
    """Preview and commit one family, and answer the commit's result."""
    preview = _preview(env, family, payload)
    status, answer = _commit(env, family, payload, preview["preview_token"], password=password)
    assert status == 200, answer
    return answer["result"]


def _items(body: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    return [item for item in body["items"] if item["kind"] == kind]


def _kinds(body: dict[str, Any]) -> list[str]:
    return [str(item["kind"]) for item in body["items"]]


def _rows(db_path: Path, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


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
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    return db


def _twin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str = "twin") -> Path:
    """A second database and data directory, seeded with the same project, for the terminal's own run."""
    twin = tmp_path / name
    twin.mkdir()
    db = _cli_paths(twin, monkeypatch)
    _seed(db, twin)
    return db


def _document() -> dict[str, Any]:
    """One notification document, as a delivery builds it."""
    return {
        "notification_id": 1,
        "project_key": "alpha",
        "event": "REPORT_READY",
        "severity": "info",
        "title": "The report of run RUN-1 is ready",
        "ids": {"run_id": "RUN-1"},
        "link": None,
        "created_at": "2026-12-01 10:00:00",
    }


def _without_body_file(cmd: list[str]) -> list[str]:
    """One `gh issue create` argument list with its temporary body file replaced by a placeholder.

    The body file's name is a fresh temporary file per call, so two runs of the same command differ only there; the
    body itself is compared through the file the fake read.
    """
    parts = list(cmd)
    if "--body-file" in parts:
        parts[parts.index("--body-file") + 1] = "<body>"
    return parts


# --- the class of every family ---------------------------------------------------------------------------------------

PAYLOADS: dict[str, dict[str, Any]] = {
    "report.upload": {"run_id": "RUN-1"},
    "advisories.export": {"run_id": "RUN-1", "advisories": ["F-ADV"]},
    "notify.webhook_set": {"url": WEBHOOK_URL},
    "notify.webhook_remove": {},
    "engine.rotate_token": {},
}


def test_the_families_of_this_part_are_the_ones_adr_0019_gives_it() -> None:
    """The static table: the five off-machine sends and credentials of part 6c, and no other group holds them."""
    assert set(gui_decisions.SEND_FAMILIES) == {
        "report.upload",
        "advisories.export",
        "notify.webhook_set",
        "notify.webhook_remove",
        "engine.rotate_token",
    }
    assert set(PAYLOADS) == set(gui_decisions.SEND_FAMILIES)
    for family in PAYLOADS:
        assert family in gui_decisions.ALL_FAMILIES
        assert family not in gui_decisions.FAMILIES
        assert family not in gui_decisions.OPERATION_FAMILIES
        assert family not in gui_decisions.SETTINGS_FAMILIES
        assert family not in gui_decisions.MODEL_FAMILIES
        assert family not in gui_decisions.ENGINE_FAMILIES
        assert family not in gui_decisions.OFFMACHINE_FAMILIES
        assert family not in gui_decisions.REPOSITORY_FAMILIES
        assert family in gui_decisions.OPERATION_LABELS
    assert gui_decisions.CLASS_OFFMACHINE in gui_decisions.CLASSES


def test_every_family_of_this_part_is_offmachine(env: dict[str, Any]) -> None:
    """ADR 0019 §2.1: a send off the machine or a credential is `offmachine`, and the preview says so."""
    notifications.write_webhook(WEBHOOK_URL)
    for family, payload in PAYLOADS.items():
        body = _preview(env, family, payload)
        assert body["family"] == family
        assert body["class"] == gui_decisions.CLASS_OFFMACHINE, (family, body)
        assert body["critical"] is True, (family, body)
        assert body["title"], family
        assert body["items"], family


# --- report.upload: the items the GUI renders ------------------------------------------------------------------------

def test_the_report_upload_preview_names_the_destination_the_repository_the_ref_and_the_commit(
    env: dict[str, Any],
) -> None:
    """The destination, the repository, the ref, the commit and the visibility, each as its own item."""
    body = _preview(env, "report.upload", {"run_id": "RUN-1"})

    assert body["title"] == f"Upload the SARIF document of RUN-1 to {REPOSITORY}"
    assert _kinds(body) == [
        "destination",
        "repository",
        "ref",
        "commit",
        "visibility",
        "sarif",
        "credential",
    ]
    destination = _items(body, "destination")[0]
    assert destination["id"] == "code_scanning"
    assert destination["label"] == "Destination"
    assert destination["detail"] == "GitHub code scanning"
    repository = _items(body, "repository")[0]
    assert repository["id"] == REPOSITORY_NAME
    assert repository["label"] == "GitHub repository"
    assert repository["detail"] == REPOSITORY
    ref = _items(body, "ref")[0]
    assert ref["id"] == "refs/heads/main"
    assert ref["label"] == "Ref"
    assert ref["detail"] == "refs/heads/main"
    commit = _items(body, "commit")[0]
    assert commit["id"] == COMMIT
    assert commit["label"] == "Commit"
    assert commit["detail"] == COMMIT
    visibility = _items(body, "visibility")[0]
    assert visibility["id"] == "public"
    assert visibility["label"] == "Repository visibility"
    assert visibility["detail"] == "public"
    for item in body["items"]:
        assert item["before"] is None, item
        assert item["after"] is None, item


def test_the_report_upload_preview_names_the_sarif_documents_counts_and_its_first_paths(
    env: dict[str, Any],
) -> None:
    """The document's results, rules, files and first paths are fields, not only prose.

    The item also carries the digest of the document that is sent, so the preview token covers the whole payload and
    not only its counts (ADR 0019 §2.1).
    """
    body = _preview(env, "report.upload", {"run_id": "RUN-1"})

    document = _items(body, "sarif")[0]
    assert document["id"] == "sarif"
    assert document["label"] == "SARIF document"
    assert document["detail"] == "2 results, 2 rules, 2 files"
    assert document["results"] == 2
    assert document["total_results"] == 2
    assert document["repository_scope_results"] == 0
    assert document["rules"] == 2
    assert document["files"] == 2
    assert sorted(document["paths"]) == ["src/client.py", "src/ledger.py"]
    assert isinstance(document["digest"], str) and len(document["digest"]) == 64
    # The digest is the SHA-256 of the document the upload sends, so a finding that changed between the confirmation
    # and the click changes it and the commit is `409 state_changed`.
    plan = sarif.upload_plan(env["db"], "RUN-1", runner=env["gh"])
    assert document["digest"] == plan["digest"]


def test_the_report_upload_preview_names_the_first_five_paths_and_counts_the_rest(env: dict[str, Any]) -> None:
    """The document's paths are counted, and only the first few are named."""
    with connect(env["db"]) as conn:
        for index in range(sarif.UPLOAD_PLAN_PATHS + 2):
            _insert_finding(
                conn,
                {
                    "finding_id": f"F-EXTRA-{index}",
                    "project_key": "alpha",
                    "run_id": "RUN-1",
                    "fingerprint": f"e{index}" * 16,
                    "title": f"Extra finding {index}",
                    "category": "bugs",
                    "check_id": "BUG-LOGIC",
                    "evidence_class": "E2",
                    "severity": "LOW",
                    "confidence": "LIKELY",
                    "file_path": f"src/extra_{index}.py",
                    "line_start": 1,
                    "line_end": 2,
                    "evidence": "evidence",
                    "impact": "impact",
                    "recommendation": "recommendation",
                    "lifecycle": "OPEN",
                    "verification_status": "VERIFIED",
                },
            )
        conn.commit()

    body = _preview(env, "report.upload", {"run_id": "RUN-1"})

    document = _items(body, "sarif")[0]
    assert document["files"] == sarif.UPLOAD_PLAN_PATHS + 4
    assert len(document["paths"]) == sarif.UPLOAD_PLAN_PATHS
    assert document["detail"].endswith(f"{sarif.UPLOAD_PLAN_PATHS + 4} files")


def test_the_report_upload_preview_names_the_credential_by_name_only(env: dict[str, Any]) -> None:
    """The credential is the `gh` CLI's login, named and never shown, and the warning says who sees the results."""
    body = _preview(env, "report.upload", {"run_id": "RUN-1"})

    credential = _items(body, "credential")[0]
    assert credential["id"] == "gh_cli"
    assert credential["label"] == "Credential"
    assert credential["detail"] == "the gh CLI's login (the token itself is never shown)"
    assert any(
        f"visible to everyone who can see {REPOSITORY}" in warning for warning in body["warnings"]
    )


def test_the_report_upload_preview_refuses_an_unknown_run(env: dict[str, Any]) -> None:
    """An unknown run is refused at preview, with the command's own message."""
    status, body = _preview_status(env, "report.upload", {"run_id": "RUN-NOPE"})

    assert status == 400
    assert "Unknown audit run 'RUN-NOPE'" in body["message"]


def test_the_report_upload_preview_refuses_what_the_preflight_refuses(env: dict[str, Any]) -> None:
    """A `gh` that is not logged in is the command's own refusal, before the password is asked."""
    env["gh"].auth_ok = False

    status, body = _preview_status(env, "report.upload", {"run_id": "RUN-1"})

    assert status == 400
    assert "not logged in" in body["message"]
    assert not env["gh"].bodies


def test_the_report_upload_commit_sends_what_the_terminal_sends(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro report upload` send the same document, and answer the same counts."""
    result = _commit_ok(env, "report.upload", {"run_id": "RUN-1"})
    gui_document = env["gh"].upload_document()

    assert result["status"] == "UPLOADED"
    assert result["repository"] == REPOSITORY
    assert result["results"] == 2
    assert result["total_results"] == 2
    assert result["repository_scope_results"] == 0

    twin_db = _twin(tmp_path, monkeypatch)
    _tty(monkeypatch, typed=f"upload sarif to {REPOSITORY}")
    cli.JSON_MODE = True
    cli.report_command(
        argparse.Namespace(report_command="upload", run_id="RUN-1", repo=REPOSITORY, include_advisories=False)
    )
    terminal_document = env["gh"].upload_document()

    assert terminal_document == gui_document
    assert [result["properties"]["finding_id"] for result in gui_document["runs"][0]["results"]] == [
        "F-CRIT",
        "F-MED",
    ]
    # Both runs sent one document each, and the twin's own database is untouched by the GUI's upload.
    assert len(env["gh"].bodies) == 2
    assert _rows(twin_db, "SELECT finding_id FROM findings ORDER BY finding_id") == _rows(
        env["db"], "SELECT finding_id FROM findings ORDER BY finding_id"
    )


def test_the_report_upload_commit_leaves_out_the_repository_scope_results(env: dict[str, Any]) -> None:
    """A result that names no location is left out of the upload, and the preview and the answer both count it.

    The preview counts what is actually sent, after ``without_repository_scope``, and names how many results stay
    local: a run whose findings all cite no location is confirmed as "0 results", never as the N it holds.
    """
    with connect(env["db"]) as conn:
        _insert_finding(
            conn,
            {
                "finding_id": "F-REPO",
                "project_key": "alpha",
                "run_id": "RUN-1",
                "fingerprint": "f" * 32,
                "title": "No CI configuration",
                "category": "tests",
                "check_id": "TEST-CI",
                "evidence_class": "E1",
                "severity": "LOW",
                "confidence": "CONFIRMED",
                "file_path": None,
                "line_start": None,
                "line_end": None,
                "evidence": "No workflow file",
                "impact": "Nothing runs the tests",
                "recommendation": "Add a workflow",
                "lifecycle": "OPEN",
                "verification_status": "VERIFIED",
            },
        )
        conn.commit()

    preview = _preview(env, "report.upload", {"run_id": "RUN-1"})
    document = _items(preview, "sarif")[0]
    assert document["results"] == 2
    assert document["total_results"] == 3
    assert document["repository_scope_results"] == 1
    # The rules stay in the uploaded copy (only results are dropped), so all three rules are named.
    assert document["detail"] == "2 results, 3 rules, 2 files; 1 repository-scope result(s) stay local"
    assert any("stay on this machine" in warning for warning in preview["warnings"])

    status, answer = _commit(env, "report.upload", {"run_id": "RUN-1"}, preview["preview_token"], password=PASSWORD)
    assert status == 200, answer
    result = answer["result"]

    assert result["results"] == 2
    assert result["total_results"] == 3
    assert result["repository_scope_results"] == 1
    assert len(env["gh"].upload_document()["runs"][0]["results"]) == 2


def test_the_report_upload_preview_counts_only_what_is_sent_when_every_result_is_repository_scope(
    env: dict[str, Any],
) -> None:
    """A run whose every finding cites no location is confirmed as "0 results", not as the N it holds."""
    with connect(env["db"]) as conn:
        conn.execute("UPDATE findings SET file_path=NULL, line_start=NULL, line_end=NULL")
        conn.commit()

    body = _preview(env, "report.upload", {"run_id": "RUN-1"})

    document = _items(body, "sarif")[0]
    assert document["results"] == 0
    assert document["total_results"] == 2
    assert document["repository_scope_results"] == 2
    assert document["files"] == 0
    assert document["paths"] == []
    assert document["detail"] == "0 results, 2 rules, 0 files; 2 repository-scope result(s) stay local"


def test_the_report_upload_commit_reuses_the_plan_the_preview_verified(
    env: dict[str, Any],
) -> None:
    """The commit runs the pre-flight once, not twice: the preview's plan is the one the upload sends.

    The preview makes the pre-flight's reads (the login, the repository facts and the default branch); the commit
    rechecks them once — the state may have moved — and then sends the document the preview token verified, without a
    third pre-flight and without building the document again.
    """
    preview = _preview(env, "report.upload", {"run_id": "RUN-1"})
    after_preview = len(env["gh"].preflight_calls())
    assert after_preview > 0

    status, answer = _commit(env, "report.upload", {"run_id": "RUN-1"}, preview["preview_token"], password=PASSWORD)
    assert status == 200, answer

    # One more pre-flight (the recompute's recheck), and exactly one upload.
    assert len(env["gh"].preflight_calls()) == after_preview * 2
    assert len(env["gh"].bodies) == 1
    assert answer["result"]["results"] == 2


# --- advisories.export: the items the GUI renders ---------------------------------------------------------------------

def test_the_advisories_export_preview_names_the_repository_the_visibility_and_each_issue(
    env: dict[str, Any],
) -> None:
    """The repository, the visibility, one `issue` per advisory to open and one `skipped` per exported one."""
    body = _preview(env, "advisories.export", {"run_id": "RUN-1"})

    assert body["title"] == f"Open 1 advisory as a GitHub issue in {REPOSITORY}"
    assert _kinds(body) == ["repository", "visibility", "issue", "skipped"]
    repository = _items(body, "repository")[0]
    assert repository["id"] == REPOSITORY_NAME
    assert repository["label"] == "GitHub repository"
    assert repository["detail"] == REPOSITORY
    visibility = _items(body, "visibility")[0]
    assert visibility["id"] == "public"
    assert visibility["detail"] == "public"
    issue = _items(body, "issue")[0]
    assert issue["id"] == "F-ADV"
    assert issue["label"] == "Tenant isolation could be tighter"
    assert issue["detail"] == "labels: agimaestro, advisory, high"
    assert issue["labels"] == ["agimaestro", "advisory", "high"]
    assert issue["severity"] == "HIGH"
    assert issue["location"] == "src/auth.py:7-9"
    assert issue["exported"] is False
    assert issue["before"] is None and issue["after"] is None
    skipped = _items(body, "skipped")[0]
    assert skipped["id"] == "F-ADV-DONE"
    assert skipped["label"] == "The refund path has no effective test"
    assert skipped["detail"] == "already exported"
    assert skipped["labels"] == ["agimaestro", "advisory", "low"]
    assert skipped["severity"] == "LOW"
    assert skipped["location"] == "(repository-wide)"
    assert skipped["exported"] is True
    assert skipped["before"] is None and skipped["after"] is None
    assert any(
        f"visible to everyone who can see {REPOSITORY}" in warning for warning in body["warnings"]
    )


def test_the_advisories_export_preview_names_the_advisories_it_is_given(env: dict[str, Any]) -> None:
    """A named advisory is the one exported, and the others are not named as issues.

    Nothing is left to open, so the plan makes no `gh` call and names no repository: the title and the items say only
    that every named advisory already has an issue, exactly as the command's own early return does.
    """
    body = _preview(env, "advisories.export", {"run_id": "RUN-1", "advisories": ["F-ADV-DONE"]})

    assert body["title"] == "Open 0 advisories as GitHub issues"
    assert _items(body, "issue") == []
    assert _items(body, "repository") == []
    assert _items(body, "visibility") == []
    assert [item["id"] for item in _items(body, "skipped")] == ["F-ADV-DONE"]
    assert any("nothing is opened" in warning for warning in body["warnings"])
    assert env["gh"].calls == []


def test_the_advisories_export_preview_without_a_list_names_every_open_advisory(env: dict[str, Any]) -> None:
    """No list is the run's every open advisory: the read the GUI's checklist makes before the owner selects."""
    body = _preview(env, "advisories.export", {"run_id": "RUN-1"})

    assert [item["id"] for item in _items(body, "issue")] == ["F-ADV"]
    assert [item["id"] for item in _items(body, "skipped")] == ["F-ADV-DONE"]


def test_the_advisories_export_preview_refuses_an_unknown_run(env: dict[str, Any]) -> None:
    """An unknown run is refused at preview."""
    status, body = _preview_status(env, "advisories.export", {"run_id": "RUN-NOPE"})

    assert status == 400
    assert "Unknown audit run 'RUN-NOPE'" in body["message"]


def test_the_advisories_export_preview_refuses_an_unknown_advisory(env: dict[str, Any]) -> None:
    """An id that is not an open advisory of the run is refused at preview, before anything is opened."""
    status, body = _preview_status(
        env, "advisories.export", {"run_id": "RUN-1", "advisories": ["F-NOT-AN-ADVISORY"]}
    )

    assert status == 400
    assert "Not an open advisory of project 'alpha': F-NOT-AN-ADVISORY" in body["message"]
    assert env["gh"].issue_commands() == []


def test_the_advisories_export_preview_refuses_a_run_with_no_open_advisory(env: dict[str, Any]) -> None:
    """A run whose advisories are all closed has nothing to open, and the preview says so."""
    with connect(env["db"]) as conn:
        conn.execute("UPDATE findings SET lifecycle='DISMISSED' WHERE evidence_class='E4'")
        conn.commit()

    status, body = _preview_status(env, "advisories.export", {"run_id": "RUN-1"})

    assert status == 400
    assert "has no open advisory to export" in body["message"]


def test_the_advisories_export_commit_opens_what_the_terminal_opens(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro advisories export` run the same `gh issue create`, with the same labels."""
    result = _commit_ok(env, "advisories.export", {"run_id": "RUN-1", "advisories": ["F-ADV"]})

    assert result["repository"] == REPOSITORY
    assert result["requested"] == 1
    assert [item["finding_id"] for item in result["exported"]] == ["F-ADV"]
    gui_command = env["gh"].issue_commands()[-1]
    assert gui_command[3:5] == ["--repo", REPOSITORY]
    assert "--label" in gui_command
    assert gui_command[gui_command.index("--label") + 1] == "agimaestro"
    assert "advisory" in gui_command and "high" in gui_command
    gui_row = _rows(env["db"], "SELECT issue_url FROM findings WHERE finding_id='F-ADV'")[0]
    assert gui_row["issue_url"] == "https://github.com/owner/name/issues/7"

    twin_db = _twin(tmp_path, monkeypatch)
    _tty(monkeypatch, typed=f"export 1 issues to {REPOSITORY}")
    cli.JSON_MODE = True
    cli.advisories_command(
        argparse.Namespace(advisories_command="export", project="alpha", ids="F-ADV", repo=REPOSITORY)
    )
    terminal_command = env["gh"].issue_commands()[-1]

    assert _without_body_file(terminal_command) == _without_body_file(gui_command)
    assert _rows(twin_db, "SELECT issue_url FROM findings WHERE finding_id='F-ADV'") == [gui_row]


def test_the_advisories_export_commit_skips_an_advisory_that_already_has_an_issue(env: dict[str, Any]) -> None:
    """An advisory with an issue is skipped and said so, and no second issue is opened."""
    result = _commit_ok(env, "advisories.export", {"run_id": "RUN-1", "advisories": ["F-ADV-DONE"]})

    assert result["exported"] == []
    assert [
        {key: row[key] for key in ("finding_id", "issue_url", "reason")} for row in result["skipped"]
    ] == [
        {
            "finding_id": "F-ADV-DONE",
            "issue_url": "https://github.com/owner/name/issues/3",
            "reason": "already exported",
        }
    ]
    assert env["gh"].issue_commands() == []


# --- notify.webhook_set: the items the GUI renders --------------------------------------------------------------------

def test_the_webhook_set_preview_names_the_webhook_by_its_origin_the_events_and_the_fields(
    env: dict[str, Any],
) -> None:
    """One `webhook` item: the host as its id, the origin and the format as its detail, the events and the fields."""
    body = _preview(env, "notify.webhook_set", {"url": WEBHOOK_URL})

    assert body["title"] == f"Set the notification webhook to {WEBHOOK_ORIGIN}"
    assert _kinds(body) == ["webhook"]
    webhook = body["items"][0]
    assert webhook["id"] == WEBHOOK_HOST
    assert webhook["label"] == "Webhook"
    assert webhook["detail"] == f"{WEBHOOK_ORIGIN} ({notifications.DEFAULT_WEBHOOK_FORMAT})"
    assert webhook["origin"] == WEBHOOK_ORIGIN
    assert webhook["format"] == notifications.DEFAULT_WEBHOOK_FORMAT
    assert webhook["events"] == list(WEBHOOK_EVENTS)
    assert webhook["payload_fields"] == list(notifications.WEBHOOK_FIELDS)
    assert webhook["before"] is None and webhook["after"] is None
    assert WEBHOOK_PATH not in json.dumps(body)
    assert WEBHOOK_QUERY not in json.dumps(body)


def test_the_webhook_set_preview_has_no_secret_item(env: dict[str, Any]) -> None:
    """The terminal's `notify webhook set` has no secret, so the GUI adds none: no item, no field, no word."""
    body = _preview(env, "notify.webhook_set", {"url": WEBHOOK_URL})

    assert _kinds(body) == ["webhook"]
    assert "secret" not in json.dumps(body)


def test_the_webhook_set_preview_takes_the_format_the_terminal_takes(env: dict[str, Any]) -> None:
    """`format` is one of `WEBHOOK_FORMATS`, and `generic` is what the terminal's plain command stores.

    The preview names the format and the fields that format's body really carries: `ntfy` sends a title line, the
    project, the ids and the link, and `discord` a `{"content": ...}` line with the title, the project, the event and
    the link — not the generic body's seven fields.
    """
    body = _preview(env, "notify.webhook_set", {"url": WEBHOOK_URL, "format": "ntfy"})
    assert _kinds(body) == ["webhook"]
    webhook = body["items"][0]
    assert webhook["format"] == "ntfy"
    assert webhook["detail"] == f"{WEBHOOK_ORIGIN} (ntfy)"
    assert webhook["payload_fields"] == list(notifications.WEBHOOK_FORMAT_FIELDS["ntfy"])
    assert webhook["payload_fields"] != list(notifications.WEBHOOK_FIELDS)

    discord = _preview(env, "notify.webhook_set", {"url": WEBHOOK_URL, "format": "discord"})
    assert discord["items"][0]["format"] == "discord"
    assert discord["items"][0]["payload_fields"] == list(notifications.WEBHOOK_FORMAT_FIELDS["discord"])

    status, refused = _preview_status(env, "notify.webhook_set", {"url": WEBHOOK_URL, "format": "nope"})
    assert status == 400
    assert "format must be one of" in refused["message"]


def test_the_webhook_set_preview_refuses_a_secret_it_does_not_take(env: dict[str, Any]) -> None:
    """A payload key the family does not read is refused, so a client never confirms something else."""
    status, body = _preview_status(env, "notify.webhook_set", {"url": WEBHOOK_URL, "secret": "s3cr3t"})

    assert status == 400
    assert "does not take secret" in body["message"]
    assert not notifications.webhook_secret_path().exists()


def test_the_webhook_set_preview_refuses_an_http_address_without_repeating_it(env: dict[str, Any]) -> None:
    """Only `https://` is accepted, and the refusal never repeats the address."""
    status, body = _preview_status(env, "notify.webhook_set", {"url": "http://hooks.example.com/secret-path"})

    assert status == 400
    assert "must start with https://" in body["message"]
    assert "secret-path" not in json.dumps(body)


def test_the_webhook_set_preview_refuses_an_address_with_userinfo_without_repeating_it(
    env: dict[str, Any],
) -> None:
    """`https://user:secretpass@host/path` is refused, and no part of it reaches the answer."""
    address = f"https://user:secretpass@{WEBHOOK_HOST}{WEBHOOK_PATH}"

    status, body = _preview_status(env, "notify.webhook_set", {"url": address})

    assert status == 400
    assert "must not carry a user name or a password" in body["message"]
    text = json.dumps(body)
    for part in ("secretpass", WEBHOOK_HOST, WEBHOOK_PATH):
        assert part not in text, part
    assert not notifications.webhook_secret_path().exists()


def test_the_webhook_set_commit_answers_the_origin_the_format_and_the_file(env: dict[str, Any]) -> None:
    """The answer names the host, the format and the file — never the address, its path or its query."""
    result = _commit_ok(env, "notify.webhook_set", {"url": WEBHOOK_URL})

    assert set(result) == {"status", "origin", "format", "path", "restricted"}
    assert result["status"] == "SET"
    assert result["origin"] == WEBHOOK_ORIGIN
    assert result["format"] == notifications.DEFAULT_WEBHOOK_FORMAT
    assert result["path"] == str(notifications.webhook_secret_path())
    assert WEBHOOK_PATH not in json.dumps(result)
    assert WEBHOOK_QUERY not in json.dumps(result)
    assert notifications.read_webhook() == {
        "url": WEBHOOK_URL,
        "format": notifications.DEFAULT_WEBHOOK_FORMAT,
    }


def _delivered_body(url: str, fmt: str) -> bytes:
    """The body one delivery POSTs to ``url``, through the fake opener: nothing leaves the machine."""
    opener = _Opener()
    result = notifications.send_webhook(
        url, fmt=fmt, document=_document(), opener=opener, resolver=_resolver("93.184.216.34")
    )
    assert result["status"] == notifications.SENT, result
    return opener.requests[0]["request"].data or b""


def test_the_webhook_set_commit_writes_what_the_terminal_writes(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro notify webhook set` write the same file, and answer the same host.

    The delivery is built from what the commit wrote — the address and the format read back from `secrets.toml` — not
    from the test's own constants, so a commit that stored something else would deliver something else.
    """
    result = _commit_ok(env, "notify.webhook_set", {"url": WEBHOOK_URL})
    gui_text = notifications.webhook_secret_path().read_text(encoding="utf-8")
    stored = notifications.read_webhook()
    assert stored is not None
    assert stored["url"] == WEBHOOK_URL
    assert stored["format"] == notifications.DEFAULT_WEBHOOK_FORMAT
    gui_body = _delivered_body(stored["url"], stored["format"])
    assert result["origin"] == WEBHOOK_ORIGIN

    _tty(monkeypatch, typed="set webhook")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": WEBHOOK_URL)
    cli.JSON_MODE = True
    cli.notify_command(
        argparse.Namespace(notify_command="webhook", webhook_command="set", format=notifications.DEFAULT_WEBHOOK_FORMAT)
    )

    assert notifications.webhook_secret_path().read_text(encoding="utf-8") == gui_text
    assert "webhook_secret" not in gui_text
    # The same file delivers the same POST: the commit is the terminal's own path, through the fake sender.
    terminal = notifications.read_webhook()
    assert terminal == stored
    assert _delivered_body(terminal["url"], terminal["format"]) == gui_body


def test_the_webhook_set_commit_keeps_the_format_it_was_given(env: dict[str, Any]) -> None:
    """An `ntfy` webhook set from the GUI is stored as `ntfy`, and its delivery is the `ntfy` body."""
    result = _commit_ok(env, "notify.webhook_set", {"url": WEBHOOK_URL, "format": "ntfy"})

    assert result["format"] == "ntfy"
    stored = notifications.read_webhook()
    assert stored == {"url": WEBHOOK_URL, "format": "ntfy"}
    body = _delivered_body(stored["url"], stored["format"])
    assert not body.startswith(b"{")
    assert b"project: alpha" in body


def test_the_webhook_delivery_sends_the_fields_and_no_secret(env: dict[str, Any]) -> None:
    """A delivery after the GUI's commit POSTs the fields of ADR 0015 §6 and no secret header at all."""
    _commit_ok(env, "notify.webhook_set", {"url": WEBHOOK_URL})
    stored = notifications.read_webhook()
    assert stored is not None
    opener = _Opener()

    result = notifications.send_webhook(
        stored["url"],
        fmt=stored["format"],
        document=_document(),
        opener=opener,
        resolver=_resolver("93.184.216.34"),
    )

    assert result["status"] == notifications.SENT
    request = opener.requests[0]["request"]
    headers = {name.lower(): value for name, value in request.headers.items()}
    assert "x-agi-maestro-secret" not in headers
    body = json.loads((request.data or b"").decode("utf-8"))
    assert set(body) == set(notifications.WEBHOOK_FIELDS)


# --- notify.webhook_remove: the items the GUI renders -----------------------------------------------------------------

def test_the_webhook_remove_preview_names_the_host_that_stops_receiving_events(env: dict[str, Any]) -> None:
    """One `webhook` item: the host, the origin, no events, no fields, and set -> removed."""
    notifications.write_webhook(WEBHOOK_URL)

    body = _preview(env, "notify.webhook_remove", {})

    assert body["title"] == "Remove the notification webhook"
    assert _kinds(body) == ["webhook"]
    webhook = body["items"][0]
    assert webhook["id"] == WEBHOOK_HOST
    assert webhook["label"] == "Webhook"
    assert webhook["detail"] == WEBHOOK_ORIGIN
    assert webhook["origin"] == WEBHOOK_ORIGIN
    assert webhook["events"] == []
    assert webhook["payload_fields"] == []
    assert webhook["before"] == "set"
    assert webhook["after"] == "removed"
    assert WEBHOOK_PATH not in json.dumps(body)
    assert WEBHOOK_QUERY not in json.dumps(body)
    assert any(f"{WEBHOOK_ORIGIN} stops receiving events" in warning for warning in body["warnings"])


def test_the_webhook_remove_preview_refuses_when_no_webhook_is_set(env: dict[str, Any]) -> None:
    """There is nothing to remove, so the confirmation would claim one: `400 invalid`."""
    status, body = _preview_status(env, "notify.webhook_remove", {})

    assert status == 400
    assert "No webhook is set" in body["message"]


def test_the_webhook_remove_commit_removes_what_the_terminal_removes(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro notify webhook remove` delete the same file and answer the same document."""
    notifications.write_webhook(WEBHOOK_URL)

    result = _commit_ok(env, "notify.webhook_remove", {})

    assert result["status"] == "REMOVED"
    assert result["origin"] == WEBHOOK_ORIGIN
    assert result["path"] == str(notifications.webhook_secret_path())
    assert not notifications.webhook_secret_path().exists()

    notifications.write_webhook(WEBHOOK_URL)
    _tty(monkeypatch, typed="remove webhook")
    cli.JSON_MODE = True
    cli.notify_command(argparse.Namespace(notify_command="webhook", webhook_command="remove"))

    assert not notifications.webhook_secret_path().exists()


# --- engine.rotate_token: the items the GUI renders -------------------------------------------------------------------

def test_the_rotate_token_preview_names_the_token_the_file_the_clients_and_the_session(
    env: dict[str, Any],
) -> None:
    """The token with its file and clients, and the GUI session that stays signed in."""
    body = _preview(env, "engine.rotate_token", {})

    assert body["title"] == "Rotate the Engine's API token"
    assert _kinds(body) == ["token", "session"]
    token = body["items"][0]
    assert token["id"] == "api_token"
    assert token["label"] == "API token"
    assert token["detail"] == "replaced"
    assert token["path"] == str(api.token_path(env["home"]))
    assert token["clients"] == [
        "HTTP clients that send the token as a bearer to /api/v1 (the program keeps no list of them)",
        "SSE streams opened with the token as a bearer (GET /api/v1/events)",
    ]
    assert token["before"] == "current"
    assert token["after"] == "replaced"
    session = body["items"][1]
    assert session["id"] == "gui_session"
    assert session["label"] == "This GUI session"
    assert session["detail"] == "unaffected: the GUI uses its own session cookie"
    assert session["before"] is None and session["after"] is None
    assert any("never returned" in warning for warning in body["warnings"])


def test_the_rotate_token_preview_says_mcp_clients_keep_working(env: dict[str, Any]) -> None:
    """MCP clients authenticate with their own tokens, so the rotation never claims they stop working.

    `engine-token` (`agm_engine_...`) is read by the HTTP API only; each MCP client carries its own
    `AGI_MAESTRO_MCP_TOKEN` (`agm_...`, hashed in `mcp_clients`). A registered client is named nowhere in the
    "what stops working" list, and the warning says it keeps working.
    """
    mcp_auth.issue_token(env["db"], name="agi-maestro", kind="claude-code")
    mcp_auth.issue_token(env["db"], name="claude-code", kind="claude-code")

    body = _preview(env, "engine.rotate_token", {})

    clients = body["items"][0]["clients"]
    assert clients == [
        "HTTP clients that send the token as a bearer to /api/v1 (the program keeps no list of them)",
        "SSE streams opened with the token as a bearer (GET /api/v1/events)",
    ]
    text = json.dumps(body)
    assert "agi-maestro" not in text
    assert "claude-code" not in text
    assert any("MCP clients are unaffected" in warning for warning in body["warnings"])
    assert any("AGI_MAESTRO_MCP_TOKEN" in warning for warning in body["warnings"])


def test_the_rotate_token_commit_replaces_the_token_and_never_returns_it(env: dict[str, Any]) -> None:
    """The token file holds a new token, the old one stops working, the new one works, and no answer carries it."""
    old = api.read_token(env["home"])
    assert old

    result = _commit_ok(env, "engine.rotate_token", {})

    new = api.read_token(env["home"])
    assert new and new != old
    assert new.startswith(api.TOKEN_PREFIX)
    assert result == {
        "status": "ROTATED",
        "token_path": str(api.token_path(env["home"])),
        "token_returned": False,
    }
    assert new not in json.dumps(result)

    # The old token is refused by the HTTP API, the new one is accepted, and the GUI's own cookie still works.
    status, _, raw = _request(
        env["server"], "GET", "/api/v1/status", headers={"Authorization": f"Bearer {old}"}
    )
    assert status == 401, raw
    status, _, raw = _request(
        env["server"], "GET", "/api/v1/status", headers={"Authorization": f"Bearer {new}"}
    )
    assert status == 200, raw
    status, _, raw = _request(env["server"], "GET", "/api/v1/status", cookie=env["cookie"])
    assert status == 200, raw
    # The rotated token is not in any of those answers.
    assert new not in raw.decode("utf-8")


def test_the_rotate_token_commit_equals_the_terminal_path(
    env: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The GUI's commit and `agimaestro engine rotate-token` write the same file, and only the terminal prints it."""
    result = _commit_ok(env, "engine.rotate_token", {})
    gui_token = api.read_token(env["home"])

    twin = tmp_path / "twin"
    twin.mkdir()
    _cli_paths(twin, monkeypatch)
    api.write_token(twin, "agm_engine_old")
    _tty(monkeypatch, typed="rotate token")
    cli.JSON_MODE = True
    cli._engine_rotate_token()
    terminal_token = api.read_token(twin)

    assert terminal_token and terminal_token != "agm_engine_old"
    assert terminal_token.startswith(api.TOKEN_PREFIX)
    assert gui_token and gui_token.startswith(api.TOKEN_PREFIX)
    assert result["token_path"] == str(api.token_path(env["home"]))
    assert "token" not in result


# --- the webhook read -------------------------------------------------------------------------------------------------

def _webhook_read(env: dict[str, Any], *, cookie: str | None = None) -> tuple[int, bytes]:
    """`GET /api/v1/notifications/webhook`, with the bearer token or with the GUI's session cookie."""
    if cookie is not None:
        status, _, raw = _request(env["server"], "GET", "/api/v1/notifications/webhook", cookie=cookie)
        return status, raw
    token = api.read_token(env["home"])
    assert token
    status, _, raw = _request(
        env["server"],
        "GET",
        "/api/v1/notifications/webhook",
        headers={"Authorization": f"Bearer {token}"},
    )
    return status, raw


def test_the_webhook_read_answers_the_origin_and_the_format_only(env: dict[str, Any]) -> None:
    """`{"webhook", "origin", "format"}` and nothing else: never the path, the query or the secrets file's path."""
    status, raw = _webhook_read(env)
    assert status == 200
    assert _json(raw) == {"webhook": False, "origin": None, "format": None}

    notifications.write_webhook(WEBHOOK_URL, "ntfy")

    status, raw = _webhook_read(env)
    assert status == 200
    assert _json(raw) == {"webhook": True, "origin": WEBHOOK_ORIGIN, "format": "ntfy"}
    text = raw.decode("utf-8")
    assert WEBHOOK_PATH not in text
    assert WEBHOOK_QUERY not in text
    assert "query-secret-42" not in text
    assert str(notifications.webhook_secret_path()) not in text
    assert notifications.mask_url(WEBHOOK_URL) not in text


def test_the_webhook_read_is_a_gui_read_too(env: dict[str, Any]) -> None:
    """The session cookie authenticates the read, as it authenticates every other `GET` of `/api/v1`."""
    notifications.write_webhook(WEBHOOK_URL)

    status, raw = _webhook_read(env, cookie=env["cookie"])

    assert status == 200
    assert _json(raw) == {
        "webhook": True,
        "origin": WEBHOOK_ORIGIN,
        "format": notifications.DEFAULT_WEBHOOK_FORMAT,
    }


def test_the_webhook_read_needs_a_credential(env: dict[str, Any]) -> None:
    """Without the bearer token and without a session it is `401`, as every other read is."""
    status, _, raw = _request(env["server"], "GET", "/api/v1/notifications/webhook")

    assert status == 401
    assert _json(raw)["error"] == "A valid bearer token is required."


# --- no secret anywhere -----------------------------------------------------------------------------------------------

def _log_text(home: Path) -> str:
    """Every log file of the data directory, joined: the events log and the Engine's job logs."""
    parts: list[str] = []
    for path in sorted((home / "logs").glob("**/*")) if (home / "logs").is_dir() else []:
        if path.is_file():
            parts.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)


def test_no_answer_of_this_part_carries_the_webhook_or_the_token(env: dict[str, Any]) -> None:
    """The webhook's path and query and the rotated token appear in no answer, log, event or job row.

    The webhook is set first and removed last, so the read and the alerts run while it is set: a removal before them
    would leave both with nothing to name and the test with nothing to prove.
    """
    answers: list[Any] = []
    for family, payload in (
        ("notify.webhook_set", {"url": WEBHOOK_URL}),
        ("report.upload", {"run_id": "RUN-1"}),
        ("advisories.export", {"run_id": "RUN-1", "advisories": ["F-ADV"]}),
        ("engine.rotate_token", {}),
    ):
        preview = _preview(env, family, payload)
        answers.append(preview)
        status, answer = _commit(env, family, payload, preview["preview_token"], password=PASSWORD)
        assert status == 200, (family, answer)
        answers.append(answer)
    rotated = api.read_token(env["home"])
    assert rotated

    # The webhook is set: the read names its origin and its format, and the alerts name the channel.
    assert notifications.read_webhook() is not None
    status, raw = _webhook_read(env)
    assert status == 200
    answers.append(_json(raw))
    answers.append(alerts.collect(env["db"], env["home"], _config(), autostart={}))

    # The refusal of a bad address is an answer too, and it never repeats the address.
    status, refused = _preview_status(env, "notify.webhook_set", {"url": "http://hooks.example.com/secret-path"})
    assert status == 400
    answers.append(refused)

    # The removal comes last, so every answer above was made while the webhook was set.
    preview = _preview(env, "notify.webhook_remove", {})
    answers.append(preview)
    status, answer = _commit(env, "notify.webhook_remove", {}, preview["preview_token"], password=PASSWORD)
    assert status == 200, answer
    answers.append(answer)
    assert notifications.read_webhook() is None

    answers.append([fields for _, fields in env["log"]])
    answers.append(_rows(env["db"], "SELECT * FROM audit_events"))
    answers.append(_rows(env["db"], "SELECT * FROM engine_jobs"))
    text = json.dumps(answers, default=str)
    logs = _log_text(env["home"])

    for secret in (WEBHOOK_PATH, WEBHOOK_QUERY, "query-secret-42", rotated):
        assert secret not in text, secret
        assert secret not in logs, secret
    # The host is what an answer may name, and it does.
    assert WEBHOOK_HOST in text


def test_a_state_that_moved_between_the_preview_and_the_commit_is_state_changed(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0019 §2.1: the preview token pins what the owner saw, and a state that moved is `409 state_changed`.

    Every family of this part whose items read the state is covered: a finding added to the run changes the SARIF
    document's digest, an advisory whose title changed changes the issue, a `[notifications]` event list that changed
    changes the webhook's events, and a webhook replaced by another host changes the removal's origin. Nothing is
    sent, opened, written or rotated by any of them.
    """
    # report.upload: a finding added after the preview changes the document's digest.
    preview = _preview(env, "report.upload", {"run_id": "RUN-1"})
    with connect(env["db"]) as conn:
        _insert_finding(
            conn,
            {
                "finding_id": "F-LATE",
                "project_key": "alpha",
                "run_id": "RUN-1",
                "fingerprint": "9" * 32,
                "title": "A finding that arrived after the preview",
                "category": "bugs",
                "check_id": "BUG-LOGIC",
                "evidence_class": "E2",
                "severity": "LOW",
                "confidence": "LIKELY",
                "file_path": "src/late.py",
                "line_start": 1,
                "line_end": 2,
                "evidence": "evidence",
                "impact": "impact",
                "recommendation": "recommendation",
                "lifecycle": "OPEN",
                "verification_status": "VERIFIED",
            },
        )
        conn.commit()
    status, answer = _commit(env, "report.upload", {"run_id": "RUN-1"}, preview["preview_token"], password=PASSWORD)
    assert status == 409, answer
    assert answer["error"] == "state_changed"
    assert env["gh"].bodies == []

    # advisories.export: an advisory whose title changed is another issue than the one confirmed.
    preview = _preview(env, "advisories.export", {"run_id": "RUN-1", "advisories": ["F-ADV"]})
    with connect(env["db"]) as conn:
        conn.execute("UPDATE findings SET title='A title that moved' WHERE finding_id='F-ADV'")
        conn.commit()
    status, answer = _commit(
        env, "advisories.export", {"run_id": "RUN-1", "advisories": ["F-ADV"]}, preview["preview_token"],
        password=PASSWORD,
    )
    assert status == 409, answer
    assert answer["error"] == "state_changed"
    assert env["gh"].issue_commands() == []

    # notify.webhook_set: the events the confirmation named are not the events the config now delivers.
    preview = _preview(env, "notify.webhook_set", {"url": WEBHOOK_URL})
    monkeypatch.setattr(
        paths, "load_config", lambda *args, **kwargs: {"notifications": {"webhook": True, "events": ["JOB_FAILED"]}}
    )
    status, answer = _commit(
        env, "notify.webhook_set", {"url": WEBHOOK_URL}, preview["preview_token"], password=PASSWORD
    )
    assert status == 409, answer
    assert answer["error"] == "state_changed"
    assert notifications.read_webhook() is None

    # notify.webhook_remove: the webhook that would be removed is not the one the confirmation named.
    notifications.write_webhook(WEBHOOK_URL)
    preview = _preview(env, "notify.webhook_remove", {})
    notifications.write_webhook("https://other.example.com/another-path")
    status, answer = _commit(env, "notify.webhook_remove", {}, preview["preview_token"], password=PASSWORD)
    assert status == 409, answer
    assert answer["error"] == "state_changed"
    assert notifications.read_webhook() is not None

    # engine.rotate_token: its items are the token's file and clients, which no state moves, so the token of another
    # family is what proves the same check refuses it.
    preview = _preview(env, "engine.rotate_token", {})
    before = api.read_token(env["home"])
    status, answer = _commit(env, "notify.webhook_remove", {}, preview["preview_token"], password=PASSWORD)
    assert status == 409, answer
    assert answer["error"] == "state_changed"
    assert api.read_token(env["home"]) == before


def test_the_webhook_never_reaches_the_events_log(env: dict[str, Any]) -> None:
    """The export's own event names the repository and the issue, and never the webhook."""
    _commit_ok(env, "notify.webhook_set", {"url": WEBHOOK_URL})
    _commit_ok(env, "advisories.export", {"run_id": "RUN-1", "advisories": ["F-ADV"]})

    events = _rows(env["db"], "SELECT event_type, details FROM audit_events ORDER BY event_id")
    text = json.dumps(events)

    assert "ADVISORY_ISSUE_EXPORTED" in text
    assert WEBHOOK_PATH not in text and WEBHOOK_QUERY not in text
    assert WEBHOOK_PATH not in _log_text(env["home"])


def test_the_rotated_token_reaches_no_answer_and_no_log(env: dict[str, Any]) -> None:
    """The new token is written to its file and appears in no answer, no event and no log line."""
    preview = _preview(env, "engine.rotate_token", {})
    status, answer = _commit(env, "engine.rotate_token", {}, preview["preview_token"], password=PASSWORD)
    assert status == 200, answer

    rotated = api.read_token(env["home"])
    assert rotated
    text = json.dumps([preview, answer, [fields for _, fields in env["log"]]], default=str)

    assert rotated not in text
    assert rotated not in _log_text(env["home"])
    assert rotated not in json.dumps(_rows(env["db"], "SELECT * FROM audit_events"), default=str)


# --- the password ----------------------------------------------------------------------------------------------------

def test_the_password_is_required_for_every_family_of_this_part(env: dict[str, Any]) -> None:
    """ADR 0019 §2.1: an `offmachine` family asks for the GUI password, and a missing one is `401`."""
    notifications.write_webhook(WEBHOOK_URL)
    before = api.read_token(env["home"])
    previews = {family: _preview(env, family, payload) for family, payload in PAYLOADS.items()}
    for family, payload in PAYLOADS.items():
        status, answer = _commit(env, family, payload, previews[family]["preview_token"])
        assert status == 401, (family, answer)
        assert answer["error"] == "password_required", family
    # Nothing was done by any of them.
    assert env["gh"].bodies == []
    assert env["gh"].issue_commands() == []
    assert notifications.read_webhook() is not None
    assert api.read_token(env["home"]) == before

    # A correct password commits each one; the removal comes last, so each preview is the state it names.
    for family in ("report.upload", "advisories.export", "notify.webhook_set", "engine.rotate_token",
                   "notify.webhook_remove"):
        payload = PAYLOADS[family]
        preview = _preview(env, family, payload)
        status, answer = _commit(env, family, payload, preview["preview_token"], password=PASSWORD)
        assert status == 200, (family, answer)


def test_a_wrong_password_is_refused_and_counted(env: dict[str, Any]) -> None:
    """A wrong password is the sign-in's own refusal, and it counts toward the same persisted lock."""
    preview = _preview(env, "engine.rotate_token", {})
    before = api.read_token(env["home"])

    status, answer = _commit(env, "engine.rotate_token", {}, preview["preview_token"], password="wrong-password")

    assert status == 403
    assert answer["error"] == "wrong_password"
    assert gui_auth.attempts_left(env["home"]) == gui_auth.MAX_ATTEMPTS - 1
    assert api.read_token(env["home"]) == before


def test_the_bearer_token_alone_reaches_no_family_of_this_part(env: dict[str, Any]) -> None:
    """The bearer token never reaches an operation route: a session is what a family needs."""
    token = api.read_token(env["home"])
    assert token

    status, _, body = _gui_post(
        env["server"],
        "/ui/api/ops/preview",
        {"family": "engine.rotate_token", "payload": {}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert status == 401
    assert body["error"] == "A GUI session is required."


# --- the terminal's human-only gate is unchanged ---------------------------------------------------------------------

TERMINAL_COMMANDS: tuple[tuple[str, list[str]], ...] = (
    ("report upload", ["report", "upload", "--run", "RUN-1", "--repo", REPOSITORY]),
    ("advisories export", ["advisories", "export", "--project", "alpha", "--ids", "F-ADV", "--repo", REPOSITORY]),
    ("notify webhook set", ["notify", "webhook", "set"]),
    ("notify webhook remove", ["notify", "webhook", "remove"]),
    ("engine rotate-token", ["engine", "rotate-token"]),
)


def _refuse_every_seam(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every seam these commands reach after their gate fails the test if it is reached at all."""
    monkeypatch.setattr(sarif, "RUN", lambda *args, **kwargs: pytest.fail("gh must not run without a human"))
    monkeypatch.setattr(advisories, "RUN", lambda *args, **kwargs: pytest.fail("gh must not run without a human"))
    monkeypatch.setattr(
        notifications, "write_webhook", lambda *args, **kwargs: pytest.fail("no address may be written")
    )
    monkeypatch.setattr(
        notifications, "remove_webhook", lambda *args, **kwargs: pytest.fail("no address may be removed")
    )
    monkeypatch.setattr(api, "rotate_token", lambda *args, **kwargs: pytest.fail("no token may be rotated"))


@pytest.mark.parametrize("label,argv", TERMINAL_COMMANDS)
def test_the_terminal_keeps_its_human_only_gate(
    label: str, argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No TTY is exit 3 and nothing happens, exactly as before the GUI had a route for the same command."""
    _cli_paths(tmp_path, monkeypatch)
    _no_tty(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    _refuse_every_seam(monkeypatch)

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
    _refuse_every_seam(monkeypatch)

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == cli_exit.NEEDS_HUMAN == 3, label


def test_a_webhook_set_is_never_proposed_as_a_card(env: dict[str, Any]) -> None:
    """A card stores its payload, so a family whose payload carries a secret is refused as a proposal."""
    with pytest.raises(gui_decisions.DecisionError, match="carries a secret"):
        gui_decisions.create_proposal(
            env["db"], "notify.webhook_set", {"url": WEBHOOK_URL}, "set the webhook"
        )

    assert _rows(env["db"], "SELECT proposal_id FROM decision_proposals") == []


def test_an_empty_advisory_selection_is_refused_never_read_as_all(env: dict[str, Any]) -> None:
    """An explicit empty list is a selection of nothing: `400 invalid`, and no issue is opened."""
    status, body = _preview_status(env, "advisories.export", {"run_id": "RUN-1", "advisories": []})

    assert status == 400
    assert body["error"] == "invalid"
    assert "select at least one" in body["message"]
    assert env["gh"].issue_commands() == []
