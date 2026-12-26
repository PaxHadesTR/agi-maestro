"""The SARIF 2.1.0 export (ADR 0016 §1).

Every test here builds its own database and findings, and fakes every ``gh`` and ``git`` call the upload makes: no
test starts a real Engine, a real agent CLI or a network call. The CLI tests patch ``cli.DB_PATH``, ``cli.APP_HOME``
and ``sys.argv`` and call ``cli.main()``, the pattern of ``tests/test_cli_completeness.py``.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, sarif
from agi_maestro.cli_exit import NeedsHuman
from agi_maestro.db import connect, initialize
from agi_maestro.mcp_server import AuditorMCPDispatcher

# A value the report's redaction does not recognise as a secret, so a test that finds it in the document proves the
# evidence quote itself was left out rather than scrubbed.
PLANTED_SECRET = "hunter2-planted-value-9f3a2b7c"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _default_findings() -> list[dict[str, Any]]:
    """Three defects and one advisory: the shape a finished run's report has."""
    return [
        {
            "finding_id": "F-CRIT",
            "fingerprint": "a" * 32,
            "title": "Unlocked read-modify-write",
            "category": "bugs",
            "check_id": "BUG-CONCURRENCY",
            "evidence_class": "E2",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "file_path": "src/ledger.py",
            "line_start": 42,
            "line_end": 58,
            "evidence": "Unlocked read-modify-write across await boundary",
            "impact": "Double-spend under concurrent requests",
            "recommendation": "Use an atomic update",
            "lifecycle": "OPEN",
            "verification_status": "VERIFIED",
        },
        {
            "finding_id": "F-MED",
            "fingerprint": "b" * 32,
            "title": "Timeout is not bounded",
            "category": "bugs",
            "check_id": "BUG-ERRORS",
            "evidence_class": "E2",
            "severity": "MEDIUM",
            "confidence": "LIKELY",
            "file_path": "src/client.py",
            "line_start": 10,
            "line_end": 12,
            "evidence": "The timeout is 30 s",
            "impact": "A slow fallback",
            "recommendation": "Use 10 s",
            "lifecycle": "OPEN",
            "verification_status": "VERIFIED",
        },
        {
            "finding_id": "F-REPO",
            "fingerprint": "c" * 32,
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
        {
            "finding_id": "F-ADV",
            "fingerprint": "d" * 32,
            "title": "Tenant isolation could be tighter",
            "category": "security",
            "check_id": "SEC-AUTHZ",
            "evidence_class": "E4",
            "severity": "HIGH",
            "confidence": "SPECULATIVE",
            "file_path": "src/auth.py",
            "line_start": 7,
            "line_end": 9,
            "evidence": "The check is shared",
            "impact": "A tenant may read another tenant's row",
            "recommendation": "Scope the query",
            "lifecycle": "OPEN",
            "verification_status": "VERIFIED",
        },
    ]


def _insert_finding(conn: Any, finding: dict[str, Any]) -> None:
    row: dict[str, Any] = {
        "project_key": "alpha",
        "run_id": "RUN-1",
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
    row.update(finding)
    columns = ", ".join(row)
    placeholders = ", ".join("?" for _ in row)
    conn.execute(f"INSERT INTO findings({columns}) VALUES({placeholders})", tuple(row.values()))


def _seed(tmp_path: Path, *, findings: list[dict[str, Any]] | None = None) -> Path:
    """A database with one project, one audit run and the findings the caller names."""
    db_path = tmp_path / "database" / "auditor.db"
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "T")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    _git(repo, "branch", "-M", "main")
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('alpha', 'Alpha', ?, 'proj-alpha')",
            (str(repo),),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash, started_at) "
            "VALUES('RUN-1', 'alpha', 'READY_FOR_REVIEW', ?, 'tree-hash', '2026-12-01 10:00:00')",
            (_git(repo, "rev-parse", "HEAD"),),
        )
        for finding in _default_findings() if findings is None else findings:
            _insert_finding(conn, finding)
        conn.commit()
    return db_path


def _results(document: dict[str, Any]) -> list[dict[str, Any]]:
    return document["runs"][0]["results"]


def _by_id(document: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {result["properties"]["finding_id"]: result for result in _results(document)}


def _auth_output(*, scopes: str = "'gist', 'repo', 'security_events'", host: str = "github.com") -> str:
    """A `gh auth status` block as gh prints it: the active account's `Token scopes` line is the one that counts."""
    return "\n".join(
        [
            host,
            f"  Logged in to {host} account octocat (keyring)",
            "  - Active account: true",
            "  - Git operations protocol: https",
            "  - Token: gho_************************************",
            f"  - Token scopes: {scopes}",
        ]
    )


def _two_accounts(*, active_scopes: str, inactive_scopes: str) -> str:
    """A `gh auth status` output with two accounts on one host: only the active one's scopes are the login's.

    The inactive account comes first, so a check that reads the first `Token scopes` line, or any line of the output,
    reads the wrong account's scopes.
    """
    return "\n".join(
        [
            "github.com",
            "  Logged in to github.com account hubot (keyring)",
            "  - Active account: false",
            f"  - Token scopes: {inactive_scopes}",
            "  Logged in to github.com account octocat (keyring)",
            "  - Active account: true",
            f"  - Token scopes: {active_scopes}",
        ]
    )


class FakeGh:
    """A fake ``gh``/``git`` runner: it records every call and answers from a script, so nothing leaves the machine."""

    def __init__(
        self,
        *,
        auth_ok: bool = True,
        auth_output: str = _auth_output(),
        repository: dict[str, Any] | None = None,
        upload: dict[str, Any] | None = None,
        branch: str | None = "main",
        repo_view: dict[str, Any] | None = None,
        repo_view_ok: bool = True,
    ) -> None:
        self.calls: list[list[str]] = []
        self.auth_ok = auth_ok
        self.auth_output = auth_output
        self.repository = repository if repository is not None else {"private": False, "visibility": "public"}
        self.upload = upload if upload is not None else {"id": "upload-1", "url": "https://example.test/u/1"}
        self.branch = branch
        self.repo_view = repo_view if repo_view is not None else {"nameWithOwner": "owner/name"}
        self.repo_view_ok = repo_view_ok
        self.bodies: list[dict[str, Any]] = []

    def __call__(self, cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        if "--input" in cmd:
            # The body file exists only for the call: read it now, as `gh` would.
            self.bodies.append(json.loads(Path(cmd[cmd.index("--input") + 1]).read_text(encoding="utf-8")))
        if cmd[:3] == ["gh", "auth", "status"]:
            return subprocess.CompletedProcess(cmd, 0 if self.auth_ok else 1, self.auth_output, "")
        if cmd[:3] == ["gh", "repo", "view"]:
            if not self.repo_view_ok:
                return subprocess.CompletedProcess(cmd, 1, "", "not a git repository")
            return subprocess.CompletedProcess(cmd, 0, json.dumps(self.repo_view), "")
        if cmd[:2] == ["gh", "api"] and cmd[2].startswith("repos/") and "code-scanning" not in cmd[2]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps(self.repository), "")
        if cmd[:2] == ["gh", "api"]:
            return subprocess.CompletedProcess(cmd, 0, json.dumps(self.upload), "")
        if cmd[:2] == ["git", "-C"] and "symbolic-ref" in cmd:
            if self.branch:
                return subprocess.CompletedProcess(cmd, 0, f"origin/{self.branch}\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")
        if cmd[:2] == ["git", "-C"] and "rev-parse" in cmd:
            if self.branch:
                return subprocess.CompletedProcess(cmd, 0, "abc123\n", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected call")

    def upload_payload(self) -> dict[str, Any]:
        """The document the fake received in the body's ``sarif`` field, decoded the way GitHub decodes it."""
        for body in self.bodies:
            if "sarif" in body:
                raw = base64.b64decode(body["sarif"])
                return json.loads(gzip.decompress(raw).decode("utf-8"))
        raise AssertionError("no upload was sent")


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "auditor.db"
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


@pytest.fixture(autouse=True)
def _json_mode_off() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- the document ----------------------------------------------------------------------------------------------------


def test_every_finding_appears_once_and_advisories_only_with_the_flag(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)

    defects = sarif.build_sarif(db_path, "RUN-1")
    with_advisories = sarif.build_sarif(db_path, "RUN-1", include_advisories=True)

    assert defects["version"] == "2.1.0"
    assert defects["$schema"] == sarif.SARIF_SCHEMA
    assert len(defects["runs"]) == 1
    assert [result["properties"]["finding_id"] for result in _results(defects)] == [
        "F-CRIT", "F-MED", "F-REPO",
    ]
    assert [result["properties"]["finding_id"] for result in _results(with_advisories)] == [
        "F-CRIT", "F-ADV", "F-MED", "F-REPO",
    ]
    # Every finding appears exactly once, in both documents.
    for document in (defects, with_advisories):
        ids = [result["properties"]["finding_id"] for result in _results(document)]
        assert len(ids) == len(set(ids))
    # The advisory is informational and never an error, whatever its severity.
    advisory = _by_id(with_advisories)["F-ADV"]
    assert advisory["kind"] == "informational"
    assert advisory["level"] == "note"
    assert advisory["ruleId"] == "SEC-AUTHZ"
    assert "kind" not in _by_id(defects)["F-CRIT"]


def test_the_rules_come_from_the_catalog_with_the_severity_level(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)

    document = sarif.build_sarif(db_path, "RUN-1")
    driver = document["runs"][0]["tool"]["driver"]

    assert driver["name"] == "AGI Maestro"
    assert driver["version"]
    assert "informationUri" not in driver
    rules = {rule["id"]: rule for rule in driver["rules"]}
    assert set(rules) == {"BUG-CONCURRENCY", "BUG-ERRORS", "TEST-CI"}
    assert rules["BUG-CONCURRENCY"]["defaultConfiguration"]["level"] == "error"
    assert rules["BUG-ERRORS"]["defaultConfiguration"]["level"] == "warning"
    assert rules["TEST-CI"]["defaultConfiguration"]["level"] == "note"
    assert rules["BUG-CONCURRENCY"]["name"] == "Races, missing awaits and shared mutable state"
    assert rules["BUG-CONCURRENCY"]["shortDescription"]["text"]
    assert rules["BUG-CONCURRENCY"]["help"]["text"]
    # Every result names a rule of the driver, by id and by index.
    for result in _results(document):
        assert driver["rules"][result["ruleIndex"]]["id"] == result["ruleId"]


def test_a_repository_scope_result_has_no_location(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)

    document = sarif.build_sarif(db_path, "RUN-1")
    results = _by_id(document)

    located = results["F-CRIT"]["locations"][0]["physicalLocation"]
    assert located["artifactLocation"]["uri"] == "src/ledger.py"
    assert located["region"] == {"startLine": 42, "endLine": 58}
    assert "scope" not in results["F-CRIT"]["properties"]

    assert "locations" not in results["F-REPO"]
    assert results["F-REPO"]["properties"]["scope"] == "repository"


def test_a_windows_path_becomes_a_repository_relative_uri(tmp_path: Path) -> None:
    findings = _default_findings()
    findings[0]["file_path"] = ".\\src\\ledger.py"
    db_path = _seed(tmp_path, findings=findings)

    document = sarif.build_sarif(db_path, "RUN-1")

    uri = _by_id(document)["F-CRIT"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "src/ledger.py"


def test_the_document_is_byte_identical_across_two_builds(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)

    first = json.dumps(sarif.build_sarif(db_path, "RUN-1", include_advisories=True), sort_keys=True)
    second = json.dumps(sarif.build_sarif(db_path, "RUN-1", include_advisories=True), sort_keys=True)

    assert first == second


def test_a_fingerprint_is_stable_for_a_replay_in_a_second_run(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    first = _by_id(sarif.build_sarif(db_path, "RUN-1"))

    # The same finding seen again by a second run: the database keeps one row and moves `last_seen_run_id`.
    with connect(db_path) as conn:
        # COMPLETED, not READY_FOR_REVIEW: one project holds one active run at a time.
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash, started_at) "
            "VALUES('RUN-2', 'alpha', 'COMPLETED', 'abc123', 'tree-hash', '2026-12-02 10:00:00')"
        )
        conn.execute("UPDATE findings SET last_seen_run_id='RUN-2'")
        conn.commit()
    second = _by_id(sarif.build_sarif(db_path, "RUN-2"))

    assert set(first) == set(second)
    for finding_id, result in first.items():
        assert result["partialFingerprints"]["agimaestro/v1"] == second[finding_id]["partialFingerprints"][
            "agimaestro/v1"
        ]
        assert result["partialFingerprints"]["agimaestro/v1"]


def test_a_dismissed_finding_carries_its_suppression(tmp_path: Path) -> None:
    findings = _default_findings()
    findings[1]["lifecycle"] = "DISMISSED"
    db_path = _seed(tmp_path, findings=findings)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO decisions(finding_id, run_id, decision, note, actor, superseded) "
            "VALUES('F-MED', 'RUN-1', 'DISMISS', 'The timeout is deliberate', 'user', 0)"
        )
        conn.commit()

    document = sarif.build_sarif(db_path, "RUN-1")

    dismissed = _by_id(document)["F-MED"]
    assert dismissed["suppressions"] == [
        {"kind": "external", "status": "accepted", "justification": "The timeout is deliberate"}
    ]
    # It is not left out: the finding is still a result.
    assert dismissed["ruleId"] == "BUG-ERRORS"
    assert "suppressions" not in _by_id(document)["F-CRIT"]


def test_a_suppressed_finding_without_a_note_still_carries_a_reason(tmp_path: Path) -> None:
    findings = _default_findings()
    findings[2]["lifecycle"] = "SUPPRESSED"
    db_path = _seed(tmp_path, findings=findings)

    document = sarif.build_sarif(db_path, "RUN-1")

    suppression = _by_id(document)["F-REPO"]["suppressions"][0]
    assert suppression["kind"] == "external"
    assert suppression["status"] == "accepted"
    assert suppression["justification"]


def test_a_rejected_finding_never_appears(tmp_path: Path) -> None:
    findings = _default_findings()
    # verification.py writes both fields when the second-pass verifier falsifies a canonical finding.
    findings[1].update({"verification_status": "REJECTED", "lifecycle": "REJECTED"})
    # Either field alone is enough: the review report excludes the finding on the status, and the lifecycle agrees.
    findings[2].update({"verification_status": "VERIFIED", "lifecycle": "REJECTED"})
    db_path = _seed(tmp_path, findings=findings)

    document = sarif.build_sarif(db_path, "RUN-1", include_advisories=True)

    ids = [result["properties"]["finding_id"] for result in _results(document)]
    assert ids == ["F-CRIT", "F-ADV"]
    # A rejected finding's check is not a rule of the document either.
    rules = {rule["id"] for rule in document["runs"][0]["tool"]["driver"]["rules"]}
    assert rules == {"BUG-CONCURRENCY", "SEC-AUTHZ"}


def test_a_planted_secret_never_reaches_the_document(tmp_path: Path) -> None:
    findings = _default_findings()
    findings[0].update(
        {
            "finding_id": "F-SECRET",
            "check_id": "SEC-SECRETS",
            "evidence_class": "E1",
            "title": "A credential is committed",
            "evidence": f"the deploy credential is {PLANTED_SECRET}",
            "impact": "Anyone with the repository can use it",
        }
    )
    db_path = _seed(tmp_path, findings=findings)

    document = sarif.build_sarif(db_path, "RUN-1", include_advisories=True)
    serialized = json.dumps(document)

    assert PLANTED_SECRET not in serialized
    secret = _by_id(document)["F-SECRET"]
    assert PLANTED_SECRET not in secret["message"]["text"]
    assert secret["ruleId"] == "SEC-SECRETS"
    assert secret["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/ledger.py"


def test_an_e3_finding_carries_its_repro_path_and_hash(tmp_path: Path) -> None:
    findings = _default_findings()
    findings[0].update(
        {
            "finding_id": "F-E3",
            "check_id": "BUG-DATA",
            "evidence_class": "E3",
            "repro_json": json.dumps({"path": "tests/test_repro.py", "hash": "e" * 64, "green": []}),
        }
    )
    db_path = _seed(tmp_path, findings=findings)

    properties = _by_id(sarif.build_sarif(db_path, "RUN-1"))["F-E3"]["properties"]

    assert properties["evidence_class"] == "E3"
    assert properties["repro_path"] == "tests/test_repro.py"
    assert properties["repro_hash"] == "e" * 64


def test_an_unknown_run_is_an_error(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)

    with pytest.raises(sarif.SarifError, match="Unknown audit run"):
        sarif.build_sarif(db_path, "RUN-NOPE")


def test_a_legacy_check_still_gets_a_rule(tmp_path: Path) -> None:
    findings = _default_findings()
    findings[0]["check_id"] = "LEGACY"
    db_path = _seed(tmp_path, findings=findings)

    document = sarif.build_sarif(db_path, "RUN-1")
    rules = {rule["id"]: rule for rule in document["runs"][0]["tool"]["driver"]["rules"]}

    assert "LEGACY" in rules
    assert rules["LEGACY"]["shortDescription"]["text"]
    assert _by_id(document)["F-CRIT"]["ruleId"] == "LEGACY"


# --- the three read surfaces -----------------------------------------------------------------------------------------


def test_the_cli_and_the_mcp_tool_return_the_same_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = _seed(tmp_path)
    _cli(tmp_path, monkeypatch, ["report", "export", "--run", "RUN-1", "--include-advisories", "--json"])

    cli.main()
    printed = json.loads(capsys.readouterr().out)
    mcp = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path).call_tool(
        "agimaestro_export_report", {"run_id": "RUN-1", "include_advisories": True}
    )

    assert printed == mcp
    assert printed == sarif.build_sarif(db_path, "RUN-1", include_advisories=True)


def test_the_cli_writes_the_document_to_out_and_prints_its_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = _seed(tmp_path)
    target = tmp_path / "out" / "run-1.sarif"
    _cli(tmp_path, monkeypatch, ["report", "export", "--run", "RUN-1", "--out", str(target), "--json"])

    cli.main()
    printed = json.loads(capsys.readouterr().out)

    assert printed == {"path": str(target.resolve())}
    assert json.loads(target.read_text(encoding="utf-8")) == sarif.build_sarif(db_path, "RUN-1")


def test_the_cli_reports_an_unknown_run_as_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(tmp_path)
    _cli(tmp_path, monkeypatch, ["report", "export", "--run", "RUN-NOPE", "--json"])

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 1
    assert "Unknown audit run" in json.loads(capsys.readouterr().out)["error"]


# --- the upload ------------------------------------------------------------------------------------------------------


def test_upload_refuses_a_private_repository_without_advanced_security(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(
        repository={
            "private": True,
            "visibility": "private",
            "security_and_analysis": {"advanced_security": {"status": "disabled"}},
        }
    )

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert "Advanced Security" in str(raised.value)
    assert "owner/name" in str(raised.value)
    # Nothing was sent: the only `gh` calls are the two checks.
    assert [cmd[:3] for cmd in fake.calls if cmd[0] == "gh"] == [
        ["gh", "auth", "status"], ["gh", "api", "repos/owner/name"],
    ]


def test_upload_accepts_a_private_repository_with_advanced_security(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(
        repository={
            "private": True,
            "visibility": "private",
            "security_and_analysis": {"advanced_security": {"status": "enabled"}},
        }
    )

    preflight = sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert preflight["repository"] == "owner/name"
    assert preflight["ref"] == "refs/heads/main"
    assert preflight["commit_sha"]


def test_upload_refuses_a_login_without_the_security_events_scope(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(auth_output="Token scopes: 'gist', 'repo'")

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert "security_events" in str(raised.value)
    assert "gh auth refresh" in str(raised.value)
    # The repository is not even read: the login cannot upload.
    assert [cmd[:3] for cmd in fake.calls if cmd[0] == "gh"] == [["gh", "auth", "status"]]


def test_upload_refuses_a_login_that_is_not_logged_in(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(auth_ok=False, auth_output="You are not logged into any GitHub hosts.")

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert "not logged in" in str(raised.value)


def test_upload_refuses_a_run_without_a_commit_sha(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET base_commit=NULL WHERE run_id='RUN-1'")
        conn.commit()
    fake = FakeGh()

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert "commit sha" in str(raised.value)


def test_upload_refuses_a_run_without_a_known_ref(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(branch=None)

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert "ref is unknown" in str(raised.value)


def test_a_repository_with_no_default_branch_is_told_how_to_set_one(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    repo = tmp_path / "repo"
    # No origin/HEAD, neither main nor master, and the run's commit on no branch: nothing names a ref.
    _git(repo, "branch", "-M", "develop")
    _git(repo, "switch", "-q", "--detach")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "on no branch")
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET base_commit=? WHERE run_id='RUN-1'", (_git(repo, "rev-parse", "HEAD"),))
        conn.commit()
    fake = FakeGh()

    def runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        if cmd[0] == "git":
            return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
        return fake(cmd, cwd)

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=runner)

    assert "git remote set-head origin -a" in str(raised.value)


def test_the_ref_is_a_branch_that_contains_the_runs_commit(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    repo = tmp_path / "repo"
    _git(repo, "switch", "-q", "-c", "feature")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "on the feature branch only")
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET base_commit=? WHERE run_id='RUN-1'", (_git(repo, "rev-parse", "HEAD"),))
        conn.commit()
    _git(repo, "switch", "-q", "main")
    fake = FakeGh()

    def runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        if cmd[0] == "git":
            return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
        return fake(cmd, cwd)

    preflight = sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=runner)

    assert preflight["ref"] == "refs/heads/feature"


def test_upload_refuses_a_repository_that_is_not_a_slug(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)

    with pytest.raises(sarif.SarifUploadError, match="not a GitHub repository slug"):
        sarif.preflight_upload(db_path, "RUN-1", repo="-oops", runner=FakeGh())


def test_upload_sends_the_document_and_leaves_repository_scope_out(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh()
    preflight = sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    result = sarif.upload_sarif(db_path, "RUN-1", preflight=preflight, runner=fake)

    assert result["status"] == "UPLOADED"
    assert result["repository"] == "owner/name"
    assert result["upload_id"] == "upload-1"
    assert result["url"] == "https://example.test/u/1"
    assert result["results"] == 2
    assert result["total_results"] == 3
    assert result["repository_scope_results"] == 1

    upload = [cmd for cmd in fake.calls if "code-scanning" in " ".join(cmd)][-1]
    assert upload[:5] == ["gh", "api", "-X", "POST", "repos/owner/name/code-scanning/sarifs"]
    assert "--input" in upload
    assert not any(argument.startswith(("sarif=", "commit_sha=")) for argument in upload)
    assert fake.bodies[-1]["commit_sha"] == preflight["commit_sha"]
    assert fake.bodies[-1]["ref"] == "refs/heads/main"
    assert not Path(upload[upload.index("--input") + 1]).exists()

    sent = fake.upload_payload()
    assert sent["version"] == "2.1.0"
    ids = [result["properties"]["finding_id"] for result in sent["runs"][0]["results"]]
    assert ids == ["F-CRIT", "F-MED"]
    assert all("locations" in result for result in sent["runs"][0]["results"])
    # The uploaded copy carries the count of the results it holds, not the count before the drop.
    assert sent["runs"][0]["properties"]["result_count"] == 2


def test_upload_counts_only_the_results_it_sends(tmp_path: Path) -> None:
    findings = [f for f in _default_findings() if f["finding_id"] in ("F-CRIT", "F-MED", "F-REPO")]
    db_path = _seed(tmp_path, findings=findings)
    fake = FakeGh()
    preflight = sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    result = sarif.upload_sarif(db_path, "RUN-1", preflight=preflight, runner=fake)

    # Two located findings are uploaded; the repository-level one is left out and counted apart.
    assert result["results"] == 2
    assert result["repository_scope_results"] == 1
    assert result["total_results"] == 3
    sent = fake.upload_payload()
    assert len(sent["runs"][0]["results"]) == 2
    assert sent["runs"][0]["properties"]["result_count"] == 2


def test_without_repository_scope_updates_the_run_count_in_the_copy(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    document = sarif.build_sarif(db_path, "RUN-1")

    uploaded, dropped = sarif.without_repository_scope(document)

    assert dropped == 1
    assert len(uploaded["runs"][0]["results"]) == 2
    assert uploaded["runs"][0]["properties"]["result_count"] == 2
    # The document the caller passed is untouched: only the copy changes.
    assert len(document["runs"][0]["results"]) == 3
    assert document["runs"][0]["properties"]["result_count"] == 3


def test_the_upload_plan_counts_what_the_upload_sends_not_what_the_run_holds(tmp_path: Path) -> None:
    """The confirmation's counts are the upload's own: the repository-scope results are dropped before they are counted.

    `upload_plan` is the one function the command's confirmation and the GUI's preview read, so it has to count the
    document `upload_sarif` sends — after `without_repository_scope` — and name how many results stay local. A run
    whose every finding cites no location is confirmed as "0 results", never as the N it holds.
    """
    findings = [f for f in _default_findings() if f["finding_id"] in ("F-CRIT", "F-MED", "F-REPO")]
    db_path = _seed(tmp_path, findings=findings)
    fake = FakeGh()

    plan = sarif.upload_plan(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert plan["results"] == 2
    assert plan["total_results"] == 3
    assert plan["repository_scope_results"] == 1
    assert plan["files"] == 2
    assert plan["paths"] == ["src/ledger.py", "src/client.py"]
    # The plan's counts are the upload's own answer, on the same state.
    result = sarif.upload_sarif(db_path, "RUN-1", preflight=plan, runner=fake)
    assert result["results"] == plan["results"]
    assert result["total_results"] == plan["total_results"]
    assert result["repository_scope_results"] == plan["repository_scope_results"]


def test_the_upload_plan_counts_nothing_when_every_result_is_repository_scope(tmp_path: Path) -> None:
    """A run whose findings all cite no location is confirmed as "0 results", and the plan says why."""
    findings = [f for f in _default_findings() if f["finding_id"] == "F-REPO"]
    db_path = _seed(tmp_path, findings=findings)

    plan = sarif.upload_plan(db_path, "RUN-1", repo="owner/name", runner=FakeGh())

    assert plan["results"] == 0
    assert plan["total_results"] == 1
    assert plan["repository_scope_results"] == 1
    assert plan["files"] == 0
    assert plan["paths"] == []


def test_the_upload_plan_pins_the_document_it_sends(tmp_path: Path) -> None:
    """The plan carries the document and its digest, so the commit sends what the confirmation verified.

    The digest is the SHA-256 of the document the upload sends — after `without_repository_scope` — and two builds of
    the same run are byte-identical, so the preview and the commit agree unless the state moved.
    """
    db_path = _seed(tmp_path)
    fake = FakeGh()

    plan = sarif.upload_plan(db_path, "RUN-1", repo="owner/name", runner=fake)
    again = sarif.upload_plan(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert plan["digest"] == again["digest"]
    assert len(plan["digest"]) == 64
    uploaded, _ = sarif.without_repository_scope(plan["document"])
    assert plan["digest"] == hashlib.sha256(
        json.dumps(uploaded, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    # The document the plan carries is the run's own, before the drop: the upload applies the drop itself.
    assert len(plan["document"]["runs"][0]["results"]) == 3

    result = sarif.upload_sarif(db_path, "RUN-1", preflight=plan, runner=fake, document=plan["document"])

    assert result["results"] == 2
    assert fake.upload_payload() == uploaded


def test_a_gh_error_never_echoes_a_token(tmp_path: Path) -> None:
    """`gh`'s own output is scrubbed before it reaches an exception, an answer or a log (ADR 0019 §2.4)."""
    db_path = _seed(tmp_path)
    token = "gho_abcdefghijklmnopqrstuvwxyz0123456789"
    fake = FakeGh(auth_ok=False, auth_output=f"HTTP 401: Bad credentials (Authorization: Bearer {token})")

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert token not in str(raised.value)
    assert "<REDACTED>" in str(raised.value)


def test_a_gh_api_error_never_echoes_a_token(tmp_path: Path) -> None:
    """The repository read's own failure is scrubbed too."""
    db_path = _seed(tmp_path)
    token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"

    def runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
        if cmd[:3] == ["gh", "auth", "status"]:
            return subprocess.CompletedProcess(cmd, 0, _auth_output(), "")
        return subprocess.CompletedProcess(cmd, 1, "", f"HTTP 403: token {token} is not allowed")

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=runner)

    assert token not in str(raised.value)
    assert "<REDACTED>" in str(raised.value)


def test_upload_sends_a_host_slug_with_hostname_and_the_owner_name_path(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(auth_output=_auth_output(host="ghe.example.com"))

    preflight = sarif.preflight_upload(db_path, "RUN-1", repo="ghe.example.com/owner/name", runner=fake)

    assert preflight["repository"] == "ghe.example.com/owner/name"
    assert preflight["host"] == "ghe.example.com"
    assert preflight["repository_path"] == "owner/name"
    assert ["gh", "auth", "status", "--hostname", "ghe.example.com"] in fake.calls
    assert ["gh", "api", "repos/owner/name", "--hostname", "ghe.example.com"] in fake.calls

    result = sarif.upload_sarif(db_path, "RUN-1", preflight=preflight, runner=fake)

    assert result["repository"] == "ghe.example.com/owner/name"
    upload = [cmd for cmd in fake.calls if "code-scanning" in " ".join(cmd)][-1]
    assert upload[:5] == ["gh", "api", "-X", "POST", "repos/owner/name/code-scanning/sarifs"]
    assert upload[-2:] == ["--hostname", "ghe.example.com"]


def test_upload_refuses_an_unsafe_segment_before_any_gh_call(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh()

    for slug in ("owner/..", "ghe.example.com/../name", "owner/./name", "owner//name", "/owner/name", "owner/na me"):
        with pytest.raises(sarif.SarifUploadError, match="not a GitHub repository slug"):
            sarif.preflight_upload(db_path, "RUN-1", repo=slug, runner=fake)

    assert fake.calls == []


def test_preflight_checks_the_login_of_the_host_the_repository_is_on(tmp_path: Path) -> None:
    """A user logged in to github.com and to an Enterprise host must have the Enterprise login checked."""
    db_path = _seed(tmp_path)
    fake = FakeGh(repo_view={"nameWithOwner": "owner/name", "url": "https://ghe.example.com/owner/name"})

    preflight = sarif.preflight_upload(db_path, "RUN-1", runner=fake)

    assert preflight["repository"] == "ghe.example.com/owner/name"
    asked = [cmd for cmd in fake.calls if cmd[:3] == ["gh", "auth", "status"] or cmd[:2] == ["gh", "api"]]
    assert len(asked) >= 2
    assert all(cmd[cmd.index("--hostname") + 1] == "ghe.example.com" for cmd in asked)


def test_preflight_resolves_the_repository_before_the_login_check(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(repo_view={"nameWithOwner": "owner/name"})

    preflight = sarif.preflight_upload(db_path, "RUN-1", runner=fake)

    assert preflight["repository"] == "owner/name"
    assert preflight["repository_path"] == "owner/name"
    gh_calls = [cmd for cmd in fake.calls if cmd[0] == "gh"]
    assert gh_calls[0][:3] == ["gh", "repo", "view"]  # its URL names the host whose login is checked
    assert gh_calls[1][:3] == ["gh", "auth", "status"]
    assert gh_calls[2][:3] == ["gh", "api", "repos/owner/name"]


def test_preflight_collects_a_repository_it_cannot_resolve(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    with connect(db_path) as conn:
        conn.execute("UPDATE audit_runs SET base_commit=NULL WHERE run_id='RUN-1'")
        conn.commit()
    fake = FakeGh(repo_view_ok=False, branch=None)

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", runner=fake)

    message = str(raised.value)
    # The resolve failure is one refusal among the others, never an early abort.
    assert "gh repo view" in message
    assert "commit sha" in message
    assert "ref is unknown" in message


def test_preflight_does_not_resolve_without_a_repository_directory(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    with connect(db_path) as conn:
        conn.execute("UPDATE projects SET repo_path=? WHERE project_key='alpha'", (str(tmp_path / "gone"),))
        conn.commit()
    fake = FakeGh()

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", runner=fake)

    assert "pass --repo" in str(raised.value)
    assert not [cmd for cmd in fake.calls if cmd[:3] == ["gh", "repo", "view"]]


def test_preflight_reads_the_scopes_of_the_active_account_only(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(
        auth_output=_two_accounts(
            active_scopes="'gist', 'repo'", inactive_scopes="'gist', 'repo', 'security_events'"
        )
    )

    with pytest.raises(sarif.SarifUploadError) as raised:
        sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert "security_events" in str(raised.value)
    # The inactive account's scope is not the login's: the repository is never read.
    assert not [cmd for cmd in fake.calls if cmd[:2] == ["gh", "api"]]


def test_preflight_accepts_the_active_account_with_the_scope(tmp_path: Path) -> None:
    db_path = _seed(tmp_path)
    fake = FakeGh(
        auth_output=_two_accounts(
            active_scopes="'gist', 'repo', 'security_events'", inactive_scopes="'gist'"
        )
    )

    preflight = sarif.preflight_upload(db_path, "RUN-1", repo="owner/name", runner=fake)

    assert preflight["repository"] == "owner/name"


def test_upload_refuses_without_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(tmp_path)
    _cli(tmp_path, monkeypatch, ["report", "upload", "--run", "RUN-1", "--repo", "owner/name"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    fake = FakeGh()
    monkeypatch.setattr(sarif, "RUN", fake)

    with pytest.raises(NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3
    assert fake.calls == []


def test_upload_refuses_under_the_advisor_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(tmp_path)
    _cli(tmp_path, monkeypatch, ["report", "upload", "--run", "RUN-1", "--repo", "owner/name"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    fake = FakeGh()
    monkeypatch.setattr(sarif, "RUN", fake)

    with pytest.raises(NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3
    assert fake.calls == []


def test_upload_reports_a_preflight_refusal_as_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(tmp_path)
    _cli(tmp_path, monkeypatch, ["report", "upload", "--run", "RUN-1", "--repo", "owner/name", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    fake = FakeGh(repository={"private": True, "visibility": "private"})
    monkeypatch.setattr(sarif, "RUN", fake)

    with pytest.raises(SystemExit) as raised:
        cli.run()

    assert raised.value.code == 4
    assert "Advanced Security" in json.loads(capsys.readouterr().out)["error"]
    assert not [cmd for cmd in fake.calls if "code-scanning" in " ".join(cmd)]


def test_upload_asks_for_the_typed_confirmation_and_sends_nothing_without_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(tmp_path)
    _cli(tmp_path, monkeypatch, ["report", "upload", "--run", "RUN-1", "--repo", "owner/name"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    fake = FakeGh()
    monkeypatch.setattr(sarif, "RUN", fake)
    monkeypatch.setattr("builtins.input", lambda: "yes")

    with pytest.raises(NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3
    assert not [cmd for cmd in fake.calls if "code-scanning" in " ".join(cmd)]


def test_upload_sends_the_document_after_the_confirmation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(tmp_path)
    _cli(tmp_path, monkeypatch, ["report", "upload", "--run", "RUN-1", "--repo", "owner/name", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    fake = FakeGh()
    monkeypatch.setattr(sarif, "RUN", fake)
    monkeypatch.setattr("builtins.input", lambda: "upload sarif to owner/name")

    cli.main()
    printed = json.loads(capsys.readouterr().out)

    assert printed["status"] == "UPLOADED"
    assert printed["results"] == 2
    assert printed["total_results"] == 3
    assert printed["repository_scope_results"] == 1
    assert fake.upload_payload()["version"] == "2.1.0"


def test_the_cli_message_names_the_uploaded_and_the_left_out_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _seed(tmp_path)
    _cli(tmp_path, monkeypatch, ["report", "upload", "--run", "RUN-1", "--repo", "owner/name"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    fake = FakeGh()
    monkeypatch.setattr(sarif, "RUN", fake)
    monkeypatch.setattr("builtins.input", lambda: "upload sarif to owner/name")

    cli.main()
    printed = capsys.readouterr().out

    assert "Uploaded 2 of 3 result(s) to owner/name" in printed
    assert "Left out 1 repository-level result(s)" in printed
