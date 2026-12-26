"""The UI fix acceptance: the recheck that runs the finding's pages and flows again (ADR 0017 §2).

Hermetic: ``ui_check.run_ui_check`` is patched with a fake that records the job it was given and answers a scripted
document, so no test starts Docker, a browser or a network call; the repositories are throw-away local ones and the
commit capture is real ``git``. Every model call and test run of the repair loop is faked through
``test_repair_loop``'s own fixtures, and ``conftest`` sets ``AGI_MAESTRO_SKIP_BACKENDS=1``, so no agent CLI runs.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import executor  # noqa: E402
from agi_maestro.benchmarks import recheck as benchmark_recheck_module  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.runtime_context import ui_check, ui_findings  # noqa: E402
from agi_maestro.runtime_context import ui_recheck as recheck_module  # noqa: E402
from test_repair_loop import (  # noqa: E402
    FakeTests,
    FakeWriter,
    _finding,
    _fix_calculator,
    _one,
    _passed,
    _prepare,
    _run,
)

PROJECT = "calc"
FINDING_ID = "F-UI-1"
RUN_ID = "RUN-1"
SIGNATURE = "500 /checkout"
PAGES = ["/checkout"]
FLOW = "sign-in"
OWNER_CONFIG: dict[str, Any] = {
    "ui_flows": [
        {
            "project": PROJECT,
            "name": FLOW,
            "start": "/login",
            "steps": [{"expect_status": 200}],
            "timeout": 30,
        }
    ]
}


# --- helpers ---------------------------------------------------------------------------------------------------------

def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    ).stdout.strip()


def _repo(tmp_path: Path) -> tuple[Path, str]:
    """A throw-away repository with the file the finding names, committed."""
    repo = tmp_path / "ui_repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "owner@example.invalid")
    _git(repo, "config", "user.name", "owner")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "-f", ".")
    _git(repo, "commit", "-q", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _evidence(
    *,
    kind: str = "http_5xx",
    signature: str = SIGNATURE,
    selector: str = "",
    rule: str = "",
    status: Any = 500,
    pages: tuple[str, ...] = ("/checkout",),
    flows: tuple[str, ...] = (),
) -> dict[str, Any]:
    """The ``ui_evidence_json`` of a finding, as ``upsert_ui_findings`` writes it."""
    return {
        "check_id": ui_findings.CHECK_ID,
        "kind": kind,
        "signature": signature,
        "selector": selector,
        "rule": rule,
        "impact": "",
        "status": status,
        "route": "/checkout",
        "pages": list(pages),
        "flows": list(flows),
        "screenshot": "",
        "file_path": "",
        "line": None,
        "location_source": "",
        "fingerprint": "fp-ui-1",
    }


def _hit(**overrides: Any) -> dict[str, Any]:
    hit: dict[str, Any] = {
        "kind": "http_5xx",
        "where": "/checkout",
        "route": "/checkout",
        "status": 500,
    }
    hit.update(overrides)
    return hit


def _document(
    *hits: dict[str, Any],
    pages: tuple[str, ...] = ("/checkout",),
    page_statuses: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The check's document for one run: the pages it visited, their statuses and the hits it found."""
    document: dict[str, Any] = {
        "check_id": ui_findings.CHECK_ID,
        "status": ui_check.STATUS_RAN,
        "reason": "",
        "pages": list(pages),
        "flows": [],
        "hits": [dict(hit) for hit in hits],
        "screenshots": {},
        "context_id": "abc123abc123",
        "log_signatures": 0,
    }
    if page_statuses is not None:
        document["page_statuses"] = dict(page_statuses)
    return document


def _context_spec() -> dict[str, Any]:
    """A stored runtime context's specification: an image, an argv and a port."""
    return {
        "mode": "image",
        "image": "python:3.12-slim",
        "argv": ["python", "app.py"],
        "port": 8000,
        "environment": {},
        "readiness": {
            "path": "/",
            "interval_seconds": 2,
            "timeout_seconds": 5,
            "start_timeout_seconds": 120,
        },
        "caps": {"cpus": 4.0, "memory_mb": 4096},
    }


def _ui_db(
    tmp_path: Path,
    repo: Path,
    commit: str,
    *,
    evidence: dict[str, Any] | None = None,
    with_context: bool = True,
) -> Path:
    """A database with the project, its run, the UI finding and (by default) its runtime context."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES(?, ?, ?, '')",
            (PROJECT, PROJECT.upper(), str(repo)),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash)
               VALUES(?, ?, 'COMPLETED', ?, 'tree')""",
            (RUN_ID, PROJECT, commit),
        )
        if with_context:
            conn.execute(
                """INSERT INTO runtime_contexts(
                       project_key, mode, spec_json, compose_path, compose_sha256, image_ids_json,
                       approved_by, approved_at, updated_at
                   ) VALUES(?, 'image', ?, NULL, NULL, ?, 'owner', '2026-12-09 12:00:00', '2026-12-09 12:00:00')""",
                (
                    PROJECT,
                    json.dumps(_context_spec(), sort_keys=True),
                    json.dumps({"python:3.12-slim": "sha256:" + "a" * 64}, sort_keys=True),
                ),
            )
        conn.commit()
        ids = ui_findings.upsert_ui_findings(
            conn,
            project_key=PROJECT,
            audit_run_id=RUN_ID,
            verification_run_id="VRUN-1",
            snapshot_id="SNAP-1",
            base_commit_sha=commit,
            document=_document(_hit()),
        )
        if evidence is not None and ids:
            conn.execute(
                "UPDATE findings SET ui_evidence_json=? WHERE finding_id=?",
                (json.dumps(evidence, sort_keys=True), ids[0]),
            )
        conn.commit()
    return db


def _finding_row(db: Path) -> dict[str, Any]:
    with connect(db) as conn:
        row = conn.execute("SELECT * FROM findings").fetchone()
    assert row is not None
    return dict(row)


class FakeCheck:
    """The check's seam: records every call and answers the next scripted document."""

    def __init__(self, documents: list[dict[str, Any]]) -> None:
        self.documents = list(documents)
        self.calls: list[dict[str, Any]] = []

    def __call__(self, db: Any, **kwargs: Any) -> dict[str, Any]:
        self.calls.append({"db": db, **kwargs})
        if not self.documents:
            raise AssertionError("the fake check has no scripted document left")
        return dict(self.documents.pop(0))


def _patch_check(monkeypatch: pytest.MonkeyPatch, documents: list[dict[str, Any]]) -> FakeCheck:
    fake = FakeCheck(documents)
    monkeypatch.setattr(ui_check, "run_ui_check", fake)
    return fake


def _recheck(
    repo: Path,
    db: Path,
    *,
    config: dict[str, Any] | None = None,
    finding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return recheck_module.ui_recheck(
        repo,
        finding if finding is not None else _finding_row(db),
        db_path=db,
        home=repo.parent / "home",
        config=OWNER_CONFIG if config is None else config,
    )


# --- the run's scope -------------------------------------------------------------------------------------------------

def test_the_recheck_runs_only_the_listed_pages_and_flows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(
        tmp_path,
        repo,
        commit,
        evidence=_evidence(pages=("/checkout",), flows=("flow:sign-in",)),
    )
    fake = _patch_check(monkeypatch, [_document()])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_PASSED
    assert len(fake.calls) == 1
    call = fake.calls[0]
    assert call["pages"] == ["/checkout"]
    assert [flow["name"] for flow in call["flows"]] == [FLOW]
    assert call["flows"][0]["start"] == "/login"
    # A recheck never crawls: the run is bounded to the finding's own pages and flows.
    assert call["crawl"] is False
    # A recheck is never an audit run: it stores no log signature and keeps no screenshot.
    assert call["store_signatures"] is False
    assert call["keep_screenshots"] is False
    # The run id names the finding the recheck was given (the fixture's row id), never an audit run.
    assert call["run_id"] == f"{recheck_module.RECHECK_RUN_PREFIX}{_finding_row(db)['finding_id']}"
    # The run is on the fixed worktree's own commit object, never on the audited one.
    assert call["commit"] != commit
    assert len(call["commit"]) in (40, 64)


def test_a_flows_only_recheck_runs_only_the_flows_and_never_crawls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    # A page error first seen inside a flow: no route of its own, so only the flow runs again.
    evidence = _evidence(kind="page_error", status=None, pages=(), flows=("flow:sign-in",))
    evidence["route"] = ""
    db = _ui_db(tmp_path, repo, commit, evidence=evidence)
    fake = _patch_check(monkeypatch, [_document(pages=())])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_PASSED
    call = fake.calls[0]
    # An empty page list is "no page", never "crawl": the run is exactly the listed flow, so a page error the crawl
    # would have found elsewhere can never be reported as a new hit of this finding's rule.
    assert call["pages"] == []
    assert call["crawl"] is False
    assert [flow["name"] for flow in call["flows"]] == [FLOW]


def test_the_recheck_passes_when_the_hit_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(monkeypatch, [_document()])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_PASSED
    assert result["reason"] == ""
    assert result["signature"] == SIGNATURE


def test_the_recheck_fails_when_the_hit_stays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(monkeypatch, [_document(_hit())])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_STILL_FAILS
    assert SIGNATURE in result["reason"]
    assert SIGNATURE in result["feedback"]
    assert "/checkout" in result["feedback"]


def test_the_recheck_reports_a_new_hit_of_the_same_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(monkeypatch, [_document(_hit(route="/cart", where="/cart"))])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_NEW_HIT
    assert "http_5xx" in result["reason"]
    assert "same rule" in result["feedback"]


def test_the_recheck_reports_a_new_hit_of_the_same_accessibility_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(
        tmp_path,
        repo,
        commit,
        evidence=_evidence(kind="a11y", signature="button-name", selector="#go", rule="button-name", status=None),
    )
    _patch_check(
        monkeypatch,
        [
            _document(
                {"kind": "a11y", "where": "/checkout", "rule": "button-name", "impact": "critical", "selector": "#stop"}
            )
        ],
    )

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_NEW_HIT
    assert "button-name" in result["reason"]


def test_the_recheck_passes_when_only_another_rule_appears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(
        monkeypatch,
        [_document({"kind": "a11y", "where": "/checkout", "rule": "image-alt", "impact": "critical", "selector": "img"})],
    )

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_PASSED


# --- the can't-run reasons -------------------------------------------------------------------------------------------

def test_the_recheck_is_unverified_without_a_runtime_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit, with_context=False)
    fake = _patch_check(monkeypatch, [_document()])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "no runtime context" in result["reason"]
    assert fake.calls == []


def test_the_recheck_is_unverified_when_the_check_did_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(monkeypatch, [ui_check.unavailable("the browser image is not present")])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "the browser image is not present" in result["reason"]
    assert "cannot be verified" in result["feedback"]


def test_the_recheck_is_unverified_when_the_check_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)

    def broken(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("the sandbox did not start")

    monkeypatch.setattr(ui_check, "run_ui_check", broken)

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "the sandbox did not start" in result["reason"]


def test_the_recheck_is_unverified_when_the_worktree_cannot_be_captured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    fake = _patch_check(monkeypatch, [_document()])

    def broken(*args: Any, **kwargs: Any) -> str:
        raise benchmark_recheck_module.RecheckError("git add could not run")

    monkeypatch.setattr(benchmark_recheck_module, "capture_worktree_commit", broken)

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "could not be captured as a commit" in result["reason"]
    assert fake.calls == []


def test_the_recheck_is_unverified_when_a_flow_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit, evidence=_evidence(pages=(), flows=("flow:sign-in",)))
    fake = _patch_check(monkeypatch, [_document()])

    result = _recheck(repo, db, config={})

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "no longer declares the flow" in result["reason"]
    assert fake.calls == []


def test_the_recheck_is_unverified_when_a_page_is_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(monkeypatch, [_document(pages=("/",))])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "no longer exists" in result["reason"]


@pytest.mark.parametrize("status", [404, 410, None])
def test_the_recheck_is_unverified_when_a_listed_page_no_longer_answers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int | None
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(
        monkeypatch, [_document(pages=("/checkout",), page_statuses={"/checkout": status})]
    )

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "/checkout" in result["reason"]
    assert "no longer answers" in result["reason"]
    assert "a fix that removes the page is not a verified fix" in result["reason"]


def test_a_listed_page_that_still_answers_is_checked_normally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(
        monkeypatch, [_document(pages=("/checkout",), page_statuses={"/checkout": 200})]
    )

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_PASSED


def test_the_recheck_is_unverified_without_ui_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    fake = _patch_check(monkeypatch, [_document()])
    finding = _finding_row(db)
    finding["ui_evidence_json"] = None

    result = _recheck(repo, db, finding=finding)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "no UI-RUNTIME evidence" in result["reason"]
    assert fake.calls == []


def test_the_recheck_is_unverified_without_a_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    fake = _patch_check(monkeypatch, [_document()])
    finding = _finding_row(db)
    finding["project_key"] = ""
    finding["finding_id"] = ""

    result = _recheck(repo, db, finding=finding)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "names no project" in result["reason"]
    assert fake.calls == []


def test_the_recheck_is_unverified_when_the_page_is_not_relative(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit, evidence=_evidence(pages=("https://elsewhere.invalid/",)))
    fake = _patch_check(monkeypatch, [_document()])

    result = _recheck(repo, db)

    assert result["status"] == recheck_module.UI_RECHECK_UNVERIFIED
    assert "not a relative path" in result["reason"]
    assert fake.calls == []


# --- the wiring ------------------------------------------------------------------------------------------------------

def _ui_execution(tmp_path: Path) -> tuple[Path, str, Path, str]:
    """An approved execution whose finding is the UI-RUNTIME finding a browser run files."""
    db_path, token, repo, head = _prepare(tmp_path, [_finding(FINDING_ID, "calculator.py")])
    with connect(db_path) as conn:
        conn.execute(
            """UPDATE findings SET check_id='UI-RUNTIME', category='ui', evidence_class='E1',
                   subcategory='http_5xx', ui_evidence_json=?, execution_eligible=1
               WHERE finding_id=?""",
            (json.dumps(_evidence(), sort_keys=True), FINDING_ID),
        )
        conn.commit()
    return db_path, token, repo, head


def _attempts(db_path: Path) -> list[dict[str, Any]]:
    row = _one(
        db_path,
        "SELECT attempts_json FROM finding_repair_records WHERE finding_id=?",
        FINDING_ID,
    )
    return json.loads(row[0]) if row is not None else []


def _patch_recheck(
    monkeypatch: pytest.MonkeyPatch, results: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Patch the recheck: each call records its arguments and answers the next scripted result."""
    calls: list[dict[str, Any]] = []

    def fake(worktree: Any, finding: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append({"worktree": worktree, "finding": finding, **kwargs})
        if not results:
            raise AssertionError("the fake recheck has no scripted result left")
        return dict(results.pop(0))

    monkeypatch.setattr(recheck_module, "ui_recheck", fake)
    return calls


def test_the_repair_loop_rolls_back_a_failed_recheck_and_verifies_on_a_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo_path, _head = _ui_execution(tmp_path)
    calls = _patch_recheck(
        monkeypatch,
        [
            {
                "status": recheck_module.UI_RECHECK_STILL_FAILS,
                "reason": f"the hit `{SIGNATURE}` is still there",
                "feedback": f"The browser run still reports the hit `{SIGNATURE}`.",
                "signature": SIGNATURE,
                "selector": "",
                "kind": "http_5xx",
                "pages": PAGES,
                "flows": [],
            },
            {
                "status": recheck_module.UI_RECHECK_PASSED,
                "reason": "",
                "feedback": "",
                "signature": SIGNATURE,
                "selector": "",
                "kind": "http_5xx",
                "pages": PAGES,
                "flows": [],
            },
        ],
    )
    writer = FakeWriter([{"edit": _fix_calculator}, {"edit": _fix_calculator}])
    tests = FakeTests([_passed(), _passed(), _passed()])  # baseline, attempt 1, attempt 2

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["status"] == "COMPLETED"
    assert result["verified_finding_ids"] == [FINDING_ID]
    assert len(writer.calls) == 2
    assert "still reports the hit" in writer.calls[1]["prompt"]
    assert len(calls) == 2
    attempts = _attempts(db_path)
    assert [attempt["outcome"] for attempt in attempts] == [
        recheck_module.UI_RECHECK_STILL_FAILS,
        "VERIFIED",
    ]
    assert attempts[0]["ui_recheck"] == recheck_module.UI_RECHECK_STILL_FAILS
    assert attempts[0]["ui_recheck_detail"]["signature"] == SIGNATURE
    assert attempts[0]["ui_recheck_detail"]["pages"] == PAGES
    assert attempts[1]["ui_recheck"] == recheck_module.UI_RECHECK_PASSED


def test_the_repair_loop_never_verifies_a_fix_the_browser_run_could_not_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path, token, _repo_path, _head = _ui_execution(tmp_path)
    unverified = {
        "status": recheck_module.UI_RECHECK_UNVERIFIED,
        "reason": "the browser image is not present",
        "feedback": "The fix cannot be verified: the browser image is not present.",
        "signature": SIGNATURE,
        "selector": "",
        "kind": "http_5xx",
        "pages": PAGES,
        "flows": [],
    }
    # Enough scripted answers for every attempt the loop makes: it ends on its own, never on an exhausted fake
    # (an exhausted fake is a crash, and a crash records no attempt at all).
    _patch_recheck(monkeypatch, [dict(unverified) for _ in range(8)])
    writer = FakeWriter([{"edit": _fix_calculator} for _ in range(8)])
    tests = FakeTests([_passed() for _ in range(9)])

    result = _run(tmp_path, db_path, token, writer=writer, tests=tests)

    assert result["verified_finding_ids"] == []
    attempts = _attempts(db_path)
    outcomes = [attempt["outcome"] for attempt in attempts]
    assert len(outcomes) >= 2
    assert set(outcomes) == {recheck_module.UI_RECHECK_UNVERIFIED}
    assert "VERIFIED" not in outcomes
    assert all(attempt["ui_recheck"] == recheck_module.UI_RECHECK_UNVERIFIED for attempt in attempts)


def test_the_executor_acceptance_refuses_a_non_passed_recheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    finding = _finding_row(db)
    monkeypatch.setattr(
        recheck_module,
        "ui_recheck",
        lambda *args, **kwargs: {
            "status": recheck_module.UI_RECHECK_STILL_FAILS,
            "reason": f"the hit `{SIGNATURE}` is still there",
        },
    )

    message = executor._ui_recheck_failure(repo, finding, db)

    assert message is not None
    assert recheck_module.UI_RECHECK_STILL_FAILS in message
    assert SIGNATURE in message

    monkeypatch.setattr(
        recheck_module,
        "ui_recheck",
        lambda *args, **kwargs: {"status": recheck_module.UI_RECHECK_PASSED, "reason": ""},
    )
    assert executor._ui_recheck_failure(repo, finding, db) is None


def test_the_executor_acceptance_ignores_a_finding_no_browser_run_produced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[Any] = []
    monkeypatch.setattr(
        recheck_module, "ui_recheck", lambda *args, **kwargs: calls.append(args) or {}
    )

    message = executor._ui_recheck_failure(
        tmp_path, {"finding_id": "F-CI-1", "check_id": "TEST-CI"}, tmp_path / "db"
    )

    assert message is None
    assert calls == []


def test_the_repair_worker_rechecks_as_its_engine_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Inside an Engine job the sandbox is owned by that job, so its labels name it."""
    from agi_maestro import repair

    seen: dict[str, Any] = {}

    def fake(worktree: Any, finding: Any, **kwargs: Any) -> dict[str, Any]:
        seen.update(kwargs)
        return {"status": recheck_module.UI_RECHECK_PASSED}

    monkeypatch.setattr(recheck_module, "ui_recheck", fake)

    class _Worker:
        db_path = tmp_path / "db"
        worktree = tmp_path
        exec_id = "EXEC-1"
        _engine_job_id = repair.RepairWorker._engine_job_id
        _ui_recheck = repair.RepairWorker._ui_recheck

    monkeypatch.setattr(_Worker, "_engine_job_id", lambda self: "JOB-42")
    _Worker()._ui_recheck({"finding_id": FINDING_ID})
    assert seen["job_id"] == "JOB-42"

    monkeypatch.setattr(_Worker, "_engine_job_id", lambda self: None)
    _Worker()._ui_recheck({"finding_id": FINDING_ID})
    assert seen["job_id"] is None


def test_the_ui_recheck_statuses_are_the_four_the_adr_names() -> None:
    assert recheck_module.UI_RECHECK_STATUSES == (
        "passed",
        "UI_STILL_FAILS",
        "UI_NEW_HIT",
        "UI_UNVERIFIED",
    )


def test_the_ui_finding_is_a_ui_runtime_finding_and_never_a_tool_one() -> None:
    from agi_maestro import repair

    finding = {"finding_id": FINDING_ID, "ui_evidence_json": json.dumps(_evidence(), sort_keys=True)}

    assert repair._is_ui_runtime_finding(finding) is True
    assert repair._is_tool_finding(finding) is False
    assert repair._is_benchmark_finding(finding) is False
    assert repair._is_ui_runtime_finding({"finding_id": "F-1"}) is False


def test_the_recheck_keeps_the_worktree_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(monkeypatch, [_document()])
    (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    status_before = _git(repo, "status", "--porcelain")
    head_before = _git(repo, "rev-parse", "HEAD")

    _recheck(repo, db)

    assert _git(repo, "status", "--porcelain") == status_before
    assert _git(repo, "rev-parse", "HEAD") == head_before
    assert _git(repo, "diff", "--cached", "--name-only") == ""


def test_the_recheck_never_writes_a_raw_hit_into_the_feedback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, commit = _repo(tmp_path)
    db = _ui_db(tmp_path, repo, commit)
    _patch_check(monkeypatch, [_document(_hit())])

    result = _recheck(repo, db)

    # The feedback names the signature, the selector and the pages: never a page's text.
    assert set(result) >= {"status", "reason", "feedback", "signature", "selector", "pages", "flows"}
    assert "<html" not in result["feedback"]



def test_a_5xx_recheck_always_visits_the_failing_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Found live: the 500 of a route was seen while the browser was still on `/`; a recheck of `/` alone passed a
    real fix and a "fix" that deleted the page alike. The route itself is always visited again."""
    repo, commit = _repo(tmp_path)
    evidence = _evidence(pages=("/",), flows=())
    evidence["route"] = "/checkout"
    evidence["kind"] = "http_5xx"
    db = _ui_db(tmp_path, repo, commit, evidence=evidence)
    fake = _patch_check(monkeypatch, [_document(pages=("/", "/checkout"))])

    _recheck(repo, db)

    assert fake.calls[0]["pages"] == ["/", "/checkout"]
