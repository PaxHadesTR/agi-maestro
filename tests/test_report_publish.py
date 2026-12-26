"""ADR 0020 §6: publishing a run's report into the audited repository.

Every test here is hermetic and uses real git: a bare "remote" and a clone of it are created under ``tmp_path``, and
nothing reaches a network. The two seams the module documents are used as they are meant to be — the real runner for
the git plumbing, and a fake one for the two cases a test cannot produce with a local remote (a rejected push, and
``gh``'s answer about a repository's visibility).

What is pinned:

- the setting is off by default, and a run of a project whose setting is off is never queued;
- with it on, a run's two files appear on the branch in the remote, redacted (the owner's home directory, the data
  directory and the user name are masked, and so is a token);
- the owner's checkout is untouched: ``git status --porcelain`` is empty and ``HEAD`` is the same commit;
- an existing branch gets a new commit on top, and the index lists the runs newest first;
- a rejected push fetches and rebuilds, up to three tries;
- a push that keeps failing parks the job with the reason and an alert, and the next run's job publishes both runs;
- the three settings are validated (the mode, the relative POSIX path, the git ref name);
- the GUI's preview names the remote and the visibility, warns for a public repository, and the commit is refused
  without ``confirm_public``.
"""

from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import alerts, cli, cli_exit, gui_decisions, project_settings, redaction, report_publish
from agi_maestro.db import connect, initialize
from agi_maestro.engine import jobs, kinds
from agi_maestro.engine import report_publish as report_publish_kind

RUN_A = "20261216T100000Z-aaaa1111"
RUN_B = "20261216T110000Z-bbbb2222"
PLANTED_TOKEN = "agm_engine_" + "A" * 43


# --- the environment -------------------------------------------------------------------------------------------------

def _git(*args: str, cwd: Path | None = None) -> str:
    """One real git command, and its standard output; a failure fails the test with git's own message."""
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd is not None else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, f"git {' '.join(args)} failed: {result.stderr or result.stdout}"
    return result.stdout


def _remote_file(remote: Path, branch: str, path: str) -> str:
    """One file as the remote's branch holds it."""
    return _git("-C", str(remote), "show", f"{branch}:{path}")


def _remote_paths(remote: Path, branch: str) -> list[str]:
    """Every path the remote's branch holds."""
    return [line for line in _git("-C", str(remote), "ls-tree", "-r", "--name-only", branch).splitlines() if line]


def _remote_commits(remote: Path, branch: str) -> list[str]:
    """The branch's commits, newest first."""
    return [line for line in _git("-C", str(remote), "rev-list", branch).splitlines() if line]


def _seed_run(
    db: Path,
    run_id: str,
    *,
    finished: datetime,
    status: str = "READY_FOR_REVIEW",
    project: str = "alpha",
) -> None:
    """One finished run of a project, with the moment it finished."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, started_at, finished_at)
               VALUES(?, ?, ?, ?, ?)""",
            (
                run_id,
                project,
                status,
                finished.strftime("%Y-%m-%d %H:%M:%S"),
                finished.strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
        conn.commit()


def _write_report(home: Path, run_id: str, *, text: str, findings: list[dict[str, Any]]) -> Path:
    directory = home / "reports" / run_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "review-report.md").write_text(text, encoding="utf-8")
    (directory / "findings.json").write_text(json.dumps(findings, ensure_ascii=False), encoding="utf-8")
    return directory


@pytest.fixture()
def env(tmp_path: Path) -> dict[str, Any]:
    """A bare remote, a clone of it with one commit, a migrated database and one project pointing at the clone."""
    remote = tmp_path / "remote.git"
    remote.mkdir()
    _git("init", "--bare", str(remote))
    _git("-C", str(remote), "symbolic-ref", "HEAD", "refs/heads/main")
    clone = tmp_path / "clone"
    _git("clone", str(remote), str(clone))
    _git("-C", str(clone), "config", "user.name", "Test Owner")
    _git("-C", str(clone), "config", "user.email", "owner@example.invalid")
    (clone / "app.py").write_text("print('hello')\n", encoding="utf-8")
    _git("-C", str(clone), "add", "app.py")
    _git("-C", str(clone), "commit", "-m", "the first commit")
    _git("-C", str(clone), "push", "origin", "HEAD:refs/heads/main")

    home = tmp_path / "home"
    db = home / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('alpha', 'Alpha Repo', ?, 'p-1')""",
            (str(clone),),
        )
        conn.commit()
    return {"root": tmp_path, "remote": remote, "clone": clone, "home": home, "db": db}


def _enable(env: dict[str, Any], **changes: Any) -> None:
    """Turn the project's publication on, with the defaults or the values a test names."""
    with connect(env["db"]) as conn:
        project_settings.set_settings(conn, "alpha", report_publish="on", **changes)
        conn.commit()


def _context(env: dict[str, Any], job: dict[str, Any]) -> kinds.JobContext:
    """The job context the Engine's child builds, without a child: the handler runs in this process."""
    return kinds.JobContext(
        job=dict(job),
        db_path=Path(env["db"]),
        app_home=Path(env["home"]),
        set_step=lambda step: None,
        is_cancel_requested=lambda: False,
        sleep=lambda seconds: None,
    )


def _run_job(env: dict[str, Any], job_id: str) -> kinds.HandlerResult:
    """Run the ``report_publish`` handler for one queued job, and write its outcome as the child does."""
    job = jobs.get_job(env["db"], job_id)
    assert job is not None
    handler = kinds.get(report_publish_kind.REPORT_PUBLISH_KIND)
    assert handler is not None
    result = handler.run(_context(env, job))
    if result.outcome == kinds.OUTCOME_SUCCEEDED:
        jobs.complete(env["db"], job_id, result.result)
    elif result.outcome == kinds.OUTCOME_FAILED:
        jobs.fail(env["db"], job_id, result.error or "", retry=result.retry)
    elif result.outcome == kinds.OUTCOME_NEEDS_ATTENTION:
        jobs.needs_attention(env["db"], job_id, result.reason or "", result.command)
    elif result.outcome == kinds.OUTCOME_WAITING:
        jobs.wait(env["db"], job_id, result.not_before, result.reason)
    return result


def _publication(env: dict[str, Any], run_id: str) -> dict[str, Any] | None:
    return report_publish.publication_of(env["db"], run_id)


class _FakeRunner:
    """A runner that answers the two calls ``gh`` and ``git`` make for a repository's facts, and nothing else."""

    def __init__(self, *, remote: str, visibility: str | None) -> None:
        self.remote = remote
        self.visibility = visibility
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], cwd: Path, *, input_text: str | None = None) -> subprocess.CompletedProcess:
        self.calls.append(list(cmd))
        if cmd[:3] == ["git", "-C", str(cwd)] and cmd[3:] == ["remote", "get-url", "origin"]:
            return subprocess.CompletedProcess(cmd, 0, self.remote + "\n", "")
        if cmd[:2] == ["gh", "repo"]:
            if self.visibility is None:
                return subprocess.CompletedProcess(cmd, 1, "", "gh: not logged in")
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"visibility": self.visibility}), "")
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected call")


class _PushRunner:
    """The real runner, with the first ``rejections`` pushes refused as a remote that moved would refuse them."""

    def __init__(self, *, rejections: int) -> None:
        self.rejections = rejections
        self.pushes = 0
        self.reads = 0
        self.pushed: list[str] = []

    def __call__(self, cmd: list[str], cwd: Path, *, input_text: str | None = None) -> subprocess.CompletedProcess:
        if "ls-remote" in cmd:
            self.reads += 1
        if "push" in cmd:
            self.pushes += 1
            self.pushed.append(cmd[-1].split(":", 1)[0])
            if self.rejections > 0:
                self.rejections -= 1
                return subprocess.CompletedProcess(
                    cmd, 1, "", "! [rejected]        agi-maestro-reports -> agi-maestro-reports (fetch first)"
                )
        return report_publish._default_runner(cmd, cwd, input_text=input_text)


# --- 1. off by default ------------------------------------------------------------------------------------------------

def test_the_setting_is_off_by_default_and_nothing_is_queued(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        settings = project_settings.get_settings(conn, "alpha")

    assert settings["report_publish"] == "off"
    assert settings["report_publish_path"] == "reports/agi-maestro"
    assert settings["report_publish_branch"] == "agi-maestro-reports"

    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])

    assert report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A) is None
    assert _publication(env, RUN_A) is None
    assert jobs.list_jobs(env["db"], kind="report_publish") == []


def test_turning_it_on_queues_the_run_and_one_job(env: dict[str, Any]) -> None:
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))

    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    again = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)

    assert job is not None and again is not None
    # The dedupe key is the project: two runs that finish together are published by one job.
    assert again["job_id"] == job["job_id"]
    assert again["deduplicated"] is True
    assert _publication(env, RUN_A)["status"] == report_publish.PENDING
    assert len(jobs.list_jobs(env["db"], kind="report_publish")) == 1


# --- 2. the files on the branch, redacted -----------------------------------------------------------------------------

def test_a_run_publishes_its_two_files_redacted(env: dict[str, Any]) -> None:
    """The two files land on the branch with the machine's own paths, the repository's path and the token masked."""
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    home = env["home"]
    clone = env["clone"]
    owner_home = Path.home()
    # The audited repository is outside the home and the data directory, so only the repository's own masking can
    # keep it out of the published file.
    assert not str(clone).lower().startswith(str(home).lower())
    windows_path = "C:\\Users\\alice\\repo\\a.py"
    windows_escaped = "C:\\\\Users\\\\alice\\\\repo\\\\a.py"
    posix_path = "/opt/internal/acme/app"
    _write_report(
        home,
        RUN_A,
        text=(
            "# Report\n"
            f"The report lives in {home} and the data in {home / 'database'}.\n"
            f"The owner's home is {owner_home}.\n"
            f"The owner is {os.environ.get('USERNAME') or os.environ.get('USER') or 'nobody'}.\n"
            f"The audited repository is {clone} and its file {clone / 'app.py'}.\n"
            f"A Windows path: {windows_path}\n"
            f"A JSON-escaped Windows path: {windows_escaped}\n"
            f"A POSIX machine path: {posix_path}\n"
            f"A token leaked: {PLANTED_TOKEN}\n"
            "X-Auth-Token: mysecretvalue\n"
            "Cookie: session=abcdef\n"
        ),
        findings=[
            {"finding_id": "F-1", "file_path": "app.py", "evidence": f"see {home / 'reports'}"},
            {"finding_id": "F-2", "file_path": str(clone / "app.py"), "evidence": posix_path},
            {windows_path: {"count": 1}},
        ],
    )
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None

    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result.reason
    assert result.result["count"] == 1
    branch = "agi-maestro-reports"
    paths = _remote_paths(env["remote"], branch)
    assert f"reports/agi-maestro/{RUN_A}/review-report.md" in paths
    assert f"reports/agi-maestro/{RUN_A}/findings.json" in paths
    assert "reports/agi-maestro/README.md" in paths

    report = _remote_file(env["remote"], branch, f"reports/agi-maestro/{RUN_A}/review-report.md")
    assert str(home) not in report
    assert str(owner_home) not in report
    assert str(clone) not in report
    assert "<REPO>" in report
    assert "<DATA_DIR>" in report or "<HOME>" in report
    assert windows_path not in report
    assert windows_escaped not in report
    assert posix_path not in report
    assert "<PATH>" in report
    assert PLANTED_TOKEN not in report
    assert "mysecretvalue" not in report
    assert "session=abcdef" not in report
    assert "<REDACTED>" in report
    user = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    if len(user) >= redaction.MIN_USER_NAME_CHARS:
        assert user not in report
        assert "<USER>" in report

    findings_text = _remote_file(env["remote"], branch, f"reports/agi-maestro/{RUN_A}/findings.json")
    findings = json.loads(findings_text)
    assert findings[0]["finding_id"] == "F-1"
    assert str(home) not in findings_text
    assert str(clone) not in findings_text
    assert posix_path not in findings_text
    # A dict key is redacted exactly as a value is: a table keyed by a file path names no machine.
    assert windows_path not in findings_text
    assert "<PATH>" in findings_text

    publication = _publication(env, RUN_A)
    assert publication["status"] == report_publish.PUBLISHED
    assert publication["commit_sha"] == result.result["published"][0]["commit_sha"]
    assert publication["branch"] == branch


def test_the_owners_checkout_is_untouched(env: dict[str, Any]) -> None:
    """A dirty tree, a staged change, a stash entry and a local branch all survive a publication byte for byte."""
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    clone = env["clone"]
    # A stash entry of the owner's own, then a dirty tree, a staged change, an untracked file and a local branch.
    (clone / "app.py").write_text("print('stashed')\n", encoding="utf-8")
    _git("-C", str(clone), "stash", "push", "-m", "a stash entry")
    (clone / "app.py").write_text("print('dirty')\n", encoding="utf-8")
    (clone / "staged.py").write_text("print('staged')\n", encoding="utf-8")
    _git("-C", str(clone), "add", "staged.py")
    (clone / "untracked.py").write_text("print('untracked')\n", encoding="utf-8")
    _git("-C", str(clone), "branch", "feature/local")

    def _snapshot() -> dict[str, Any]:
        return {
            "status": _git("-C", str(clone), "status", "--porcelain"),
            "head": _git("-C", str(clone), "rev-parse", "HEAD"),
            "branch": _git("-C", str(clone), "rev-parse", "--abbrev-ref", "HEAD"),
            "index": _git("-C", str(clone), "ls-files", "--stage"),
            "stash": _git("-C", str(clone), "stash", "list"),
            "branches": _git("-C", str(clone), "branch", "--list", "--format=%(refname)"),
            "files": sorted(path.name for path in clone.iterdir() if path.name != ".git"),
            "app": (clone / "app.py").read_text(encoding="utf-8"),
            "staged": (clone / "staged.py").read_text(encoding="utf-8"),
            "untracked": (clone / "untracked.py").read_text(encoding="utf-8"),
        }

    before = _snapshot()
    assert before["stash"].strip(), "the fixture must leave a stash entry"
    assert before["status"].strip(), "the fixture must leave a dirty working tree"

    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None
    assert _run_job(env, str(job["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED

    assert _snapshot() == before
    assert before["branch"].strip() == "main"
    # The reports branch is not checked out here, and the working tree still holds only the owner's own files.
    assert before["files"] == ["app.py", "staged.py", "untracked.py"]


def test_publishing_onto_the_checked_out_branch_leaves_the_checkout_untouched(env: dict[str, Any]) -> None:
    """The owner may point the reports at ``main``: the commit is built with plumbing, so nothing is checked out."""
    _enable(env, report_publish_branch="main")
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    clone = env["clone"]
    (clone / "app.py").write_text("print('dirty')\n", encoding="utf-8")
    head_before = _git("-C", str(clone), "rev-parse", "HEAD")
    status_before = _git("-C", str(clone), "status", "--porcelain")

    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None
    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result.reason
    assert _git("-C", str(clone), "rev-parse", "HEAD") == head_before
    assert _git("-C", str(clone), "status", "--porcelain") == status_before
    assert (clone / "app.py").read_text(encoding="utf-8") == "print('dirty')\n"
    # The report is on the remote's main, beside the code it describes, and the code is the committed one.
    assert _remote_file(env["remote"], "main", f"reports/agi-maestro/{RUN_A}/review-report.md") == "# Report\n"
    assert _remote_file(env["remote"], "main", "app.py") == "print('hello')\n"


def test_the_commit_author_is_the_repositorys_configured_user(env: dict[str, Any]) -> None:
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None
    assert _run_job(env, str(job["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED

    log = _git("-C", str(env["remote"]), "log", "-1", "--format=%an <%ae>%n%s", "agi-maestro-reports")

    assert "Test Owner <owner@example.invalid>" in log
    assert f"Publish the AGI Maestro report of {RUN_A}" in log


# --- 3. an existing branch --------------------------------------------------------------------------------------------

def test_an_existing_branch_gets_a_new_commit_on_top(env: dict[str, Any]) -> None:
    _enable(env)
    # One project has at most one run waiting for review (the active-run index), so the older one is COMPLETED.
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), status="COMPLETED")
    _seed_run(env["db"], RUN_B, finished=datetime(2026, 12, 16, 11, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report A\n", findings=[])
    _write_report(env["home"], RUN_B, text="# Report B\n", findings=[])

    first = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert first is not None
    assert _run_job(env, str(first["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED
    first_commit = _publication(env, RUN_A)["commit_sha"]

    second = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_B)
    assert second is not None
    assert _run_job(env, str(second["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED
    second_commit = _publication(env, RUN_B)["commit_sha"]

    commits = _remote_commits(env["remote"], "agi-maestro-reports")
    assert commits == [second_commit, first_commit]
    assert _git("-C", str(env["remote"]), "rev-parse", f"{second_commit}^") == first_commit + "\n"
    # The first run's files are still there: the second commit is built on top of the branch, not from nothing.
    assert _remote_file(env["remote"], "agi-maestro-reports", f"reports/agi-maestro/{RUN_A}/review-report.md") == (
        "# Report A\n"
    )
    readme = _remote_file(env["remote"], "agi-maestro-reports", "reports/agi-maestro/README.md")
    assert readme.index(RUN_B) < readme.index(RUN_A)


def test_a_run_is_published_once(env: dict[str, Any]) -> None:
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None
    assert _run_job(env, str(job["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED
    commits = _remote_commits(env["remote"], "agi-maestro-reports")

    # A second job finds nothing to publish: the row is `published`, so the run is skipped.
    second = jobs.enqueue(env["db"], "report_publish", project_key="alpha", payload={"project_key": "alpha"})
    result = _run_job(env, str(second["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["count"] == 0
    assert _remote_commits(env["remote"], "agi-maestro-reports") == commits


# --- 4. a rejected push -----------------------------------------------------------------------------------------------

def test_a_rejected_push_fetches_and_rebuilds(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    runner = _PushRunner(rejections=1)
    monkeypatch.setattr(report_publish, "RUN", runner)
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None

    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result.reason
    assert runner.pushes == 2
    # The retry reads the remote again and rebuilds the commit. The remote did not move here, so the rebuilt commit
    # can be byte-identical to the first one (same parent, tree and second): what matters is the second read.
    assert runner.reads >= 2
    assert _publication(env, RUN_A)["status"] == report_publish.PUBLISHED
    assert _publication(env, RUN_A)["commit_sha"] == runner.pushed[1]
    assert f"reports/agi-maestro/{RUN_A}/review-report.md" in _remote_paths(env["remote"], "agi-maestro-reports")


def test_three_rejections_park_the_job(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    runner = _PushRunner(rejections=report_publish.MAX_PUSH_ATTEMPTS)
    monkeypatch.setattr(report_publish, "RUN", runner)
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None

    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "rejected" in (result.reason or "")
    assert runner.pushes == report_publish.MAX_PUSH_ATTEMPTS
    assert _publication(env, RUN_A)["status"] == report_publish.PARKED


# --- 5. a failure parks, and the next run publishes both --------------------------------------------------------------

def test_a_failed_push_parks_and_the_next_run_publishes_both(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _enable(env)
    # One project has at most one run waiting for review (the active-run index), so the older one is COMPLETED.
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), status="COMPLETED")
    _seed_run(env["db"], RUN_B, finished=datetime(2026, 12, 16, 11, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report A\n", findings=[])
    _write_report(env["home"], RUN_B, text="# Report B\n", findings=[])
    failing = _PushRunner(rejections=99)
    monkeypatch.setattr(report_publish, "RUN", failing)
    first = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert first is not None

    parked = _run_job(env, str(first["job_id"]))

    assert parked.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert parked.command == f"agimaestro jobs resume {first['job_id']}"
    assert _publication(env, RUN_A)["status"] == report_publish.PARKED
    assert _publication(env, RUN_A)["job_id"] == first["job_id"]
    assert _publication(env, RUN_A)["error"]
    # A parked publication is an alert whose remedy is the job (ADR 0020 §6).
    document = alerts.collect(env["db"], env["home"], {}, autostart={"installed": True, "enabled": True})
    published_alerts = [one for one in document["alerts"] if one["code"] == "report_publish_failed"]
    assert len(published_alerts) == 1
    assert published_alerts[0]["subject"]["id"] == RUN_A
    assert published_alerts[0]["remedy"]["operation"]["family"] == gui_decisions.FAMILY_JOBS_RESUME
    assert published_alerts[0]["remedy"]["operation"]["payload"] == {"job_id": first["job_id"]}

    # The next run's job publishes every unpublished run of the project, the parked one included. The parked job
    # keeps the project's dedupe key, so the next run's finalize requeues it instead of queueing a second one.
    monkeypatch.setattr(report_publish, "RUN", report_publish._default_runner)
    second = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_B)
    assert second is not None
    assert second["job_id"] == first["job_id"]
    assert second["state"] == jobs.QUEUED
    result = _run_job(env, str(second["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result.reason
    assert result.result["count"] == 2
    assert _publication(env, RUN_A)["status"] == report_publish.PUBLISHED
    assert _publication(env, RUN_B)["status"] == report_publish.PUBLISHED
    paths = _remote_paths(env["remote"], "agi-maestro-reports")
    assert f"reports/agi-maestro/{RUN_A}/review-report.md" in paths
    assert f"reports/agi-maestro/{RUN_B}/review-report.md" in paths


def test_a_missing_report_refuses_the_publication(env: dict[str, Any]) -> None:
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None

    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "cannot be read" in (result.reason or "")
    assert _publication(env, RUN_A)["status"] == report_publish.PARKED
    # Nothing was pushed: the branch does not exist on the remote.
    assert _git("-C", str(env["remote"]), "branch", "--list", "agi-maestro-reports").strip() == ""


def test_a_redaction_that_raises_refuses_the_publication(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A scrubber that raises parks the job with the reason and pushes nothing, for either file."""
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[{"finding_id": "F-1"}])

    def _boom(*args: Any, **kwargs: Any) -> str:
        raise RuntimeError("the scrubber failed")

    monkeypatch.setattr(redaction, "redact_for_publish_obj", _boom)

    with pytest.raises(report_publish.ReportPublishError) as excinfo:
        report_publish.collect_documents(env["db"], env["home"], RUN_A, project_key="alpha")

    assert "redaction" in str(excinfo.value)

    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None
    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "redaction" in (result.reason or "")
    assert _publication(env, RUN_A)["status"] == report_publish.PARKED
    # Nothing was pushed: the branch does not exist on the remote.
    assert _git("-C", str(env["remote"]), "branch", "--list", "agi-maestro-reports").strip() == ""


# --- 6. the settings --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"report_publish": "yes"}, "report_publish must be one of"),
        ({"report_publish_path": "../outside"}, "relative POSIX path"),
        ({"report_publish_path": "/absolute"}, "relative POSIX path"),
        ({"report_publish_path": "a//b"}, "relative POSIX path"),
        ({"report_publish_path": "a\\b"}, "relative POSIX path"),
        ({"report_publish_path": "C:/reports"}, "relative POSIX path"),
        ({"report_publish_path": ""}, "relative POSIX path"),
        # A `.git` segment is what git's own `fsck` refuses (`hasDotgit`), so it is refused at the preview.
        ({"report_publish_path": ".git/reports"}, "relative POSIX path"),
        ({"report_publish_path": "reports/.git"}, "relative POSIX path"),
        ({"report_publish_path": "reports/.GIT/x"}, "relative POSIX path"),
        ({"report_publish_path": "reports\x7f/x"}, "relative POSIX path"),
        ({"report_publish_branch": "a..b"}, "valid git branch name"),
        ({"report_publish_branch": "-leading"}, "valid git branch name"),
        ({"report_publish_branch": "with space"}, "valid git branch name"),
        ({"report_publish_branch": "ends.lock"}, "valid git branch name"),
        # git refuses a `.lock` component anywhere, not only at the end of the name.
        ({"report_publish_branch": "foo.lock/bar"}, "valid git branch name"),
        ({"report_publish_branch": "a~b"}, "valid git branch name"),
        ({"report_publish_branch": "a^b"}, "valid git branch name"),
        ({"report_publish_branch": "a?b"}, "valid git branch name"),
        ({"report_publish_branch": "a*b"}, "valid git branch name"),
        ({"report_publish_branch": "a[b"}, "valid git branch name"),
        ({"report_publish_branch": "a@{b"}, "valid git branch name"),
        ({"report_publish_branch": "a:b"}, "valid git branch name"),
        ({"report_publish_branch": ""}, "valid git branch name"),
    ],
)
def test_a_report_setting_the_terminal_refuses_is_refused(
    env: dict[str, Any], changes: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValueError) as excinfo:
        project_settings.validate_changes(changes)

    assert message in str(excinfo.value)


def test_the_three_settings_are_stored_and_read_back(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        project_settings.set_settings(
            conn,
            "alpha",
            report_publish="on",
            report_publish_path="Reports/audit",
            report_publish_branch="reports/audit",
        )
        conn.commit()
        settings = project_settings.get_settings(conn, "alpha")

    assert settings["report_publish"] == "on"
    assert settings["report_publish_path"] == "Reports/audit"
    assert settings["report_publish_branch"] == "reports/audit"


def test_a_stored_value_that_is_no_longer_valid_reads_as_the_default(env: dict[str, Any]) -> None:
    with connect(env["db"]) as conn:
        # The mode is held by the column's own CHECK; the path and the branch are held by the reader.
        with pytest.raises(Exception):
            conn.execute("UPDATE projects SET report_publish='maybe' WHERE project_key='alpha'")
        conn.rollback()
        conn.execute(
            "UPDATE projects SET report_publish_path='../x', report_publish_branch='a..b' WHERE project_key='alpha'"
        )
        conn.commit()
        settings = project_settings.get_settings(conn, "alpha")

    assert settings["report_publish"] == "off"
    assert settings["report_publish_path"] == project_settings.REPORT_PUBLISH_DEFAULT_PATH
    assert settings["report_publish_branch"] == project_settings.REPORT_PUBLISH_DEFAULT_BRANCH


# --- 7. the GUI's preview and its second confirmation -----------------------------------------------------------------

def _preview(env: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    return gui_decisions.preview(env["db"], "project.settings", payload)


def test_the_preview_names_the_remote_and_the_visibility(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _FakeRunner(remote="git@github.com:acme/app.git", visibility="private")
    monkeypatch.setattr(report_publish, "RUN", runner)

    body = _preview(env, {"project_key": "alpha", "changes": {"report_publish": "on"}})

    assert body["critical"] is True
    assert body["warnings"] == []
    items = {item["id"]: item for item in body["items"]}
    assert items["remote"]["detail"] == "git@github.com:acme/app.git"
    assert items["visibility"]["detail"] == "private"
    assert "confirm_public" not in items
    assert any(call[:2] == ["gh", "repo"] for call in runner.calls)


def test_a_public_repository_warns_and_asks_for_the_second_confirmation(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _FakeRunner(remote="https://github.com/acme/app.git", visibility="public")
    monkeypatch.setattr(report_publish, "RUN", runner)

    body = _preview(env, {"project_key": "alpha", "changes": {"report_publish": "on"}})

    assert body["warnings"], body
    assert "public" in body["warnings"][0]
    items = {item["id"]: item for item in body["items"]}
    assert items["visibility"]["detail"] == "public"
    assert items["confirm_public"]["kind"] == "confirmation"


def test_an_unreadable_visibility_is_treated_as_public(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _FakeRunner(remote="https://github.com/acme/app.git", visibility=None)
    monkeypatch.setattr(report_publish, "RUN", runner)

    body = _preview(env, {"project_key": "alpha", "changes": {"report_publish": "on"}})

    assert body["warnings"]
    assert "could not be read" in body["warnings"][0]
    assert any(item["id"] == "confirm_public" for item in body["items"])


def test_the_commit_is_refused_without_confirm_public(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _FakeRunner(remote="https://github.com/acme/app.git", visibility="public")
    monkeypatch.setattr(report_publish, "RUN", runner)
    payload = {"project_key": "alpha", "changes": {"report_publish": "on"}}

    with pytest.raises(gui_decisions.DecisionError) as excinfo:
        gui_decisions.commit(env["db"], "project.settings", payload, actor="tester")

    assert "confirm_public" in str(excinfo.value)
    with connect(env["db"]) as conn:
        assert project_settings.get_settings(conn, "alpha")["report_publish"] == "off"


def test_the_commit_with_confirm_public_turns_it_on(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _FakeRunner(remote="https://github.com/acme/app.git", visibility="public")
    monkeypatch.setattr(report_publish, "RUN", runner)
    payload = {"project_key": "alpha", "changes": {"report_publish": "on"}, "confirm_public": True}

    result = gui_decisions.commit(env["db"], "project.settings", payload, actor="tester")

    assert result["report_publish"] == "on"
    assert result["decided_by"] == "tester"


def test_a_private_repository_needs_no_second_confirmation(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = _FakeRunner(remote="git@github.com:acme/app.git", visibility="private")
    monkeypatch.setattr(report_publish, "RUN", runner)

    result = gui_decisions.commit(
        env["db"], "project.settings", {"project_key": "alpha", "changes": {"report_publish": "on"}}, actor="tester"
    )

    assert result["report_publish"] == "on"


def test_a_change_that_does_not_publish_asks_nothing(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _FakeRunner(remote="https://github.com/acme/app.git", visibility="public")
    monkeypatch.setattr(report_publish, "RUN", runner)

    body = _preview(env, {"project_key": "alpha", "changes": {"approval_mode": "strict"}})

    assert body["warnings"] == []
    assert all(item["id"] != "confirm_public" for item in body["items"])
    assert runner.calls == []


def test_confirm_public_must_be_a_boolean(env: dict[str, Any]) -> None:
    with pytest.raises(gui_decisions.DecisionError) as excinfo:
        _preview(env, {"project_key": "alpha", "changes": {"report_publish": "on"}, "confirm_public": "yes"})

    assert "confirm_public must be true or false" in str(excinfo.value)


# --- 8. the repository's facts ----------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("remote", "slug"),
    [
        ("git@github.com:acme/app.git", "acme/app"),
        ("https://github.com/acme/app.git", "acme/app"),
        ("https://github.com/acme/app", "acme/app"),
        ("ssh://git@github.com/acme/app.git", "acme/app"),
        ("", ""),
        ("not a remote", ""),
    ],
)
def test_a_remote_names_its_repository(remote: str, slug: str) -> None:
    assert report_publish.repository_slug(remote) == slug


def test_the_visibility_is_read_with_gh(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    runner = _FakeRunner(remote="git@github.com:acme/app.git", visibility="private")
    monkeypatch.setattr(report_publish, "RUN", runner)

    facts = report_publish.repository_facts(env["clone"])

    assert facts == {
        "remote": "git@github.com:acme/app.git",
        "repository": "acme/app",
        "visibility": "private",
    }
    assert ["gh", "repo", "view", "acme/app", "--json", "visibility"] in runner.calls


def test_a_repository_without_a_remote_is_unknown(env: dict[str, Any]) -> None:
    _git("-C", str(env["clone"]), "remote", "remove", "origin")

    facts = report_publish.repository_facts(env["clone"])

    assert facts["remote"] == ""
    assert facts["visibility"] == "unknown"
    assert report_publish.requires_public_confirmation(facts["visibility"]) is True


# --- 9. the machine's own programs ------------------------------------------------------------------------------------

def test_a_missing_gh_is_an_unknown_visibility(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A machine without ``gh`` on ``PATH`` is ``unknown``, which the caller treats as public (ADR 0020 §6)."""

    def _missing(cmd: list[str], cwd: Path, *, input_text: str | None = None) -> subprocess.CompletedProcess:
        raise FileNotFoundError(2, "No such file or directory", cmd[0])

    monkeypatch.setattr(report_publish, "RUN", _missing)

    assert report_publish.remote_url(env["clone"]) == ""
    assert report_publish.repository_visibility(env["clone"]) == "unknown"
    facts = report_publish.repository_facts(env["clone"])
    assert facts["visibility"] == "unknown"
    assert report_publish.requires_public_confirmation(facts["visibility"]) is True


def test_a_gh_that_times_out_is_an_unknown_visibility(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A ``gh`` that hangs past its bound is ``unknown`` too, not an unhandled ``TimeoutExpired``."""

    def _timeout(cmd: list[str], cwd: Path, *, input_text: str | None = None) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(cmd, report_publish.GH_TIMEOUT_SECONDS)

    monkeypatch.setattr(report_publish, "RUN", _timeout)

    assert report_publish.remote_url(env["clone"]) == ""
    assert report_publish.repository_visibility(env["clone"]) == "unknown"


def test_gh_gets_its_own_timeout_and_git_the_longer_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """``GH_TIMEOUT_SECONDS`` bounds the ``gh`` call; git keeps the longer bound."""
    seen: list[int] = []

    def _run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        seen.append(int(kwargs["timeout"]))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(report_publish.subprocess, "run", _run)

    report_publish._default_runner(["gh", "repo", "view", "acme/app"], Path("."))
    report_publish._default_runner(["git", "-C", ".", "status"], Path("."))

    assert seen == [report_publish.GH_TIMEOUT_SECONDS, report_publish.GIT_TIMEOUT_SECONDS]
    assert report_publish.GH_TIMEOUT_SECONDS < report_publish.GIT_TIMEOUT_SECONDS


# --- 10. the branch the reports live on -------------------------------------------------------------------------------

def test_a_branch_that_only_exists_as_a_longer_name_is_a_first_publication(env: dict[str, Any]) -> None:
    """``refs/heads/team/reports`` is not ``refs/heads/reports``: the first publication is an orphan commit."""
    _enable(env, report_publish_branch="reports")
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    # The remote has a branch whose name ends in the reports branch, and no `reports` branch of its own.
    _git("-C", str(env["clone"]), "push", "origin", "HEAD:refs/heads/team/reports")
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None

    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result.reason
    assert _git("-C", str(env["remote"]), "rev-list", "--count", "reports").strip() == "1"
    assert f"reports/agi-maestro/{RUN_A}/review-report.md" in _remote_paths(env["remote"], "reports")
    # `team/reports` is untouched: the publication did not build on somebody else's branch.
    assert _git("-C", str(env["remote"]), "rev-list", "--count", "team/reports").strip() == "1"


def test_the_fetch_writes_no_fetch_head(env: dict[str, Any]) -> None:
    """The owner's own fetch or merge in progress is not disturbed: the publication writes no ``FETCH_HEAD``."""
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), status="COMPLETED")
    _seed_run(env["db"], RUN_B, finished=datetime(2026, 12, 16, 11, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report A\n", findings=[])
    _write_report(env["home"], RUN_B, text="# Report B\n", findings=[])
    fetch_head = env["clone"] / ".git" / "FETCH_HEAD"
    assert not fetch_head.exists()

    first = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert first is not None
    assert _run_job(env, str(first["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED
    assert not fetch_head.exists()

    # The second publication reads the branch that now exists, so the fetch path runs too.
    second = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_B)
    assert second is not None
    assert _run_job(env, str(second["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED
    assert not fetch_head.exists()


def test_a_repository_without_a_git_user_names_what_is_missing(env: dict[str, Any]) -> None:
    """``git config`` exits 1 for a key nobody set: the refusal names the keys, not git's own "no output"."""
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    # An empty value reads as unset, and unlike `--unset` it cannot fall back to the machine's global config.
    _git("-C", str(env["clone"]), "config", "user.name", "")
    _git("-C", str(env["clone"]), "config", "user.email", "")
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None

    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert "user.name" in (result.reason or "")
    assert "user.email" in (result.reason or "")
    assert "no output" not in (result.reason or "")
    assert "git config user.name" in (result.reason or "")
    assert "git config user.email" in (result.reason or "")
    assert "resume the job" in (result.reason or "")
    assert _publication(env, RUN_A)["status"] == report_publish.PARKED


# --- 11. the setting as it is when the job runs -----------------------------------------------------------------------

def test_turning_it_on_after_an_off_era_run_does_not_publish_it(env: dict[str, Any]) -> None:
    """A run that finished while the setting was off is never queued, and a later job does not pick it up."""
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), status="COMPLETED")
    _write_report(env["home"], RUN_A, text="# Report A\n", findings=[])
    assert report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A) is None

    _enable(env)
    _seed_run(env["db"], RUN_B, finished=datetime(2026, 12, 16, 11, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_B, text="# Report B\n", findings=[])
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_B)
    assert job is not None

    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result.reason
    assert result.result["count"] == 1
    assert _publication(env, RUN_A) is None
    paths = _remote_paths(env["remote"], "agi-maestro-reports")
    assert f"reports/agi-maestro/{RUN_A}/review-report.md" not in paths
    assert f"reports/agi-maestro/{RUN_B}/review-report.md" in paths


def test_turning_the_setting_off_stops_a_parked_run_from_being_published(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run that parked while the setting was on is not published after the owner turned it off."""
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    monkeypatch.setattr(report_publish, "RUN", _PushRunner(rejections=99))
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None
    assert _run_job(env, str(job["job_id"])).outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert _publication(env, RUN_A)["status"] == report_publish.PARKED

    # The owner turns it off, and the parked job is resumed.
    monkeypatch.setattr(report_publish, "RUN", report_publish._default_runner)
    with connect(env["db"]) as conn:
        project_settings.set_settings(conn, "alpha", report_publish="off")
        conn.commit()
    jobs.requeue(env["db"], str(job["job_id"]))
    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result.reason
    assert result.result["count"] == 0
    assert "report_publish" in (result.result.get("skipped") or "")
    # Nothing is marked: the row is still the park it was, and nothing was pushed.
    assert _publication(env, RUN_A)["status"] == report_publish.PARKED
    assert _git("-C", str(env["remote"]), "branch", "--list", "agi-maestro-reports").strip() == ""


def test_a_run_of_another_project_is_refused(env: dict[str, Any]) -> None:
    """One project's report is never published into another project's repository."""
    _enable(env)
    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _write_report(env["home"], RUN_A, text="# Report\n", findings=[])
    # `projects.repo_path` is unique, so the second project names a directory of its own.
    beta_repo = env["root"] / "beta-repo"
    beta_repo.mkdir()
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('beta', 'Beta Repo', ?, 'p-2')""",
            (str(beta_repo),),
        )
        project_settings.set_settings(conn, "beta", report_publish="on")
        conn.commit()

    with pytest.raises(report_publish.ReportPublishError) as excinfo:
        report_publish.publish_run(env["db"], env["home"], "beta", RUN_A)

    assert "belongs to project 'alpha'" in str(excinfo.value)
    with pytest.raises(report_publish.ReportPublishError):
        report_publish.collect_documents(env["db"], env["home"], RUN_A, project_key="beta")
    with pytest.raises(report_publish.ReportPublishError):
        report_publish.enqueue_after_finalize(env["db"], "beta", RUN_A)
    assert _publication(env, RUN_A) is None
    assert _git("-C", str(env["remote"]), "branch", "--list", "agi-maestro-reports").strip() == ""


def test_two_projects_stay_isolated(env: dict[str, Any]) -> None:
    """Each project publishes into its own repository, and one project's job publishes only its own runs."""
    _enable(env)
    remote_b = env["root"] / "remote-b.git"
    remote_b.mkdir()
    _git("init", "--bare", str(remote_b))
    _git("-C", str(remote_b), "symbolic-ref", "HEAD", "refs/heads/main")
    clone_b = env["root"] / "clone-b"
    _git("clone", str(remote_b), str(clone_b))
    _git("-C", str(clone_b), "config", "user.name", "Test Owner")
    _git("-C", str(clone_b), "config", "user.email", "owner@example.invalid")
    (clone_b / "app.py").write_text("print('beta')\n", encoding="utf-8")
    _git("-C", str(clone_b), "add", "app.py")
    _git("-C", str(clone_b), "commit", "-m", "the first commit")
    _git("-C", str(clone_b), "push", "origin", "HEAD:refs/heads/main")
    with connect(env["db"]) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('beta', 'Beta Repo', ?, 'p-2')""",
            (str(clone_b),),
        )
        project_settings.set_settings(conn, "beta", report_publish="on")
        conn.commit()

    _seed_run(env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc))
    _seed_run(
        env["db"],
        RUN_B,
        finished=datetime(2026, 12, 16, 11, 0, tzinfo=timezone.utc),
        project="beta",
    )
    _write_report(env["home"], RUN_A, text="# Report A\n", findings=[])
    _write_report(env["home"], RUN_B, text="# Report B\n", findings=[])

    alpha_job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    beta_job = report_publish.enqueue_after_finalize(env["db"], "beta", RUN_B)
    assert alpha_job is not None and beta_job is not None
    assert alpha_job["job_id"] != beta_job["job_id"]

    assert _run_job(env, str(alpha_job["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED

    # Alpha's job published alpha's run and nothing of beta's.
    assert _publication(env, RUN_A)["status"] == report_publish.PUBLISHED
    assert _publication(env, RUN_B)["status"] == report_publish.PENDING
    assert _git("-C", str(remote_b), "branch", "--list", "agi-maestro-reports").strip() == ""
    assert f"reports/agi-maestro/{RUN_A}/review-report.md" in _remote_paths(env["remote"], "agi-maestro-reports")

    assert _run_job(env, str(beta_job["job_id"])).outcome == kinds.OUTCOME_SUCCEEDED

    assert _publication(env, RUN_B)["status"] == report_publish.PUBLISHED
    assert f"reports/agi-maestro/{RUN_B}/review-report.md" in _remote_paths(remote_b, "agi-maestro-reports")
    assert f"reports/agi-maestro/{RUN_B}/review-report.md" not in _remote_paths(
        env["remote"], "agi-maestro-reports"
    )


def test_a_run_that_finishes_while_the_job_runs_is_published_by_the_same_job(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run whose finalize deduplicates onto a ``RUNNING`` job is published by that job, not left pending."""
    _enable(env)
    # One project has at most one run waiting for review (the active-run index), so the older one is COMPLETED.
    _seed_run(
        env["db"], RUN_A, finished=datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), status="COMPLETED"
    )
    _write_report(env["home"], RUN_A, text="# Report A\n", findings=[])
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_A)
    assert job is not None

    real_publish = report_publish.publish_run
    published_order: list[str] = []

    def _publish_then_finish(
        db_path: Any, home: Any, project_key: str, run_id: str, **kwargs: Any
    ) -> dict[str, Any]:
        document = real_publish(db_path, home, project_key, run_id, **kwargs)
        published_order.append(str(run_id))
        if str(run_id) == RUN_A:
            # Run B finishes while this job is still RUNNING: its finalize deduplicates onto this job's key, so no
            # second job is queued and this one has to read the pending runs again.
            _seed_run(env["db"], RUN_B, finished=datetime(2026, 12, 16, 11, 0, tzinfo=timezone.utc))
            _write_report(env["home"], RUN_B, text="# Report B\n", findings=[])
            deduplicated = report_publish.enqueue_after_finalize(env["db"], "alpha", RUN_B)
            assert deduplicated is not None
            assert deduplicated["job_id"] == job["job_id"]
            assert deduplicated["deduplicated"] is True
        return document

    monkeypatch.setattr(report_publish, "publish_run", _publish_then_finish)

    result = _run_job(env, str(job["job_id"]))

    assert result.outcome == kinds.OUTCOME_SUCCEEDED, result.reason
    assert published_order == [RUN_A, RUN_B]
    assert result.result["count"] == 2
    assert _publication(env, RUN_A)["status"] == report_publish.PUBLISHED
    assert _publication(env, RUN_B)["status"] == report_publish.PUBLISHED
    paths = _remote_paths(env["remote"], "agi-maestro-reports")
    assert f"reports/agi-maestro/{RUN_A}/review-report.md" in paths
    assert f"reports/agi-maestro/{RUN_B}/review-report.md" in paths
    # One job did the work: no second `report_publish` job was queued.
    assert len(jobs.list_jobs(env["db"], kind="report_publish")) == 1


# --- 12. the preview token and a visibility that moved ----------------------------------------------------------------

def test_a_visibility_that_moved_between_preview_and_commit_is_refused(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repository that became public between the confirmation and the click is ``409 state_changed``."""
    from agi_maestro import gui_auth
    from agi_maestro.engine import api

    password = "mango-tuesday-42"
    gui_auth.set_password(env["home"], password, db_path=env["db"])
    server = api.EngineApi(home=env["home"], db_path=env["db"])
    try:
        session = server.sessions.create()
        runner = _FakeRunner(remote="https://github.com/acme/app.git", visibility="private")
        monkeypatch.setattr(report_publish, "RUN", runner)
        payload = {"project_key": "alpha", "changes": {"report_publish": "on"}}

        preview = server.decisions_preview({"family": "project.settings", "payload": payload}, session)
        assert preview["preview_token"]
        assert all(item["id"] != "confirm_public" for item in preview["items"])

        # The repository became public between the confirmation and the click.
        runner.visibility = "public"
        with pytest.raises(api.ApiError) as excinfo:
            server.decisions_commit(
                {
                    "family": "project.settings",
                    "payload": payload,
                    "preview_token": preview["preview_token"],
                    "password": password,
                },
                session,
            )

        assert excinfo.value.status == 409
        with connect(env["db"]) as conn:
            assert project_settings.get_settings(conn, "alpha")["report_publish"] == "off"
    finally:
        server.stop()


# --- 13. one run's broken files, the project's own README, and a place that changed -----------------------------------

def _queue(env: dict[str, Any], run_id: str, hour: int, *, status: str = "READY_FOR_REVIEW", files: bool = True) -> str:
    """One finished run queued for publication, with its two files unless the test wants them missing."""
    _seed_run(env["db"], run_id, finished=datetime(2026, 12, 16, hour, 0, tzinfo=timezone.utc), status=status)
    if files:
        _write_report(env["home"], run_id, text=f"# Report {run_id}\n", findings=[])
    job = report_publish.enqueue_after_finalize(env["db"], "alpha", run_id)
    assert job is not None
    return str(job["job_id"])


def test_a_run_with_a_missing_file_does_not_block_the_newer_run(env: dict[str, Any]) -> None:
    _enable(env)
    job_id = _queue(env, RUN_A, 10, status="COMPLETED")
    (env["home"] / "reports" / RUN_A / "findings.json").unlink()
    _queue(env, RUN_B, 11)

    result = _run_job(env, job_id)

    assert result.outcome == kinds.OUTCOME_NEEDS_ATTENTION
    assert RUN_A in (result.reason or "") and RUN_B not in (result.reason or "")
    assert result.command == f"agimaestro jobs resume {job_id}"
    assert _publication(env, RUN_A)["status"] == report_publish.PARKED
    assert _publication(env, RUN_B)["status"] == report_publish.PUBLISHED
    assert f"reports/agi-maestro/{RUN_B}/review-report.md" in _remote_paths(env["remote"], "agi-maestro-reports")


def test_a_hand_written_readme_in_the_folder_is_kept(env: dict[str, Any]) -> None:
    (env["clone"] / "docs").mkdir()
    (env["clone"] / "docs" / "README.md").write_text("# Our documentation\n", encoding="utf-8")
    _git("-C", str(env["clone"]), "add", "docs/README.md")
    _git("-C", str(env["clone"]), "commit", "-m", "the project's own index")
    _git("-C", str(env["clone"]), "push", "origin", "HEAD:refs/heads/main")
    before = _git("-C", str(env["remote"]), "rev-parse", "main:docs/README.md")
    _enable(env, report_publish_path="docs", report_publish_branch="main")
    _queue(env, RUN_A, 10)

    document = report_publish.publish_run(env["db"], env["home"], "alpha", RUN_A)

    assert _git("-C", str(env["remote"]), "rev-parse", "main:docs/README.md") == before
    assert RUN_A in _remote_file(env["remote"], "main", "docs/AGI-MAESTRO-REPORTS.md")
    assert "docs/AGI-MAESTRO-REPORTS.md" in document["files"]
    assert "docs/README.md" not in document["files"]


def test_an_index_of_ours_under_another_spelling_is_replaced_in_place(env: dict[str, Any]) -> None:
    """`readme.md` beside a new `README.md` is one file on Windows and macOS, and the branch could not be checked out."""
    (env["clone"] / "docs").mkdir()
    (env["clone"] / "docs" / "readme.md").write_text(f"{report_publish.README_TITLE}\n\nold\n", encoding="utf-8")
    _git("-C", str(env["clone"]), "add", "docs/readme.md")
    _git("-C", str(env["clone"]), "commit", "-m", "an index the owner renamed")
    _git("-C", str(env["clone"]), "push", "origin", "HEAD:refs/heads/main")
    _enable(env, report_publish_path="docs", report_publish_branch="main")
    _queue(env, RUN_A, 10)

    report_publish.publish_run(env["db"], env["home"], "alpha", RUN_A)

    names = _git("-C", str(env["remote"]), "ls-tree", "--name-only", "main:docs").split()
    assert [name for name in names if name.lower() == "readme.md"] == ["readme.md"]
    assert RUN_A in _remote_file(env["remote"], "main", "docs/readme.md")


def test_the_index_lists_only_the_runs_published_to_its_branch(env: dict[str, Any]) -> None:
    _enable(env, report_publish_branch="reports-a")
    _queue(env, RUN_A, 10, status="COMPLETED")
    report_publish.publish_run(env["db"], env["home"], "alpha", RUN_A)
    _enable(env, report_publish_branch="reports-b")
    _queue(env, RUN_B, 11)

    report_publish.publish_run(env["db"], env["home"], "alpha", RUN_B)

    readme = _remote_file(env["remote"], "reports-b", "reports/agi-maestro/README.md")
    assert RUN_B in readme
    assert RUN_A not in readme


def test_publishing_without_an_origin_is_refused(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    _git("-C", str(env["clone"]), "remote", "remove", "origin")
    payload = {"project_key": "alpha", "changes": {"report_publish": "on"}}

    with pytest.raises(gui_decisions.DecisionError, match="git remote add origin"):
        _preview(env, payload)
    with pytest.raises(gui_decisions.DecisionError, match="git remote add origin"):
        gui_decisions.commit(env["db"], "project.settings", {**payload, "confirm_public": True}, actor="tester")
    monkeypatch.setattr(cli, "DB_PATH", env["db"])
    monkeypatch.setattr(cli, "_require_human_terminal", lambda action: None)
    with pytest.raises(cli_exit.CliExit, match="git remote add origin"):
        cli._report_publish_facts("alpha", {}, {"report_publish": "on"})

    with connect(env["db"]) as conn:
        assert project_settings.get_settings(conn, "alpha")["report_publish"] == "off"
