"""Optional automatic delivery of a verified fix: push, PR, GitHub CI, merge, local sync.

``delivery_mode=pull_request`` stops after the PR is open and GitHub CI has reported (the merge stays the user's);
``delivery_mode=auto_merge`` goes on to merge when every gate passes.

The control plane does this with fixed rules; the agent never merges. After ``finalize`` delivered the local
review branch, ``queue_delivery`` records which merge gates already failed and enqueues a ``delivery`` Engine job
(waiting for CI takes minutes, so it is never a running process; ADR 0015 §3). ``run_delivery_step`` then does one
step per call:

1. ``push``: pushes the review branch and opens a PR (always, so the user can see it), and reads the merge setup;
2. ``ci``: one poll of the PR's GitHub checks, recording its progress on the delivery (``ci_started_at``, whether a
   green result was seen, the ``gh`` errors) so the overall timeout survives a park;
3. on a green CI, merges only when every gate passes: the control plane's own test run PASSED, no warning or policy
   violation, nothing under ``.github/`` changed (a PR must not define its own check), every GitHub check of the PR
   passed, GitHub reports it mergeable and its head is exactly the reviewed commit;
4. merges with a merge commit (one commit per finding stays visible; one ``git revert -m 1`` undoes it), deletes
   the remote branch, fast-forwards the user's checkout only when it is clean and on the default branch, and
   deletes the local review branch.

When a gate fails the PR simply stays open for the user (``PR_OPEN``); nothing is forced. A PR the user merges by
hand while the checks run is the delivery's own outcome (``MERGED``, with the same local clean-up as a merge by the
program), and one they close without merging ends it ``PR_CLOSED``: the poll stops, nothing is retried, and the
owner is told the PR was closed, never that it "is open". The outcome is stored in
``execution_runs.delivery_json``, which keeps the delivery's own status (``QUEUED`` -> ``RUNNING`` -> ``PR_OPEN`` /
``PR_CLOSED`` / ``MERGED`` / ``FAILED``) and the id of the Engine job that runs it, and is recorded as
``DELIVERY_*`` events.
``run_delivery`` is the foreground loop ``agimaestro deliver --exec <id>`` runs: the same steps, with the same 30 s
sleeps, for a terminal user.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from agi_maestro.db import ENGINE_HELD_JOB_STATES, connect, record_event
from agi_maestro.redaction import redact_report_text
from agi_maestro.repair import e3_not_run_line
from agi_maestro import osplatform

QUEUED = "QUEUED"
RUNNING = "RUNNING"
MERGED = "MERGED"
PR_OPEN = "PR_OPEN"  # pushed and PR opened; the user merges (a gate failed)
# The user closed the pull request without merging it: a decision of their own, so polling stops, the delivery never
# says the PR "is open", and nothing is retried (a closed PR is not merged by the program).
PR_CLOSED = "PR_CLOSED"
FAILED = "FAILED"
PULL_REQUEST_MODE = "pull_request"
AUTO_MERGE_MODE = "auto_merge"
# The triggers a delivery records: the terminal's `execute-approved --deliver-exec` and the GUI's own decision, which
# is the surface the request came from (ADR 0018 §3). The delivery state keeps it, so a delivery the GUI started is
# told apart from the terminal's.
CLI_TRIGGER = "cli"
GUI_TRIGGER = "gui"
TRIGGERS: tuple[str, ...] = (CLI_TRIGGER, GUI_TRIGGER)
# The statuses a delivery never leaves: the job that runs it is done with it.
TERMINAL_STATUSES: tuple[str, ...] = (MERGED, PR_OPEN, PR_CLOSED, FAILED)
# What a delivery whose Engine job the user cancelled ends with: a cancellation is final, never a restart.
CANCELLED_BY_USER = "cancelled by the user"
# The delivery's own steps, recorded in `delivery_json["step"]` so a later wake resumes from the right one.
STEP_PUSH = "push"
STEP_CI = "ci"

CI_POLL_SECONDS = 30  # how long a delivery waiting for CI is parked between two polls
CI_APPEAR_TIMEOUT_SECONDS = 300  # no check reported by then: the repository has no CI for this PR
CI_TIMEOUT_SECONDS = 1800
CI_CONFIRM_POLLS = 2  # all-green must be seen twice in a row: a slower workflow may register its check late
CI_MAX_GH_ERRORS = 3
PROTECTED_PREFIXES = (".github/",)

# Test seam: the gh/git runner.
Runner = Callable[[list[str], Path], subprocess.CompletedProcess]


def _default_runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=180, stdin=subprocess.DEVNULL)


RUN: Runner = _default_runner


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    """One command through ``RUN``; a program that is missing or hangs answers as one that failed.

    So each step ends with its own sentence ("is gh installed and logged in?") instead of a raw ``OSError``.
    """
    try:
        return RUN(cmd, cwd)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 1, "", f"{type(exc).__name__}: {exc}")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clock_value(now: Any) -> datetime:
    """The delivery's clock: an aware UTC datetime, from ``now`` when it can be read, else the wall clock."""
    from agi_maestro.engine import jobs

    parsed = jobs.parse_timestamp(now)
    return parsed if parsed is not None else jobs.utcnow()


def merge_blockers(review: dict[str, Any], final_status: str) -> list[str]:
    """Gates known at finalize time. Empty list: the PR may be merged once GitHub CI passes."""
    reasons: list[str] = []
    if final_status != "COMPLETED":
        reasons.append(f"execution ended {final_status}, not COMPLETED")
    tests = review.get("tests") or {}
    if tests.get("status") != "PASSED":
        reasons.append(f"AGI Maestro's own test run did not pass ({tests.get('status') or 'not run'})")
    if review.get("warning"):
        reasons.append("the delivery has a warning: " + str(review["warning"])[:300])
    if review.get("policy_violations"):
        reasons.append("auto-approval policy violations")
    touched = [f for f in review.get("files_changed") or [] if f.replace("\\", "/").lower().startswith(PROTECTED_PREFIXES)]
    if touched:
        reasons.append("the fix changes CI/GitHub configuration (" + ", ".join(touched[:5]) + "); merge it yourself")
    return reasons


def require_delivery_mode(mode: str) -> str:
    """The mode a queued delivery runs in, or the refusal ``queue_delivery`` raises for one it cannot queue.

    ``local`` is not a delivery: the finalize path leaves the review branch in the repository and nothing is pushed,
    so there is no delivery to start (ADR 0012 §10). The GUI's ``delivery.start`` preview asks this function, so a
    project whose mode is ``local`` is refused with the terminal's own message.
    """
    if mode not in (PULL_REQUEST_MODE, AUTO_MERGE_MODE):
        raise ValueError(f"Unknown delivery mode '{mode}'.")
    return mode


def _save(db_path: Path, exec_id: str, state: dict[str, Any]) -> None:
    with connect(db_path) as conn:
        conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id=?",
                     (json.dumps(state, ensure_ascii=False), exec_id))
        conn.commit()


def _swap(db_path: Path, exec_id: str, old_raw: str, state: dict[str, Any]) -> bool:
    """Write the state only if nobody changed it since `old_raw` (the delivery process may already have claimed it)."""
    with connect(db_path) as conn:
        changed = conn.execute("UPDATE execution_runs SET delivery_json=? WHERE exec_id=? AND delivery_json=?",
                               (json.dumps(state, ensure_ascii=False), exec_id, old_raw)).rowcount
        conn.commit()
    return changed == 1


def _event(db_path: Path, event: str, state: dict[str, Any], *, level: str = "INFO",
           jsonl_path: Path | None = None) -> None:
    with connect(db_path) as conn:
        record_event(conn, event, project_key=state.get("project_key"), run_id=state.get("run_id"), level=level,
                     details={k: v for k, v in state.items() if k not in ("steps",)}, jsonl_path=jsonl_path)
        conn.commit()


def _notify_delivery(db_path: Path, state: dict[str, Any]) -> None:
    """Tell the user the delivery's outcome: the pull request opened, merged, or the delivery failed (ADR 0015 §6).

    The title is the program's own sentence and the link is the pull request's URL; the delivery's reason (which may
    quote `gh` output) never travels in a notification. A notification never changes the delivery.
    """
    from agi_maestro import notifications

    status = str(state.get("status") or "")
    if status == MERGED:
        event, severity = notifications.PR_MERGED, notifications.INFO
        title = f"The pull request for {state.get('project_key') or 'the project'} was merged"
    elif status == PR_CLOSED:
        # The owner closed it without merging: the delivery ended and the fix is not in their branch, which is not
        # "the pull request is open" and not the program's failure either.
        event, severity = notifications.DELIVERY_FAILED, notifications.WARNING
        title = f"The pull request for {state.get('project_key') or 'the project'} was closed without merging"
    elif status == PR_OPEN:
        event, severity = notifications.PR_OPENED, notifications.INFO
        title = f"The pull request for {state.get('project_key') or 'the project'} is open"
    else:
        event, severity = notifications.DELIVERY_FAILED, notifications.ERROR
        title = f"The delivery for {state.get('project_key') or 'the project'} failed"
    try:
        notifications.notify(
            db_path,
            event=event,
            project_key=str(state.get("project_key") or "_delivery"),
            severity=severity,
            title=title,
            ids={"exec_id": state.get("exec_id"), "run_id": state.get("run_id")},
            link=state.get("pr_url"),
        )
    except Exception:  # noqa: BLE001 - the delivery is recorded either way
        return


def queue_delivery(
    db_path: Path,
    app_home: Path,
    *,
    project_key: str,
    run_id: str,
    exec_id: str,
    review: dict[str, Any],
    final_status: str,
    jsonl_path: Path | None = None,
    mode: str = AUTO_MERGE_MODE,
    trigger: str = CLI_TRIGGER,
    ensure: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Record the finalize-time gates and enqueue the ``delivery`` job (ADR 0015 §3). Never raises (the fix is
    delivered locally either way); the returned dict goes into ``review['delivery']``.

    ``dedupe_key`` is ``delivery:<exec_id>``, so a second request while the job is active answers with that job
    instead of queueing another. The delivery's own status stays in ``delivery_json``; the pid fields are the job's,
    and ``job_id`` names the job that runs it. ``trigger`` records where the request came from — ``cli`` for
    ``execute-approved --deliver-exec``, ``gui`` for the GUI's own decision (ADR 0018 §3) — and is kept in the state.
    """
    require_delivery_mode(mode)
    if trigger not in TRIGGERS:
        raise ValueError(f"Unknown delivery trigger '{trigger}'; one of {', '.join(TRIGGERS)}.")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = app_home / "logs" / "delivery" / f"{project_key}-{stamp}.log"
    state: dict[str, Any] = {
        "status": QUEUED,
        "mode": mode,
        "trigger": trigger,
        "project_key": project_key,
        "run_id": run_id,
        "exec_id": exec_id,
        "branch": review.get("branch"),
        "commit": review.get("commit"),
        "merge_blockers": merge_blockers(review, final_status),
        "queued_at": _now(),
        "log_path": str(log_path),
    }
    queued_raw: str | None = None
    try:
        from agi_maestro.engine import jobs
        from agi_maestro.engine.delivery import DELIVERY_KIND

        _save(db_path, exec_id, state)
        queued_raw = json.dumps(state, ensure_ascii=False)
        job = jobs.enqueue(
            db_path,
            DELIVERY_KIND,
            project_key=project_key,
            payload={"exec_id": exec_id, "project_key": project_key, "run_id": run_id},
            dedupe_key=f"delivery:{exec_id}",
        )
        state["job_id"] = str(job["job_id"])
        # Lost race: the job's child already claimed the delivery and recorded its own job id and pid.
        _swap(db_path, exec_id, queued_raw, state)
        _event(db_path, "DELIVERY_QUEUED", state, jsonl_path=jsonl_path)
        failure = _ensure_engine(app_home, db_path, ensure)
        if failure is not None:
            state["hint"] = failure
    except Exception as exc:  # noqa: BLE001 - the local branch is already delivered
        failed = {**state, "status": FAILED, "error": f"could not queue the delivery: {type(exc).__name__}: {exc}"}
        try:
            if queued_raw is None:
                _save(db_path, exec_id, failed)
            else:  # only our own QUEUED state: a delivery the job already claimed keeps running
                _swap(db_path, exec_id, queued_raw, failed) or _swap(
                    db_path, exec_id, json.dumps(state, ensure_ascii=False), failed)
        except Exception:  # noqa: BLE001
            pass
        state = failed
        # The delivery never runs, so this is the only place its failure can be told (ADR 0015 §6).
        _notify_delivery(db_path, failed)
    return state


def _ensure_engine(app_home: Path, db_path: Path, ensure: Callable[..., Any] | None) -> str | None:
    """Start the Engine when it is not running; a failure is reported in the hint, never as a lost delivery."""
    from agi_maestro.engine import runner

    try:
        (ensure or runner.ensure_engine)(app_home, db_path=db_path)
    except Exception as exc:  # noqa: BLE001 - the job is queued; the next call starts the Engine
        from agi_maestro.redaction import sanitize_exception

        return (f"The delivery job is queued, but the Engine did not start ({sanitize_exception(exc)}). "
                "It runs as soon as the Engine is running: agimaestro engine start.")
    return None


class _Stop(Exception):
    """End the delivery with a status (PR_OPEN with a reason, or FAILED)."""

    def __init__(self, status: str, reason: str) -> None:
        super().__init__(reason)
        self.status = status
        self.reason = reason


def _ok(cmd: list[str], cwd: Path, what: str, *, status: str = FAILED) -> str:
    res = _run(cmd, cwd)
    if res.returncode != 0:
        raise _Stop(status, f"{what} failed: {_clean(res.stderr or res.stdout)[:400]}")
    return (res.stdout or "").strip()


def _clean(text: str | None) -> str:
    """git/gh output may echo a remote URL with credentials or a token: scrub it before storing it anywhere."""
    return redact_report_text((text or "").strip())


def _pr_number(url_or_text: str) -> int | None:
    m = re.search(r"/pull/(\d+)", url_or_text)
    return int(m.group(1)) if m else None


def _ci_poll(repo_path: Path, repo: str, number: int, state: dict[str, Any], *, now: datetime
             ) -> list[dict[str, Any]] | None:
    """One poll of the PR's checks, recording its progress on the delivery (ADR 0015 §3).

    Returns the checks when CI is green (confirmed twice in a row), and ``None`` while it is still running. A
    failure, a timeout or a repeated ``gh`` error raises :class:`_Stop` with today's status and reason. The overall
    timeout is measured from ``ci_started_at``, so it means what it meant when the wait was one sleep loop, and the
    ``gh`` error count survives a park because it is stored on the delivery.
    """
    from agi_maestro.engine import jobs

    started = jobs.parse_timestamp(state.get("ci_started_at"))
    if started is None:
        started = now
        state["ci_started_at"] = jobs.stamp(now)
    elapsed = (now - started).total_seconds()
    res = _run(["gh", "pr", "checks", str(number), "--repo", repo, "--json", "name,bucket,state"], repo_path)
    try:
        checks = json.loads(res.stdout) if (res.stdout or "").strip().startswith("[") else None
    except ValueError:
        checks = None
    errors = int(state.get("ci_errors") or 0)
    green = int(state.get("ci_green_polls") or 0)
    if checks is None:
        # gh exits non-zero without JSON both for "no checks yet" and for real errors (auth, network)
        msg = _clean(res.stderr or res.stdout)
        if "no checks" not in msg.lower():
            errors += 1
            state["ci_errors"] = errors
            if errors >= CI_MAX_GH_ERRORS:
                raise _Stop(PR_OPEN, f"could not read the PR checks: {msg[:300]}")
        checks = []
    else:
        errors = 0
        state["ci_errors"] = 0
    if not checks:
        state["ci_green_polls"] = 0
        if elapsed >= CI_APPEAR_TIMEOUT_SECONDS:
            raise _Stop(PR_OPEN, "no CI check was reported for the PR; merge it yourself after a review")
    else:
        failed = [c.get("name") for c in checks if c.get("bucket") in ("fail", "cancel")]
        if failed:
            raise _Stop(PR_OPEN, "CI failed: " + ", ".join(str(n) for n in failed))
        if all(c.get("bucket") in ("pass", "skipping") for c in checks):
            if not any(c.get("bucket") == "pass" for c in checks):
                raise _Stop(PR_OPEN, "every CI check was skipped")
            green += 1
            state["ci_green_polls"] = green
            state["ci_green_seen"] = True
            if green >= CI_CONFIRM_POLLS:
                return checks
        else:
            state["ci_green_polls"] = 0
    if elapsed >= CI_TIMEOUT_SECONDS:
        raise _Stop(PR_OPEN, f"CI did not finish within {CI_TIMEOUT_SECONDS // 60} minutes")
    return None


def _pull_request_notes(state: dict[str, Any]) -> str:
    """What a `pull_request` delivery reports: the CI result, the merge being the user's, and the known blockers."""
    notes = [f"CI: {state.get('ci')}", "delivery mode pull_request: merging is your decision"]
    if state.get("merge_blockers"):
        notes.append("review first: " + "; ".join(state["merge_blockers"]))
    return "; ".join(notes)


def _already_merged(db_path: Path, exec_id: str, row: Any, repo_path: Path, default: str, branch: str, sha: str,
                    state: dict[str, Any]) -> None:
    """Record a PR that is already merged: the delivery ends ``MERGED`` and the local cleanup runs (ADR 0015 §3)."""
    state["status"] = MERGED
    state["merged_at"] = _now()
    state["steps"].append("already_merged")
    _save(db_path, exec_id, state)
    _after_merge(db_path, row, repo_path, default, branch, sha, state)


def _push_step(db_path: Path, exec_id: str, row: Any, repo_path: Path, state: dict[str, Any], *,
               sleep: Callable[[float], None], jsonl_path: Path | None, retry: bool = False) -> None:
    """The ``push`` step: the branch, the pull request and the merge setup, as today (ADR 0015 §3).

    ``retry`` says this is not the first attempt at an in-progress delivery (an Engine retry or a recovered
    delivery), so the PR may already be merged and is looked up before anything is pushed again.
    """
    branch, sha = str(row["review_branch"] or ""), str(row["review_commit"] or "")
    if not branch or not sha:
        raise _Stop(FAILED, "the execution has no review branch")
    info = json.loads(_ok(["gh", "repo", "view", "--json", "nameWithOwner,defaultBranchRef"], repo_path,
                          "reading the GitHub repository (is gh installed and logged in?)"))
    repo, default = info["nameWithOwner"], info["defaultBranchRef"]["name"]
    state.update(repository=repo, base=default)
    state["pr_details"] = _pr_details(db_path, row, repo_path, sha)

    def merged_already() -> None:
        """The PR is merged already: record it and clean up, instead of reporting a PR that is not open."""
        _already_merged(db_path, exec_id, row, repo_path, default, branch, sha, state)

    if retry:
        # Restarted after a crash or a retry: the PR may already be merged (a crash right after `gh pr merge`, or the
        # user merged it meanwhile). Then record that instead of pushing again or opening a second PR. It is looked
        # up before the local branch, because `_after_merge` may already have deleted that branch.
        res = _run(["gh", "pr", "list", "--repo", repo, "--head", branch, "--base", default, "--state", "merged",
                   "--json", "number,url,headRefOid,isCrossRepository"], repo_path)
        done = json.loads(res.stdout) if res.returncode == 0 and res.stdout.strip().startswith("[") else []
        done = [pr for pr in done if not pr.get("isCrossRepository") and pr.get("headRefOid") == sha]
        if done:
            state.update(pr_number=int(done[0]["number"]), pr_url=str(done[0]["url"]))
            _already_merged(db_path, exec_id, row, repo_path, default, branch, sha, state)
            raise _Stop(MERGED, "the PR was already merged when the interrupted delivery restarted")

    head = _run(["git", "rev-parse", "--verify", "-q", f"refs/heads/{branch}"], repo_path).stdout.strip()
    if head != sha:
        raise _Stop(FAILED, f"the local review branch changed since the fix ({head[:12] or 'deleted'}); "
                            "not pushing it")
    _ok(["git", "push", "origin", f"refs/heads/{branch}:refs/heads/{branch}"], repo_path, "git push")
    state["steps"].append("pushed")
    existing = _run(["gh", "pr", "list", "--repo", repo, "--head", branch, "--base", default, "--state", "open",
                    "--json", "number,url,isCrossRepository"], repo_path)
    prs = json.loads(existing.stdout) if existing.returncode == 0 and existing.stdout.strip().startswith("[") else []
    prs = [pr for pr in prs if not pr.get("isCrossRepository")]
    if prs:
        number, url = int(prs[0]["number"]), prs[0]["url"]
    else:
        url = _ok(["gh", "pr", "create", "--repo", repo, "--base", default, "--head", branch,
                   "--title", _pr_title(row, state), "--body", _pr_body(row, state)], repo_path, "gh pr create")
        number = _pr_number(url) or 0
        if not number:
            raise _Stop(FAILED, f"could not read the PR number from: {url[:200]}")
    state.update(pr_number=number, pr_url=url.strip().splitlines()[-1])
    state["steps"].append("pr_opened")
    _save(db_path, exec_id, state)
    _event(db_path, "DELIVERY_PR_OPENED", state, jsonl_path=jsonl_path)

    if state.get("mode") == PULL_REQUEST_MODE:
        # Report what GitHub CI says, then leave the merge to the user (never merged in this mode).
        try:
            _check_pr(repo_path, repo, number, sha, default, sleep=sleep, require_mergeable=False,
                      on_merged=merged_already)
        except _Stop as ci:
            if ci.status == MERGED:  # the user merged it meanwhile: that is the delivery's own outcome
                raise
            state["ci"] = ci.reason
            raise _Stop(PR_OPEN, _pull_request_notes(state)) from None
        return
    if state.get("merge_blockers"):
        raise _Stop(PR_OPEN, "; ".join(state["merge_blockers"]))
    _check_pr(repo_path, repo, number, sha, default, sleep=sleep, require_mergeable=False,
              on_merged=merged_already)


def _ci_step(db_path: Path, exec_id: str, row: Any, repo_path: Path, state: dict[str, Any], *,
             now: datetime, sleep: Callable[[float], None]) -> None:
    """The ``ci`` step: one poll. It returns while CI still runs, and raises :class:`_Stop` when the delivery ends.

    The pull request's state is read before every poll and again when the checks turn green, so a PR the user merged
    by hand runs the same clean-up as a merge by the program (``MERGED``), and one they closed ends the delivery
    ``PR_CLOSED`` at once instead of polling for up to 30 minutes and then reporting a PR that "is open".
    """
    branch, sha = str(row["review_branch"] or ""), str(row["review_commit"] or "")
    repo, default = str(state.get("repository") or ""), str(state.get("base") or "")
    number = int(state.get("pr_number") or 0)
    if not repo or not default or not number:
        raise _Stop(FAILED, "the delivery has no pull request to watch")
    pull_request = state.get("mode") == PULL_REQUEST_MODE

    def merged_already() -> None:
        """The user merged the PR by hand: record it and run the local clean-up, as a merge by the program does."""
        _already_merged(db_path, exec_id, row, repo_path, default, branch, sha, state)

    _check_pr(repo_path, repo, number, sha, default, sleep=sleep, require_mergeable=False, on_merged=merged_already)
    try:
        checks = _ci_poll(repo_path, repo, number, state, now=now)
    except _Stop as ci:
        if not pull_request:
            raise
        # pull_request mode reports what CI says and leaves the merge to the user.
        state["ci"] = ci.reason
        raise _Stop(PR_OPEN, _pull_request_notes(state)) from None
    if checks is None:
        return
    state["checks"] = checks
    state["steps"].append("ci_passed")
    if pull_request:
        state["ci"] = "PASSED"
        # This mode ends as soon as CI passes, so the PR is read once more: a merge by hand while the checks ran is
        # the delivery's outcome, and a closed PR is not reported as an open one.
        _check_pr(repo_path, repo, number, sha, default, sleep=sleep, require_mergeable=False,
                  on_merged=merged_already)
        raise _Stop(PR_OPEN, _pull_request_notes(state))
    # Again after CI: still the verified commit (so its checks are the ones that passed), right base, mergeable.
    _check_pr(repo_path, repo, number, sha, default, sleep=sleep, require_mergeable=True,
              on_merged=merged_already)
    _ok(["gh", "pr", "merge", str(number), "--repo", repo, "--merge", "--match-head-commit", sha], repo_path,
        "gh pr merge", status=PR_OPEN)
    state["steps"].append("merged")
    state["status"] = MERGED
    state["merged_at"] = _now()
    _save(db_path, exec_id, state)
    _after_merge(db_path, row, repo_path, default, branch, sha, state)
    raise _Stop(MERGED, "")


def run_delivery_step(
    db_path: Path,
    exec_id: str,
    *,
    jsonl_path: Path | None = None,
    now: Any = None,
    sleep: Callable[[float], None] = time.sleep,
    job_id: str | None = None,
) -> dict[str, Any]:
    """Do one step of a delivery and return its stored state (ADR 0015 §3).

    A ``QUEUED`` delivery is claimed here (``RUNNING``, with the job's id and pid); a ``RUNNING`` one continues from
    the step it recorded, but only for the runner that owns it: the Engine job recorded in the delivery, or (with no
    job id) the foreground loop that claimed it. The ``push`` step pushes the branch and opens the PR, then records
    ``ci`` as the next step; the ``ci`` step polls the checks once. A delivery that is still waiting for CI stays
    ``RUNNING`` with ``ci`` as its step, and the caller parks the job; a terminal status (``PR_OPEN``, ``PR_CLOSED``,
    ``MERGED``, ``FAILED``) is final and a second call returns it unchanged.
    """
    from agi_maestro.engine import jobs

    at = _clock_value(now)
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT e.*, p.repo_path FROM execution_runs e JOIN projects p ON p.project_key=e.project_key "
            "WHERE e.exec_id=?", (exec_id,)).fetchone()
    if row is None:
        raise RuntimeError(f"Execution '{exec_id}' not found.")
    raw = row["delivery_json"]
    state = json.loads(raw or "{}")
    if state.get("status") in TERMINAL_STATUSES:
        return state
    if state.get("status") not in (QUEUED, RUNNING):
        raise RuntimeError(f"Delivery of '{exec_id}' is not queued (status={state.get('status')}); not running it again.")
    if state.get("status") == QUEUED:
        # The delivery records itself: recovery must recognise a live delivery even if the queuing side lost it.
        state.update(status=RUNNING, started_at=_now(), steps=[], step=STEP_PUSH,
                     pid=os.getpid(), process_start=osplatform.process_start(os.getpid()))
        if job_id:
            state["job_id"] = str(job_id)
        else:
            # The foreground loop runs it: no Engine job owns this delivery any more, so its pid is the owner.
            state.pop("job_id", None)
        with connect(db_path) as conn:  # claim it atomically: a second runner for the same execution loses
            claimed = conn.execute(
                "UPDATE execution_runs SET delivery_json=? WHERE exec_id=? AND delivery_json=?",
                (json.dumps(state, ensure_ascii=False), exec_id, raw)).rowcount
            conn.commit()
        if claimed != 1:
            raise RuntimeError(f"Delivery of '{exec_id}' was claimed by another process; not running it again.")
    elif state.get("status") == RUNNING:
        # Only the runner that owns the delivery advances it: the Engine job recorded in it, or (with no job id)
        # the foreground loop that claimed it. Two runners would race on `gh pr merge` and overwrite the state.
        owner = str(state.get("job_id") or "")
        if owner:
            if str(job_id or "") != owner:
                raise RuntimeError(
                    f"Delivery of '{exec_id}' is running as Engine job {owner}; not running it again "
                    f"(agimaestro jobs show {owner}).")
        elif state.get("pid") != os.getpid():
            raise RuntimeError(
                f"Delivery of '{exec_id}' is running in another process (pid {state.get('pid') or 'unknown'}); "
                "not running it again.")
    state.setdefault("steps", [])
    repo_path = Path(str(row["repo_path"]))
    step = str(state.get("step") or STEP_PUSH)
    # A retry of an in-progress delivery: an Engine attempt after the first, or a delivery recovery requeued.
    retry = bool(state.get("recovery_attempts")) or _job_attempt(db_path, job_id or state.get("job_id")) > 1
    try:
        if step == STEP_PUSH:
            _push_step(db_path, exec_id, row, repo_path, state, sleep=sleep, jsonl_path=jsonl_path, retry=retry)
            state["step"] = STEP_CI
            _save(db_path, exec_id, state)
            return state
        if step == STEP_CI:
            # `_ci_step` raises `_Stop` when the delivery ends; it returns only while CI is still running.
            _ci_step(db_path, exec_id, row, repo_path, state, now=at, sleep=sleep)
            _save(db_path, exec_id, state)
            return state
        raise _Stop(FAILED, f"unknown delivery step '{step}'")
    except _Stop as stop:
        state["status"] = stop.status
        if stop.reason:
            state["reason"] = stop.reason
    except BaseException as exc:  # noqa: BLE001 - the delivery must end with a recorded status
        state["status"] = FAILED
        state["reason"] = _clean(f"{type(exc).__name__}: {exc}")[:500]
        if not isinstance(exc, Exception):  # interrupted: record it, then let it propagate
            state["finished_at"] = _now()
            _save(db_path, exec_id, state)
            raise
    state["finished_at"] = _now()
    _save(db_path, exec_id, state)
    event = {MERGED: "DELIVERY_MERGED", PR_OPEN: "DELIVERY_PR_OPEN_FOR_USER",
             PR_CLOSED: "DELIVERY_PR_CLOSED"}.get(state["status"], "DELIVERY_FAILED")
    as_planned = state["status"] == MERGED or state["status"] == PR_CLOSED or (
        state["status"] == PR_OPEN and state.get("mode") == PULL_REQUEST_MODE and state.get("ci") == "PASSED")
    _event(db_path, event, state, level="INFO" if as_planned else "WARNING", jsonl_path=jsonl_path)
    _notify_delivery(db_path, state)
    return state


def run_delivery(
    db_path: Path,
    exec_id: str,
    *,
    jsonl_path: Path | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Run a delivery to its end in this process: the steps in a loop, with the 30 s sleeps (ADR 0015 §3).

    It is what ``agimaestro deliver --exec <id>`` runs for a terminal user; the Engine runs the same steps as a
    ``delivery`` job, one per wake. ``clock`` returns the current time (an aware datetime by default) and ``sleep``
    is injectable, so a test never waits.

    A delivery that already ended is refused, and so is one an Engine job is running right now: two runners would
    race on ``gh pr merge`` and overwrite the delivery's state.
    """
    from agi_maestro.engine import jobs

    clock = clock or jobs.utcnow
    # A terminal user asked to run this delivery: one that already ended is refused, as before the Engine. (The
    # step itself stays idempotent for a job that is retried after its delivery ended.)
    with connect(db_path) as conn:
        row = conn.execute("SELECT delivery_json FROM execution_runs WHERE exec_id=?", (exec_id,)).fetchone()
    current = json.loads((row["delivery_json"] if row is not None else None) or "{}")
    if current.get("status") in TERMINAL_STATUSES:
        raise RuntimeError(
            f"Delivery of '{exec_id}' is not queued (status={current.get('status')}); not running it again.")
    if current.get("status") == RUNNING:
        job_state = _job_state(db_path, current.get("job_id"))
        if job_state in ENGINE_HELD_JOB_STATES:
            raise RuntimeError(
                f"Delivery of '{exec_id}' is running as Engine job {current.get('job_id')}; watch it with "
                f"`agimaestro jobs show {current.get('job_id')}` instead of running it here.")
        if _cancelled(job_state):
            raise RuntimeError(
                f"Delivery of '{exec_id}' was {CANCELLED_BY_USER} (job {current.get('job_id')}); "
                "not running it again.")
    while True:
        state = run_delivery_step(db_path, exec_id, jsonl_path=jsonl_path, now=clock(), sleep=sleep)
        if state.get("status") in TERMINAL_STATUSES:
            return state
        sleep(CI_POLL_SECONDS)


def _after_merge(db_path: Path, row: Any, repo_path: Path, default: str, branch: str, sha: str,
                 state: dict[str, Any]) -> None:
    """Delete the remote branch and fast-forward the user's checkout (not while an audit of the project runs).

    The pull request is merged by now, so a clean-up that fails is recorded and never changes that outcome.
    """
    try:
        if _run(["git", "push", "origin", "--delete", branch], repo_path).returncode == 0:
            state["steps"].append("remote_branch_deleted")
        with connect(db_path) as conn:
            auditing = conn.execute(
                "SELECT run_id FROM audit_runs WHERE project_key=? AND status IN ('PREFLIGHT',"
                "'PRIMARY_AUDIT_RUNNING','DISPATCHED','ANALYZING','VERIFICATION_PENDING','VERIFICATION_DISPATCHING',"
                "'VERIFICATION_RUNNING','EVIDENCE_VALIDATION')", (row["project_key"],)).fetchone()
        state["local_sync"] = _sync_local(repo_path, default, branch, sha, pull=auditing is None)
    except Exception as exc:  # noqa: BLE001 - the merge happened; only the clean-up did not finish
        state["local_sync"] = {
            "pulled": False,
            "branch_deleted": False,
            "reason": _clean(f"the clean-up after the merge failed: {type(exc).__name__}: {exc}")[:300],
        }


def _check_pr(repo_path: Path, repo: str, number: int, sha: str, default: str, *,
              sleep: Callable[[float], None], require_mergeable: bool,
              on_merged: Callable[[], None] | None = None) -> None:
    """The PR is still the reviewed commit on the right base (and mergeable, when asked).

    A PR that is already ``MERGED`` with the delivered head is the delivery's own outcome, not a PR that is not
    open: ``on_merged`` records it (and runs the local cleanup) and the delivery ends ``MERGED``. A PR the user
    closed without merging is the delivery's outcome too, but a different one: ``PR_CLOSED``, never a PR that is
    still open for them.
    """
    view: dict[str, Any] = {}
    for _ in range(6):  # GitHub computes mergeability lazily
        view = json.loads(_ok(["gh", "pr", "view", str(number), "--repo", repo, "--json",
                               "state,mergeable,headRefOid,baseRefName,isCrossRepository"], repo_path, "gh pr view"))
        if view.get("state") != "OPEN" or not require_mergeable or view.get("mergeable") != "UNKNOWN":
            break
        sleep(5)
    if view.get("state") == "MERGED" and view.get("headRefOid") == sha:
        # A crash right after `gh pr merge`, or the user merged it meanwhile: the delivery is merged.
        if on_merged is not None:
            on_merged()
        raise _Stop(MERGED, "the PR was already merged")
    if view.get("state") == "CLOSED":
        raise _Stop(PR_CLOSED, "the pull request was closed without merging")
    if view.get("state") != "OPEN":
        raise _Stop(PR_OPEN, f"the PR is {view.get('state')}")
    if view.get("baseRefName") != default or view.get("isCrossRepository"):
        raise _Stop(PR_OPEN, f"the PR does not target '{default}' of this repository")
    if view.get("headRefOid") != sha:
        raise _Stop(PR_OPEN, "the PR head is not the reviewed commit (someone pushed to it)")
    if require_mergeable and view.get("mergeable") != "MERGEABLE":
        raise _Stop(PR_OPEN, f"GitHub reports the PR as {view.get('mergeable')}")


QUEUED_WITHOUT_PROCESS_SECONDS = 600  # queued but no process recorded (crash right after queuing)
# Older rows may be RUNNING without a pid: only after the longest possible delivery (CI timeout) plus a margin.
RUNNING_WITHOUT_PROCESS_SECONDS = CI_TIMEOUT_SECONDS + 1800
MAX_DELIVERY_RECOVERIES = 2

# `_interrupted` was not told which job owns the delivery: it must not claim the delivery is broken.
_JOB_UNKNOWN = object()


def _job_state(db_path: Path | None, job_id: Any) -> Any:
    """The state of the Engine job that runs a delivery: ``None`` when it has none or the row is gone, and
    ``_JOB_UNKNOWN`` when it cannot be read (a database that cannot be read is not evidence of a lost delivery)."""
    if db_path is None or not job_id:
        return _JOB_UNKNOWN
    from agi_maestro.engine import jobs

    try:
        job = jobs.get_job(db_path, str(job_id))
    except Exception:  # noqa: BLE001 - a database that cannot be read is not evidence of a lost delivery
        return _JOB_UNKNOWN
    return str(job["state"]) if job is not None else None


def _job_attempt(db_path: Path | None, job_id: Any) -> int:
    """How many attempts the Engine job that runs a delivery already made (0 when there is none or it cannot be read).

    An attempt above 1 means this is a retry of an in-progress delivery, so the steps must look for what the
    previous attempt already did before doing it again (ADR 0015 §3).
    """
    if db_path is None or not job_id:
        return 0
    from agi_maestro.engine import jobs

    try:
        job = jobs.get_job(db_path, str(job_id))
        return int(job["attempts"] or 0) if job is not None else 0
    except Exception:  # noqa: BLE001 - an unreadable queue is not a retry
        return 0


def _cancelled(job_state: Any) -> bool:
    """Whether the job that ran a delivery was cancelled by the user: a final state, never a restart."""
    from agi_maestro.engine import jobs

    return job_state == jobs.CANCELLED


def _interrupted(state: dict[str, Any], *, job_state: Any = _JOB_UNKNOWN) -> bool:
    """A QUEUED/RUNNING delivery whose work ended without recording a result (crash, reboot, killed).

    A delivery the Engine runs is decided by its job: a held job (``QUEUED``, ``RUNNING``, ``WAITING`` or
    ``NEEDS_ATTENTION``) is not an interrupted delivery, and a job that ended or vanished is (ADR 0015 §3). A job
    the user cancelled is neither: the cancellation is final, so the delivery is never restarted. A delivery
    without a job keeps the pid-based rule it always had.
    """
    if state.get("status") not in (QUEUED, RUNNING):
        return False
    if state.get("job_id"):
        if job_state is _JOB_UNKNOWN:
            return False  # nothing to compare against: never claim a delivery is broken
        if _cancelled(job_state):
            return False  # the user cancelled the job: the delivery is cancelled, not interrupted
        return job_state not in ENGINE_HELD_JOB_STATES
    if not state.get("pid"):
        running = state.get("status") == RUNNING
        since = state.get("started_at") if running else state.get("queued_at")
        try:
            at = datetime.strptime(str(since), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return True
        limit = RUNNING_WITHOUT_PROCESS_SECONDS if running else QUEUED_WITHOUT_PROCESS_SECONDS
        return (datetime.now(timezone.utc) - at).total_seconds() > limit
    from agi_maestro import osplatform

    alive = osplatform.process_start(int(state["pid"]))
    if alive is None:
        return True
    try:
        recorded = int(state["process_start"]) if state.get("process_start") is not None else None
    except (TypeError, ValueError):
        recorded = None
    # 0 means "start time unknown" (as in audit_launcher._launched_process): then the pid alone decides.
    return bool(recorded and alive and alive != recorded)


def describe(state: dict[str, Any], *, db_path: Path | None = None) -> dict[str, Any]:
    """State for display. A QUEUED/RUNNING delivery whose work is gone is shown as INTERRUPTED, and one whose job
    the user cancelled as CANCELLED (read-only: nothing is written; the stored state stays as evidence until the
    next recovery restarts it, or marks a cancelled one FAILED)."""
    out = {k: v for k, v in state.items() if k not in ("pid", "process_start", "checks")}
    job_state = _job_state(db_path, state.get("job_id"))
    if state.get("status") in (QUEUED, RUNNING) and _cancelled(job_state):
        out["status"] = "CANCELLED"
        out["reason"] = CANCELLED_BY_USER
    elif _interrupted(state, job_state=job_state):
        out["status"] = "INTERRUPTED"
        out["reason"] = ("the delivery ended without a result; the next audit start, `agimaestro recover` or the "
                         "Engine's recovery pass restarts it (check log_path)")
    return out


def mark_delivery_cancelled(db_path: Path, exec_id: str, *, jsonl_path: Path | None = None) -> bool:
    """Mark one delivery ``FAILED`` because the job that ran it was cancelled (ADR 0015 §2, §3).

    A cancellation is final: the delivery is never requeued, whatever it was doing, and its reason says so. This is
    what the Engine's periodic pass does for a cancelled job, and what the ``delivery`` kind's cancellation hook does
    at the cancellation itself; the two are the same write, so the status query, the GUI and the retention pass see a
    delivery that ended instead of one that never moves again.

    It is idempotent: a delivery that already ended is left exactly as it was written, and a delivery another writer
    changed in between is left to that writer. Returns whether this call wrote the state.
    """
    try:
        with connect(db_path) as conn:
            row = conn.execute(
                "SELECT delivery_json FROM execution_runs WHERE exec_id=?", (str(exec_id),)
            ).fetchone()
    except Exception:  # noqa: BLE001 - an unreadable database never fails a cancellation
        return False
    if row is None:
        return False
    raw = str(row["delivery_json"] or "")
    try:
        state = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return False
    if not isinstance(state, dict) or state.get("status") not in (QUEUED, RUNNING):
        return False  # already ended (or nothing to cancel): a cancellation never rewrites a result
    cancelled = {k: v for k, v in state.items() if k not in ("pid", "process_start")}
    cancelled.update(status=FAILED, finished_at=_now(), reason=CANCELLED_BY_USER)
    if not _swap(db_path, str(exec_id), raw, cancelled):
        return False  # a concurrent recovery or the delivery itself won
    _event(db_path, "DELIVERY_FAILED", cancelled, level="WARNING", jsonl_path=jsonl_path)
    return True


def recover_interrupted_deliveries(
    db_path: Path,
    app_home: Path | None = None,
    *,
    project_key: str | None = None,
    jsonl_path: Path | None = None,
    ensure: Callable[..., Any] | None = None,
    start_engine: bool = True,
) -> list[dict[str, Any]]:
    """Restart deliveries whose work ended without a result (a crash or a reboot while waiting for CI left them
    QUEUED/RUNNING forever). Every step can run again: the same commit is pushed, the open PR is reused and CI is
    read again. After MAX_DELIVERY_RECOVERIES restarts the delivery is marked FAILED with the reason, so it never
    loops. A delivery whose Engine job still holds it is left alone, and one whose job the user cancelled is marked
    FAILED with ``cancelled by the user`` and never requeued (ADR 0015 §3).

    ``start_engine=False`` recovers without starting the Engine: a caller that only guards a request (the chat's
    ``audit_now_guards``) must not spawn a process as a side effect.
    """
    from agi_maestro.engine import jobs
    from agi_maestro.engine.delivery import DELIVERY_KIND

    app_home = app_home or db_path.parent.parent
    out: list[dict[str, Any]] = []
    try:
        with connect(db_path) as conn:
            sql = ("SELECT exec_id, delivery_json FROM execution_runs WHERE delivery_json IS NOT NULL "
                   "AND status NOT IN ('QUARANTINED','FAILED','ROLLED_BACK','STALE') "
                   "AND (delivery_json LIKE '%\"QUEUED\"%' OR delivery_json LIKE '%\"RUNNING\"%')")
            args: tuple[Any, ...] = ()
            if project_key:
                sql += " AND project_key=?"
                args = (project_key,)
            rows = [(str(r[0]), str(r[1])) for r in conn.execute(sql, args)]
    except Exception:  # noqa: BLE001 - housekeeping must never block the caller
        return out
    for exec_id, raw in rows:
        try:
            state = json.loads(raw or "{}")
            job_state = _job_state(db_path, state.get("job_id"))
            if job_state in ENGINE_HELD_JOB_STATES:
                continue  # the job's lease decides; a delivery waiting for CI is not a lost process
            if _cancelled(job_state) and state.get("status") in (QUEUED, RUNNING):
                # The user cancelled the job: the delivery is cancelled too, and never requeued.
                if not mark_delivery_cancelled(db_path, exec_id, jsonl_path=jsonl_path):
                    continue  # a concurrent recovery or the delivery itself won
                out.append({"exec_id": exec_id, "status": FAILED})
                continue
            if not _interrupted(state, job_state=job_state):
                continue
            attempts = int(state.get("recovery_attempts") or 0)
            new = {k: v for k, v in state.items()
                   if k not in ("pid", "process_start", "started_at", "steps", "job_id", "step")}
            if attempts >= MAX_DELIVERY_RECOVERIES:
                new.update(status=FAILED, finished_at=_now(),
                           reason=f"the delivery ended without a result {attempts + 1} times; check "
                                  f"{state.get('log_path')}, then push the branch and open the PR yourself")
            else:
                new.update(status=QUEUED, recovery_attempts=attempts + 1, recovered_at=_now(), queued_at=_now(),
                           interrupted_status=state.get("status"))
            if not _swap(db_path, exec_id, raw, new):  # a concurrent recovery or the delivery itself won
                continue
            if new["status"] == FAILED:
                _event(db_path, "DELIVERY_FAILED", new, level="WARNING", jsonl_path=jsonl_path)
                out.append({"exec_id": exec_id, "status": FAILED})
                continue
            requeued_raw = json.dumps(new, ensure_ascii=False)
            job = jobs.enqueue(
                db_path,
                DELIVERY_KIND,
                project_key=str(new.get("project_key") or "") or None,
                payload={"exec_id": exec_id, "project_key": new.get("project_key"), "run_id": new.get("run_id")},
                dedupe_key=f"delivery:{exec_id}",
            )
            new["job_id"] = str(job["job_id"])
            _swap(db_path, exec_id, requeued_raw, new)  # lost race: the job's child already claimed it
            _event(db_path, "DELIVERY_RECOVERED", new, level="WARNING", jsonl_path=jsonl_path)
            out.append({"exec_id": exec_id, "status": QUEUED, "attempt": new["recovery_attempts"],
                        "job_id": new["job_id"]})
            if start_engine:
                _ensure_engine(app_home, db_path, ensure)
        except Exception as exc:  # noqa: BLE001
            out.append({"exec_id": exec_id, "status": "ERROR", "error": f"{type(exc).__name__}: {exc}"[:300]})
    return out


def _sync_local(repo_path: Path, default: str, branch: str, sha: str, *, pull: bool = True) -> dict[str, Any]:
    """Fast-forward the user's checkout only when it is clean and on the default branch; never touch their work."""
    out: dict[str, Any] = {"pulled": False, "branch_deleted": False}
    if _run(["git", "fetch", "origin", default], repo_path).returncode != 0:
        out["reason"] = "git fetch failed"
        return out
    current = _run(["git", "symbolic-ref", "-q", "--short", "HEAD"], repo_path).stdout.strip()
    dirty = _run(["git", "status", "--porcelain", "--untracked-files=no"], repo_path).stdout.strip()
    if not pull:
        out["reason"] = "an audit of this project is running on your checkout; pull it yourself afterwards"
    elif current != default:
        out["reason"] = f"your checkout is on '{current or 'a detached HEAD'}', not '{default}'; pull it yourself"
    elif dirty:
        out["reason"] = "your checkout has uncommitted changes; pull it yourself"
    else:
        ff = _run(["git", "merge", "--ff-only", f"origin/{default}"], repo_path)
        out["pulled"] = ff.returncode == 0
        if not out["pulled"]:
            out["reason"] = "fast-forward was not possible (local commits?); pull it yourself: " + \
                _clean(ff.stderr or ff.stdout)[:200]
    merged = _run(["git", "merge-base", "--is-ancestor", sha, f"origin/{default}"], repo_path).returncode == 0
    still = _run(["git", "rev-parse", "--verify", "-q", f"refs/heads/{branch}"], repo_path).stdout.strip() == sha
    if merged and still and _run(["git", "branch", "-D", branch], repo_path).returncode == 0:
        out["branch_deleted"] = True
    return out


def _pr_details(db_path: Path, row: Any, repo_path: Path, sha: str) -> dict[str, Any]:
    """What the PR text lists: the fix commits (one per finding), the escalated writers and the findings not fixed.

    It also lists the findings the repair loop handled whose repro-first phase did not run (ADR 0014 §3, step 7):
    the decision is on each finding's repair record, so a fix delivered as plain E2 says why.
    """
    commits: list[str] = []
    base = str(row["base_commit"] or "") if "base_commit" in row.keys() else ""
    if base:
        res = _run(["git", "log", "--reverse", "--format=%s", f"{base}..{sha}"], repo_path)
        if res.returncode == 0:
            commits = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()][:200]
    open_findings: list[dict[str, Any]] = []
    try:
        with connect(db_path) as conn:
            for f in conn.execute(
                """SELECT finding_id, severity, title, verification_status, remediation_safe FROM findings
                   WHERE last_seen_run_id=? AND lifecycle='OPEN' ORDER BY
                   CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3
                   ELSE 4 END, finding_id""", (row["run_id"],)).fetchall():
                why = ("the verifier rejected the proposed fix as unsafe" if not f["remediation_safe"]
                       else "only partially verified" if f["verification_status"] == "PARTIALLY_VERIFIED"
                       else "not approved for this fix")
                open_findings.append({"id": f["finding_id"], "severity": f["severity"],
                                      "title": str(f["title"] or "")[:160], "why": why})
    except Exception:  # noqa: BLE001 - the PR text is informative only
        pass
    escalated: list[dict[str, str]] = []
    try:
        with connect(db_path) as conn:
            for r in conn.execute(
                """SELECT finding_id, final_writer FROM finding_repair_records
                   WHERE exec_id=? AND escalated=1 AND final_writer IS NOT NULL ORDER BY finding_id""",
                (row["exec_id"],),
            ).fetchall():
                escalated.append({"id": str(r["finding_id"]), "writer": str(r["final_writer"])})
    except Exception:  # noqa: BLE001 - the PR text is informative only
        pass
    e3_not_run: list[dict[str, str]] = []
    try:
        with connect(db_path) as conn:
            for r in conn.execute(
                """SELECT finding_id, e3_json FROM finding_repair_records
                   WHERE exec_id=? AND e3_json IS NOT NULL ORDER BY finding_id""",
                (row["exec_id"],),
            ).fetchall():
                try:
                    e3 = json.loads(r["e3_json"] or "{}")
                except ValueError:
                    continue
                if not isinstance(e3, dict) or bool(e3.get("eligible")):
                    continue
                reason = str(e3.get("reason") or "").strip()
                if reason:
                    e3_not_run.append({"id": str(r["finding_id"]), "reason": reason})
    except Exception:  # noqa: BLE001 - the PR text is informative only
        pass
    return {"commits": commits, "open_findings": open_findings[:50], "escalated": escalated,
            "e3_not_run": e3_not_run}


def _pr_title(row: Any, state: dict[str, Any]) -> str:
    n = len((state.get("pr_details") or {}).get("commits") or [])
    return f"AGI Maestro fixes for {row['run_id']}" + (f" ({n} commits)" if n else "")


def _pr_body(row: Any, state: dict[str, Any]) -> str:
    try:
        tests = json.loads(row["tests_json"] or "{}")
    except ValueError:
        tests = {}
    blockers = state.get("merge_blockers") or []
    details = state.get("pr_details") or {}
    summary = ""
    for line in reversed(str(tests.get("output_tail") or "").splitlines()):
        if " passed" in line or " failed" in line:
            summary = line.strip(" =")
            break
    lines = [
        f"Verified fixes from audit run `{row['run_id']}` (execution `{row['exec_id']}`), one commit per finding.",
        "",
        f"AGI Maestro test run on this branch: **{tests.get('status', 'not run')}**"
        + (f" ({summary})" if summary else "")
        + f", isolation: **{tests.get('isolation') or 'process'}**"
        + (f" - {tests['isolation_note']}" if tests.get("isolation_note") else "")
        + "."
        + (f" {tests['note']}" if tests.get("note") else ""),
    ]
    if details.get("commits"):
        lines += ["", "### Fixed", *[f"- {c}" for c in details["commits"]]]
    if details.get("escalated"):
        lines += [
            "",
            "### Escalated fixes (the advisor's backend wrote them)",
            *[
                f"- `{entry['id']}`: written by `{entry['writer']}` after the regular workers gave up"
                for entry in details["escalated"]
            ],
        ]
    if details.get("open_findings"):
        lines += ["", "### Not fixed (still open in the audit report)",
                  *[f"- `{f['id']}` ({f['severity']}): {f['title']} - {f['why']}" for f in details["open_findings"]]]
    if details.get("e3_not_run"):
        # The same line `execute-approved` prints: a fix delivered as E2 says why repro-first did not run
        # (ADR 0014 §3, step 7).
        lines += [
            "",
            "### Repaired as E2 (repro-first did not run)",
            *[e3_not_run_line(entry["id"], entry) for entry in details["e3_not_run"]],
        ]
    lines.append("")
    if state.get("mode") == PULL_REQUEST_MODE:
        lines.append("Merge: **yours** (delivery mode `pull_request`). AGI Maestro never merges this PR.")
        if blockers:
            lines.append("Review first: " + "; ".join(blockers) + ".")
    else:
        lines.append("Automatic merge: **on** - merged by AGI Maestro once every CI check passes."
                     if not blockers else "Automatic merge: **off** for this PR - " + "; ".join(blockers) + ".")
    return "\n".join(lines)
