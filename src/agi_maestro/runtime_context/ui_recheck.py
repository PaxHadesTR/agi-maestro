"""The UI fix acceptance: run the finding's pages and flows again (ADR 0017 §2, "The recheck").

A ``UI-RUNTIME`` finding is E1 evidence of a program's own browser run, so its fix is accepted by running the browser
again, never by reading the diff. :func:`ui_recheck` captures the fixed worktree as a commit object, runs the check on
it in a fresh sandbox bounded to exactly the pages and flows the finding listed, and compares the new hits with the
finding's own.

- **the scope of the run** is the finding's evidence: the pages it listed, and the flows it listed by name from the
  project's current declarations. The crawl is always off (``crawl = False``), so a finding that lists only flows runs
  only those flows and visits no page: an empty page list is "no page", never "crawl". A page that is no longer a
  relative path, a flow the project no longer declares, a page the run could not visit, and a page that no longer
  answers (a 404, a 410, or a page that cannot be loaded) are ``UI_UNVERIFIED`` with the reason: the fix cannot be
  verified against something that is gone, and a fix that removes the page is not a verified fix.
- **the commit** is a commit object, never a ref: :func:`agi_maestro.benchmarks.recheck.capture_worktree_commit` is
  the same capture the benchmark recheck uses, so the worktree's branch, ``HEAD`` and ``git status`` are untouched.
- **the run** is :func:`agi_maestro.runtime_context.ui_check.run_ui_check` with ``pages`` (the crawl is replaced),
  the listed ``flows`` and ``crawl = False`` (a recheck never crawls), in a fresh sandbox, with
  ``store_signatures = False``: a recheck's log signatures are not evidence for an audit run, so nothing is written to
  ``sandbox_log_signatures``.
- **the verdict** is ``passed``, ``UI_STILL_FAILS``, ``UI_NEW_HIT`` or ``UI_UNVERIFIED``. The hit is gone when no new
  hit has the same signature and selector; a new hit of the same rule (the axe rule, or the kind for every other hit)
  is ``UI_NEW_HIT``; a check that cannot run is ``UI_UNVERIFIED``, never a pass.

Nothing raw is written: the feedback names only templates, selectors, rules and statuses, exactly what the finding's
own evidence already holds.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import osplatform, paths
from agi_maestro.db import connect
from agi_maestro.redaction import redact_report_text
from agi_maestro.runtime_context import ui_check, ui_findings
from agi_maestro.runtime_context.store import load_context

# The recheck's verdicts (ADR 0017 §2). ``passed`` is the only value that lets a fix through: a run that did not
# happen is ``UI_UNVERIFIED``, never a pass, because the fix cannot be verified without it.
UI_RECHECK_PASSED = "passed"
UI_RECHECK_STILL_FAILS = "UI_STILL_FAILS"
UI_RECHECK_NEW_HIT = "UI_NEW_HIT"
UI_RECHECK_UNVERIFIED = "UI_UNVERIFIED"
UI_RECHECK_STATUSES: tuple[str, ...] = (
    UI_RECHECK_PASSED,
    UI_RECHECK_STILL_FAILS,
    UI_RECHECK_NEW_HIT,
    UI_RECHECK_UNVERIFIED,
)
# The prefix of the run id a recheck labels its sandbox with: it is never an audit run, and it stores no signature.
RECHECK_RUN_PREFIX = "recheck-"
# The prefix a flow's hits are named with: the finding's evidence lists ``flow:<name>``, the declaration the name.
FLOW_PREFIX = "flow:"
# The statuses that mean a listed page is gone: a 404, a 410, or no answer at all (ADR 0017 §2).
GONE_PAGE_STATUSES: tuple[int, ...] = (404, 410)
# The bound of the feedback text the next attempt is given, as the repair loop bounds its own.
MAX_FEEDBACK_CHARS = 6000


# --- the finding's own evidence ---------------------------------------------------------------------------------------

def _project_key(finding: Mapping[str, Any], db_path: Path) -> str:
    """The project key the declaration and the context are read with: the finding's own, else its row's."""
    key = str(finding.get("project_key") or "").strip()
    if key:
        return key
    finding_id = str(finding.get("finding_id") or "").strip()
    if not finding_id:
        return ""
    try:
        with connect(db_path) as conn:
            row = conn.execute(
                "SELECT project_key FROM findings WHERE finding_id=?", (finding_id,)
            ).fetchone()
    except sqlite3.Error:
        return ""
    return str(row["project_key"] or "").strip() if row is not None else ""


def _relative_page(page: str) -> bool:
    """Whether one page of the finding's evidence is still a relative path on the application's origin."""
    text = str(page or "").strip()
    return text.startswith("/") and not text.startswith("//")


def _page_gone(status: Any) -> bool:
    """Whether a listed page's recorded status means the page no longer answers: a 404, a 410, or none at all."""
    if status is None:
        return True
    return isinstance(status, int) and not isinstance(status, bool) and status in GONE_PAGE_STATUSES


def _flow_name(where: str) -> str:
    """The flow's name from the ``flow:<name>`` a flow's hit is named with."""
    text = str(where or "").strip()
    return text[len(FLOW_PREFIX):] if text.startswith(FLOW_PREFIX) else text


def _listed(values: Sequence[str]) -> str:
    """A list of pages or flows as one line of prose, or ``none`` when it is empty."""
    return ", ".join(f"`{value}`" for value in values) or "none"


def _where_text(result: Mapping[str, Any]) -> str:
    """The pages and flows the recheck ran, as the feedback names them."""
    return (
        f"pages: {_listed([str(page) for page in result.get('pages') or []])}; "
        f"flows: {_listed([str(flow) for flow in result.get('flows') or []])}"
    )


def _unverified(result: dict[str, Any], reason: str) -> dict[str, Any]:
    """The result of a recheck that could not run: ``UI_UNVERIFIED`` with the reason, never a pass."""
    result["status"] = UI_RECHECK_UNVERIFIED
    result["reason"] = redact_report_text(str(reason))[:MAX_FEEDBACK_CHARS]
    result["feedback"] = (
        f"The fix cannot be verified: {result['reason']}. The finding stays open."
    )[:MAX_FEEDBACK_CHARS]
    return result


def _still_fails(result: dict[str, Any]) -> dict[str, Any]:
    """The result of a hit that is still there: ``UI_STILL_FAILS`` with the hit and where it was seen."""
    signature = str(result.get("signature") or "")
    selector = str(result.get("selector") or "")
    result["status"] = UI_RECHECK_STILL_FAILS
    result["reason"] = (
        f"the hit `{signature}` (selector `{selector or 'none'}`) is still there on the pages and flows the finding "
        f"listed ({_where_text(result)})"
    )[:MAX_FEEDBACK_CHARS]
    result["feedback"] = (
        f"The browser run still reports the hit `{signature}` (selector `{selector or 'none'}`) on the pages and "
        f"flows the finding listed ({_where_text(result)}). The fix is accepted only when a fresh run of those pages "
        f"and flows no longer produces it and no new hit of the same rule appears (ADR 0017 §2)."
    )[:MAX_FEEDBACK_CHARS]
    return result


def _new_hit(result: dict[str, Any], hit: Mapping[str, Any]) -> dict[str, Any]:
    """The result of a new hit of the same rule: ``UI_NEW_HIT`` with the rule and where it was seen."""
    kind = str(hit.get("kind") or "")
    rule = str(hit.get("rule") or "")
    selector = str(ui_findings.selector_of(hit) or "")
    result["status"] = UI_RECHECK_NEW_HIT
    result["reason"] = (
        f"a new hit of the same rule appeared: `{kind}` `{rule or 'no rule'}` (selector `{selector or 'none'}`) on "
        f"the pages and flows the finding listed ({_where_text(result)})"
    )[:MAX_FEEDBACK_CHARS]
    result["feedback"] = (
        f"The browser run reports a new hit of the same rule: `{kind}` `{rule or 'no rule'}` (selector "
        f"`{selector or 'none'}`) on the pages and flows the finding listed ({_where_text(result)}). The fix is "
        f"accepted only when the finding's own hit is gone and no new hit of the same rule appears (ADR 0017 §2)."
    )[:MAX_FEEDBACK_CHARS]
    return result


# --- the recheck -------------------------------------------------------------------------------------------------------

def ui_recheck(
    worktree: Path,
    finding: Mapping[str, Any],
    *,
    db_path: Path,
    home: Path,
    job_id: str | None = None,
    runner: Any = None,
    runtime: Any = None,
    bounded: Any = None,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run the finding's pages and flows again on the fixed worktree and accept or refuse the fix (ADR 0017 §2).

    The project must still have a runtime context and the finding must still name a page or a flow the project
    declares: without either there is nothing to run, so the result is ``UI_UNVERIFIED`` with the reason. The fixed
    worktree is captured as a commit object, and the check runs on it in a fresh sandbox bounded to the finding's own
    pages and flows, with the crawl off: a finding that lists only flows runs only those flows. The finding's hit gone
    with no new hit of the same rule is ``passed``; the hit still there is ``UI_STILL_FAILS``; a new hit of the same
    rule is ``UI_NEW_HIT``; a check that cannot run is ``UI_UNVERIFIED``.

    ``job_id`` is the Engine job that runs the recheck, and it is the sandbox's owner; a foreground caller (no
    ``job_id``) owns it with its own pid and process start time. ``runner``, ``runtime``, ``bounded``, ``clock`` and
    ``sleep`` are the check's own seams, so a test fakes every container and never sleeps.
    """
    worktree = Path(worktree)
    db_path = Path(db_path)
    evidence = ui_findings.evidence_of(finding)
    result: dict[str, Any] = {
        "status": UI_RECHECK_UNVERIFIED,
        "reason": "",
        "feedback": "",
        "check_id": ui_findings.CHECK_ID,
        "kind": str(evidence.get("kind") or ""),
        "signature": str(evidence.get("signature") or ""),
        "selector": str(evidence.get("selector") or ""),
        "rule": str(evidence.get("rule") or ""),
        "pages": [str(page) for page in evidence.get("pages") or []],
        "flows": [_flow_name(flow) for flow in evidence.get("flows") or []],
        "commit": None,
    }
    if not evidence or str(evidence.get("check_id") or "") != ui_findings.CHECK_ID:
        return _unverified(result, "the finding carries no UI-RUNTIME evidence")
    if not result["signature"] and not result["selector"]:
        return _unverified(result, "the finding names no hit to look for")
    project_key = _project_key(finding, db_path)
    if not project_key:
        return _unverified(result, "the finding names no project")
    try:
        with connect(db_path) as conn:
            project = conn.execute(
                "SELECT project_key, repo_path, repo_rubric_hash FROM projects WHERE project_key=?",
                (project_key,),
            ).fetchone()
            context = load_context(conn, project_key)
    except sqlite3.Error as exc:
        return _unverified(result, f"the database cannot be read: {exc}")
    if project is None:
        return _unverified(result, f"project {project_key!r} is not registered")
    repo_text = str(project["repo_path"] or "").strip()
    if not repo_text:
        return _unverified(result, f"project {project_key!r} has no registered repository")
    repo_path = Path(repo_text)
    if context is None:
        return _unverified(
            result,
            f"project {project_key!r} has no runtime context; "
            f"run `agimaestro context set --project {project_key}`",
        )
    if config is None:
        try:
            config = paths.load_config()
        except paths.ConfigError as exc:
            return _unverified(result, f"the configuration file cannot be read: {exc}")
    pages = [str(page) for page in result["pages"]]
    # A 5xx is a property of its route, not of the page that was open when the response came (found live: the 500 of
    # `/boom` was seen while the browser was still on `/`, so a recheck of `/` alone passed for a real fix AND for a
    # "fix" that deleted the page). The route itself is always visited again, so a removed page is caught by the
    # gone-page rule and a real fix is judged where the failure was.
    route = str(evidence.get("route") or "").strip()
    if result["kind"] == "http_5xx" and route and route not in pages:
        pages.append(route)
        result["pages"] = list(pages)
    names = [str(flow) for flow in result["flows"]]
    if not pages and not names:
        return _unverified(result, "the finding names no page and no flow")
    for page in pages:
        if not _relative_page(page):
            return _unverified(result, f"the page {page!r} is not a relative path")
    declared = ui_check.declared_flows(db_path, project_key, repo_path, config)
    by_name = {str(flow.get("name") or ""): dict(flow) for flow in declared}
    missing = [name for name in names if name not in by_name]
    if missing:
        return _unverified(result, f"the project no longer declares the flow {missing[0]!r}")
    flows = [by_name[name] for name in names]
    from agi_maestro.benchmarks.recheck import RecheckError, capture_worktree_commit

    try:
        head_commit = capture_worktree_commit(worktree)
    except RecheckError as exc:
        return _unverified(result, f"the fixed worktree could not be captured as a commit: {exc}")
    except Exception as exc:  # noqa: BLE001 - a capture that cannot run is unverified, never a crash of the loop
        return _unverified(
            result, f"the fixed worktree could not be captured as a commit: {type(exc).__name__}: {exc}"
        )
    result["commit"] = head_commit
    finding_id = str(finding.get("finding_id") or "").strip() or "finding"
    owner: dict[str, Any] = (
        {"job_id": str(job_id)}
        if job_id
        else {"pid": os.getpid(), "process_start": osplatform.process_start(os.getpid())}
    )
    try:
        document = ui_check.run_ui_check(
            db_path,
            project_key=project_key,
            context=context,
            repo_path=repo_path,
            commit=head_commit,
            owner=owner,
            home=Path(home),
            run_id=f"{RECHECK_RUN_PREFIX}{finding_id}",
            runner=runner,
            runtime=runtime,
            bounded=bounded,
            clock=clock,
            sleep=sleep,
            config=config,
            flows=flows,
            pages=pages,
            crawl=False,
            keep_screenshots=False,
            store_signatures=False,
        )
    except Exception as exc:  # noqa: BLE001 - a check that cannot run is unverified, never a crash of the loop
        return _unverified(result, f"the UI check could not run: {type(exc).__name__}: {exc}")
    if str(document.get("status") or "") != ui_check.STATUS_RAN:
        return _unverified(
            result, f"the UI check did not run: {document.get('reason') or 'no reason'}"
        )
    visited = [str(page) for page in document.get("pages") or []]
    statuses = document.get("page_statuses")
    statuses = statuses if isinstance(statuses, Mapping) else {}
    for page in pages:
        if page not in visited:
            return _unverified(result, f"the page {page!r} no longer exists")
        # The runner records each listed page's status: a 404, a 410 or a page that could not be loaded is a page the
        # fix removed, and a fix that removes the page is not a verified fix (ADR 0017 §2).
        if statuses and _page_gone(statuses.get(page)):
            return _unverified(
                result,
                f"the page {page!r} no longer answers; a fix that removes the page is not a verified fix",
            )
    hits = [hit for hit in document.get("hits") or [] if isinstance(hit, Mapping)]
    own = (str(result["signature"]), str(result["selector"]))
    for hit in hits:
        if (ui_findings.signature_of(hit), ui_findings.selector_of(hit)) == own:
            return _still_fails(result)
    kind = str(result["kind"])
    rule = str(result["rule"])
    for hit in hits:
        if str(hit.get("kind") or "") == kind and str(hit.get("rule") or "") == rule:
            return _new_hit(result, hit)
    result["status"] = UI_RECHECK_PASSED
    return result


__all__ = [
    "GONE_PAGE_STATUSES",
    "MAX_FEEDBACK_CHARS",
    "RECHECK_RUN_PREFIX",
    "UI_RECHECK_NEW_HIT",
    "UI_RECHECK_PASSED",
    "UI_RECHECK_STATUSES",
    "UI_RECHECK_STILL_FAILS",
    "UI_RECHECK_UNVERIFIED",
    "ui_recheck",
]
