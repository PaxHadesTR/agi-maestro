"""The one path an execution is authorized by, shared by the terminal and the GUI (ADR 0015 §3, ADR 0018 §3).

``agimaestro approve`` and the GUI's ``execution.authorize`` family show the same thing before they act: the findings
with an active APPLY decision, the evidence-anomaly warning and the single-model warning, word for word.
``agimaestro approve --exec`` and the GUI's ``execution.resume`` family share the resume path the same way. This
module owns those previews and the resume itself, so the two surfaces cannot drift: the terminal prints these
documents, and the GUI's confirmation is built from the same ones.

Nothing here decides anything. The terminal's confirmation and the GUI's password are the human-presence checks
(ADR 0018 §3), and this module runs only after one of them. The approval token an authorization carries is never
returned: :func:`authorization_result` strips it, exactly as the terminal always has, and the approval is found by the
project and the run, so nothing needs it.
"""

from __future__ import annotations

import json
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro.db import connect, record_event

# The confirmation the terminal's `approve` sends and `db.authorize_execution` requires: an authorization is never
# implicit, and a markdown checkbox is never one (ADR 0015 §3).
AUTHORIZATION_CONFIRMATION = "AUTHORIZE_ISOLATED_WORKTREE_EXECUTION"
# The terminal's `--ttl-seconds` default, for a fresh authorization and for the rest of an execution alike.
AUTHORIZATION_TTL_SECONDS = 86400
RESUME_TTL_SECONDS = 86400

# The two warnings `approve` prints, word for word: the GUI shows the same sentences (ADR 0018 §3).
ANOMALY_WARNING = (
    "Evidence anomaly in this run: the verifier quoted code that does not exist for the findings below, "
    "which were rejected. Its other confirmations deserve extra scrutiny."
)
SINGLE_MODEL_WARNING = (
    "These findings were verified without an independent second model (same model line, or models "
    "not attested); review the resulting branch with extra care."
)
NOTHING_TO_AUTHORIZE = "No findings have an active APPLY decision for this run; nothing to authorize."
# The note `approve --exec` prints: the original approval is spent, and this one covers the rest of the execution only.
RESUME_NOTE = (
    "The original approval was consumed when the execution started. This authorizes the rest of the same "
    "execution, its worktree and these findings only."
)
# The `finding_executions` states a resume still has to do, in the order the execution recorded them.
REMAINING_STATUSES: tuple[str, ...] = ("PENDING", "IN_PROGRESS", "REVALIDATED")


class ApprovalError(ValueError):
    """An authorization the program refuses: the terminal answers it as a ``CliExit``, the GUI as ``400 invalid``."""


class ResumeBlocked(ApprovalError):
    """The approval was recorded, but another execution holds the project: the message names what to clear."""


def apply_preview(db_path: Path | str, project_key: str, run_id: str) -> list[dict[str, Any]]:
    """Findings with an active APPLY decision for the run (what an authorization would cover)."""
    from agi_maestro.apply_policy import apply_candidates

    with connect(Path(db_path)) as conn:
        return apply_candidates(conn, project_key, run_id)


def _anomaly(db_path: Path | str, run_id: str) -> tuple[bool, Any]:
    """Whether the run recorded an evidence anomaly, and the findings it rejected.

    The terminal prints the warning whenever the column holds anything, even an empty list, so the flag is separate
    from the value. A value that cannot be parsed is still an anomaly: the warning is shown with the raw text.
    """
    with connect(Path(db_path)) as conn:
        row = conn.execute(
            "SELECT evidence_anomaly_json FROM audit_runs WHERE run_id=?", (str(run_id),)
        ).fetchone()
    if row is None or not row[0]:
        return False, None
    try:
        return True, json.loads(str(row[0]))
    except (TypeError, ValueError):
        return True, str(row[0])


def authorization_preview(
    db_path: Path | str,
    project_key: str,
    run_id: str,
    *,
    findings: list[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """What ``approve`` shows before it asks: the findings, the anomaly and the single-model warning.

    ``findings`` is the terminal's own preview when it has one (``cli._apply_preview`` is the seam its tests replace);
    without it the candidates are read here. ``warnings`` are the terminal's sentences, word for word, and
    ``anomaly``/``rejected``/``single_model_finding_ids`` are the details it prints beside them.
    """
    preview = (
        [dict(finding) for finding in findings]
        if findings is not None
        else apply_preview(db_path, project_key, run_id)
    )
    anomaly, rejected = _anomaly(db_path, run_id)
    single = [
        str(finding["finding_id"])
        for finding in preview
        if not int(finding.get("model_independent") or 0)
    ]
    warnings: list[str] = []
    if anomaly:
        warnings.append(ANOMALY_WARNING)
    if single:
        warnings.append(SINGLE_MODEL_WARNING)
    return {
        "project_key": str(project_key),
        "run_id": str(run_id),
        "findings": preview,
        "warnings": warnings,
        "anomaly": anomaly,
        "rejected": rejected,
        "single_model_finding_ids": single,
    }


def next_step(project_key: str, expires_at: Any) -> str:
    """What happens after an authorization: the coding agent starts it, and the approval is what it finds.

    A fresh authorization is not run by the Engine on its own: the chat agent's ``agimaestro_start_execution`` (or
    ``agimaestro execute-approved --background``) starts the execution the approval covers, and the approval is valid
    until ``expires_at``.
    """
    return (
        f'In Antigravity, tell the agent: "start the approved fix for {project_key}" '
        f"(it finds this approval by itself; valid until {expires_at})."
    )


def authorization_result(result: Mapping[str, Any], project_key: str) -> dict[str, Any]:
    """The terminal's answer: the approval without its token, and what happens now.

    The token is the one secret an authorization carries, and neither surface returns it: the terminal prints this
    document, and the GUI's commit answers it (ADR 0018 §3). The approval is found by the project and the run, so
    nothing needs the token.
    """
    document = {key: value for key, value in dict(result).items() if key != "approval_token"}
    document["next_step"] = next_step(project_key, document.get("expires_at"))
    return document


def _job_payload(job: Any) -> dict[str, Any]:
    """A job row's payload as a mapping, or ``{}`` when it is missing or not a JSON object."""
    try:
        raw = job["payload_json"]
    except (KeyError, IndexError, TypeError):
        return {}
    if not raw:
        return {}
    try:
        loaded = json.loads(str(raw))
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _active_execution_jobs(db_path: Path | str, project_key: str) -> list[Any]:
    """The project's active ``execution`` jobs, in the queue's dedupe order (the oldest first).

    The order is the one ``jobs.enqueue`` deduplicates by: the oldest active job of the project's key is the one a
    new enqueue answers with, so it is the job a resume names when another execution holds the project.
    """
    from agi_maestro.engine import execution as execution_kind

    with connect(Path(db_path)) as conn:
        return conn.execute(
            """SELECT * FROM engine_jobs
                WHERE kind=? AND project_key=?
                  AND state IN ('QUEUED','RUNNING','WAITING','NEEDS_ATTENTION')
                ORDER BY created_at ASC, rowid ASC""",
            (execution_kind.EXECUTION_KIND, project_key),
        ).fetchall()


def _job_carrying(jobs: list[Any], exec_id: str) -> Any | None:
    """The job whose payload carries this execution, or ``None`` when no active job holds it."""
    from agi_maestro.engine import execution as execution_kind

    return next(
        (
            row
            for row in jobs
            if str(_job_payload(row).get(execution_kind.EXEC_ID_KEY) or "").strip() == str(exec_id)
        ),
        None,
    )


def _resume_blocked_message(exec_id: str, project_key: str, holder: str, *, recorded: bool = True) -> str:
    """The refusal a resume answers when another execution holds the project's dedupe key.

    ``recorded`` is the terminal's sentence, which says the approval it just wrote stays. The preview asks the same
    question before anything is written, so it says the same thing without that clause.
    """
    lead = f"The approval for execution '{exec_id}' was recorded, but the" if recorded else "The"
    return (
        f"{lead} execution job '{holder}' holds project '{project_key}' for another execution, so the Engine "
        f"will not resume this one. Run `agimaestro jobs resume {holder}` or `agimaestro jobs cancel {holder}`, "
        f"then `agimaestro approve --exec {exec_id}` again."
    )


def resume_blocker(db_path: Path | str, exec_id: str) -> None:
    """Refuse a resume another execution holds the project for, exactly as :func:`resume_execution` does.

    ``resume_execution`` requeues the job that carries the execution; when no active job carries it, the job it
    enqueues is deduplicated by the project's key (one execution at a time), so the Engine would run the other
    execution, never this resume. The GUI's preview asks the same question before the password is asked
    (ADR 0018 §3); the terminal's own refusal is unchanged.
    """
    execution, _ = _resume_state(db_path, exec_id)
    project_key = str(execution["project_key"])
    jobs = _active_execution_jobs(db_path, project_key)
    if _job_carrying(jobs, exec_id) is not None or not jobs:
        return
    raise ResumeBlocked(
        _resume_blocked_message(exec_id, project_key, str(jobs[0]["job_id"]), recorded=False)
    )


def _resume_state(db_path: Path | str, exec_id: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The execution row and the findings it still has to do, or an ``ApprovalError`` saying why it cannot resume."""
    from agi_maestro.engine import execution as execution_kind

    with connect(Path(db_path)) as conn:
        exec_row = conn.execute(
            "SELECT * FROM execution_runs WHERE exec_id=?", (str(exec_id),)
        ).fetchone()
        if exec_row is None:
            raise ApprovalError(f"Unknown execution '{exec_id}'.")
        rows = conn.execute(
            """SELECT fe.finding_id, fe.status, f.title, f.severity, f.file_path
                 FROM finding_executions fe
                 LEFT JOIN findings f ON f.finding_id = fe.finding_id
                WHERE fe.exec_id=? ORDER BY fe.rowid ASC""",
            (str(exec_id),),
        ).fetchall()
    execution = dict(exec_row)
    status = str(execution["status"])
    if status not in execution_kind.ACTIVE_EXECUTION_STATUSES:
        raise ApprovalError(
            f"Execution '{exec_id}' is {status}, not active: there is nothing left to authorize."
        )
    remaining = [dict(row) for row in rows if str(row["status"]) in REMAINING_STATUSES]
    if not remaining:
        raise ApprovalError(f"Execution '{exec_id}' has no remaining finding to authorize.")
    return execution, remaining


def resume_preview(db_path: Path | str, exec_id: str) -> dict[str, Any]:
    """What ``approve --exec`` shows before it asks: the execution and the findings it still has to do."""
    execution, remaining = _resume_state(db_path, exec_id)
    return {
        "execution": str(exec_id),
        "project": str(execution["project_key"]),
        "run_id": str(execution["run_id"]),
        "status": str(execution["status"]),
        "remaining_findings": [
            {
                "finding_id": row["finding_id"],
                "severity": row["severity"],
                "file_path": row["file_path"],
                "title": row["title"],
                # The state the finding is in inside the execution (`finding_executions.status`): the terminal
                # prints it beside the finding, and the GUI's confirmation shows it as the item's `before`.
                "status": row["status"],
            }
            for row in remaining
        ],
        "note": RESUME_NOTE,
    }


def resume_execution(
    db_path: Path | str,
    app_home: Path | str,
    exec_id: str,
    *,
    authorized_by: str,
    ttl_seconds: int = RESUME_TTL_SECONDS,
    jsonl_path: Path | None = None,
    trigger: str = "cli",
    ensure: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Authorize the rest of an interrupted execution, exactly as ``approve --exec`` does (ADR 0015 §3).

    It records a new approval bound to ``exec_id`` and requeues the job that carries the execution; when no active job
    holds it any more (it failed, was cancelled, or the Engine lost it), it enqueues the ``execution`` job that resumes
    it, exactly as ``execute-approved --background`` does. A job of another execution is never requeued or claimed: the
    project's dedupe key allows one execution at a time, so the command refuses and names the job that holds it. It
    never widens the set of findings: the approval carries exactly the findings the execution still has to do.
    """
    from agi_maestro.engine import execution as execution_kind
    from agi_maestro.engine import jobs as queue

    execution, remaining = _resume_state(db_path, exec_id)
    project_key = str(execution["project_key"])
    run_id = str(execution["run_id"])
    approval_id = "APPR-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    token = "agya_" + secrets.token_urlsafe(24)
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=max(60, int(ttl_seconds)))).isoformat()
    finding_ids = [str(row["finding_id"]) for row in remaining]
    with connect(Path(db_path)) as conn:
        # One authorization per execution: an older one that was never used is revoked, as `authorize-execution` does.
        conn.execute(
            "UPDATE execution_approvals SET status='REVOKED' WHERE execution_id=? AND status='AUTHORIZED'",
            (str(exec_id),),
        )
        conn.execute(
            """INSERT INTO execution_approvals(
                approval_id, project_key, run_id, approval_token, approved_finding_ids,
                base_commit, working_tree_hash, status, authorized_by, expires_at, execution_id
            ) VALUES(?, ?, ?, ?, ?, ?, ?, 'AUTHORIZED', ?, ?, ?)""",
            (
                approval_id,
                project_key,
                run_id,
                token,
                json.dumps(finding_ids),
                str(execution["base_commit"] or ""),
                str(execution["working_tree_hash"] or ""),
                authorized_by,
                expires_at,
                str(exec_id),
            ),
        )
        record_event(
            conn,
            "EXECUTION_RESUME_AUTHORIZED",
            project_key=project_key,
            run_id=run_id,
            details={
                "exec_id": str(exec_id),
                "approval_id": approval_id,
                "approved_finding_ids": finding_ids,
                "authorized_by": authorized_by,
                "expires_at": expires_at,
            },
            jsonl_path=jsonl_path,
        )
        conn.commit()
    job_id: str | None = None
    job_state: str | None = None
    # The job is looked up after the confirmation: the user's decision is what makes it worth requeueing, and a job
    # that appeared meanwhile is the one that holds the execution now.
    jobs = _active_execution_jobs(db_path, project_key)
    # Only the job that carries this execution may be requeued: another execution's job would resume that one.
    job_row = _job_carrying(jobs, exec_id)
    if job_row is not None:
        job_id = str(job_row["job_id"])
        requeued = queue.requeue(Path(db_path), job_id)
        if requeued is not None and str(requeued.get("state")) == queue.QUEUED:
            job_state = str(requeued["state"])
        else:
            # The job is not waiting for the user any more (it finished, or another Engine holds it): the
            # authorization this call just recorded is what the resume needs, so a job is enqueued below.
            job_id = None
    if job_id is None:
        # No job holds the execution any more (it failed, was cancelled, or the Engine lost it): the authorization
        # this call just recorded is what the resume needs, so the job that resumes it is enqueued here, exactly as
        # `execute-approved --background` enqueues one (ADR 0015 §3).
        enqueued = execution_kind.enqueue_execution_job(
            Path(db_path),
            Path(app_home),
            project_key=project_key,
            run_id=run_id,
            approval_id=approval_id,
            trigger=str(trigger),
            exec_id=str(exec_id),
            ensure=ensure,
        )
        holder = str(enqueued.get("job_id") or "")
        holder_exec = str(
            ((enqueued.get("job") or {}).get("payload") or {}).get(execution_kind.EXEC_ID_KEY) or ""
        ).strip()
        if str(enqueued.get("status")) == "ALREADY_RUNNING" and holder_exec != str(exec_id):
            # The project's dedupe key is one execution at a time, and another execution holds it: the Engine would
            # run that one, never this resume. The approval just recorded stays, so the user can clear the holder
            # and run the command again.
            raise ResumeBlocked(_resume_blocked_message(exec_id, project_key, holder))
        job_id = holder or None
        job_state = str((enqueued.get("job") or {}).get("state") or "") or None
    return {
        "exec_id": str(exec_id),
        "project_key": project_key,
        "run_id": run_id,
        "approval_id": approval_id,
        "approved_finding_ids": finding_ids,
        "expires_at": expires_at,
        "job_id": job_id,
        "job_state": job_state,
        "next_step": (
            f"The Engine resumes execution {exec_id} as soon as it runs: agimaestro engine start."
            if job_id is not None
            else f"No execution job could be enqueued for {exec_id}; run `agimaestro execute-approved --background`."
        ),
    }
