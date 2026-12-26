"""The finding page's document: one finding with everything the GUI shows (ADR 0018 §2).

``GET /api/v1/findings/<id>`` answers this document. Its base is the finding exactly as
:func:`agi_maestro.review.list_project_findings` shapes it — the fields the MCP tool ``agimaestro_list_findings``
gives a finding, ``runtime_seen``/``runtime_watch`` and ``learned_rank`` included — so the list and the page can never
disagree about a field. On top of that base the page carries what a list row has no room for:

- ``evidence_sources``: the tool's hit (``tool_evidence_json``), the pinned repro (``repro_json``) and the benchmark
  measurement (``benchmark_evidence_json``), each as the stored object, empty when the finding has none;
- ``file_pointer``: the file, symbol and line range the finding points at, with the blob hash it was read from;
- ``decisions``: the finding's decision history, oldest first, each with its time, its actor, the actor's kind
  (``actor_kind``: the channel, or ``unknown`` for a row written before it), the channel itself (``channel``:
  ``terminal``, ``chat``, ``advisor``, ``gui`` or ``policy``, and null for a row recorded before channels existed)
  and its note;
- ``merges``: what the finding was merged into, how the merge matched, and every source it joined;
- ``repairs``: the finding's repair records, oldest first, with the attempts each one kept and the review that judged
  them;
- ``rechecks``: the tool, benchmark and UI rechecks those attempts recorded, with their result, oldest first.

Every list has a stable order (oldest first), so two reads of the same data answer the same document. Text that came
from a repository or a model is returned as data, never interpreted, and the free text of the extras is scrubbed with
:func:`agi_maestro.redaction.redact_text`, the redaction the other reads apply.

A finding that was merged into another is left out of the listing but still opens here: the page is where "merged
into" is read. A candidate finding that was never promoted opens too, with the extras empty: it has no decision, no
merge and no repair record yet.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from agi_maestro import learning, redaction
from agi_maestro.db import connect
from agi_maestro.review import canonical_finding_row, list_project_findings

# The rechecks a repair attempt records, in the order the page lists them (ADR 0014 §3, ADR 0017 §2, §3).
RECHECK_KINDS: tuple[str, ...] = ("tool", "benchmark", "ui")


class FindingNotFound(LookupError):
    """The id names no finding and no candidate finding: the API answers it as a ``404`` (ADR 0018 §2)."""


def finding_document(db_path: Path | str, finding_id: str) -> dict[str, Any]:
    """One finding with its evidence, history, merges, repairs, rechecks and file pointer (ADR 0018 §2).

    ``FindingNotFound`` is raised for an id that names nothing, so the caller answers ``404`` instead of an empty
    document. A candidate finding that was promoted answers the canonical finding it became.
    """
    db = Path(db_path)
    wanted = str(finding_id or "").strip()
    row = _finding_row(db, wanted)
    if row is None:
        return _candidate_document(db, wanted)
    project_key = str(row["project_key"])
    listed = list_project_findings(
        db,
        project_key=project_key,
        include_dismissed=True,
        include_candidates=True,
        finding_id=wanted,
        limit=1,
    )
    if listed:
        document = listed[0]
    else:
        # A finding merged into another is left out of the listing; the page still opens it.
        document = canonical_finding_row(db, wanted)
        if document is None:
            raise FindingNotFound(f"Unknown finding '{wanted}'.")
        _attach_runtime_and_rank(db, project_key, [document])
    document["evidence_sources"] = _evidence_sources(row)
    document["file_pointer"] = _file_pointer(row)
    document["decisions"] = _decisions(db, wanted)
    document["merges"] = _merges(row)
    document["repairs"] = _repairs(db, wanted)
    document["rechecks"] = _rechecks(document["repairs"])
    return document


# --- the base row ----------------------------------------------------------------------------------------------------

def _finding_row(db: Path, finding_id: str) -> dict[str, Any] | None:
    """The finding's own row, or ``None`` when the id names no canonical finding."""
    if not finding_id:
        return None
    with connect(db) as conn:
        row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    return dict(row) if row is not None else None


def _candidate_row(db: Path, candidate_id: str) -> dict[str, Any] | None:
    """A candidate finding's id, project and the canonical finding it was promoted to, or ``None``."""
    if not candidate_id:
        return None
    with connect(db) as conn:
        row = conn.execute(
            """SELECT candidate_finding_id, project_key, canonical_finding_id
                 FROM candidate_findings WHERE candidate_finding_id=?""",
            (candidate_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def _candidate_document(db: Path, candidate_id: str) -> dict[str, Any]:
    """A candidate finding's page: the listing's own fields, and no history it does not have yet."""
    row = _candidate_row(db, candidate_id)
    if row is None:
        raise FindingNotFound(f"Unknown finding '{candidate_id}'.")
    canonical = str(row.get("canonical_finding_id") or "").strip()
    if canonical:
        # The candidate was promoted: the page shows the finding it became.
        return finding_document(db, canonical)
    listed = list_project_findings(
        db,
        project_key=str(row["project_key"]),
        include_candidates=True,
        finding_id=candidate_id,
        limit=1,
    )
    if not listed:
        raise FindingNotFound(f"Unknown finding '{candidate_id}'.")
    document = listed[0]
    document["evidence_sources"] = {"tool": {}, "repro": {}, "benchmark": {}}
    document["file_pointer"] = _file_pointer(document)
    document["decisions"] = []
    document["merges"] = {"into": None, "method": "", "from": []}
    document["repairs"] = []
    document["rechecks"] = []
    return document


def _attach_runtime_and_rank(db: Path, project_key: str, findings: list[dict[str, Any]]) -> None:
    """The runtime evidence and the learned rank, from the same two readers the listing uses (ADR 0016 §3, §5)."""
    from agi_maestro.runtime_signals import usage as runtime_usage

    runtime_usage.attach_runtime_seen(db, project_key, findings)
    learning.attach_learned_rank(db, project_key, findings)


# --- the extras ------------------------------------------------------------------------------------------------------

def _evidence_sources(row: Mapping[str, Any]) -> dict[str, Any]:
    """The finding's evidence beyond its text: the tool's hit, the pinned repro and the benchmark measurement."""
    return {
        "tool": _json_object(row.get("tool_evidence_json")),
        "repro": _json_object(row.get("repro_json")),
        "benchmark": _json_object(row.get("benchmark_evidence_json")),
    }


def _file_pointer(row: Mapping[str, Any]) -> dict[str, Any]:
    """Where the finding points: the file, the symbol, the line range and the blob hash it was read from."""
    return {
        "path": row.get("file_path"),
        "symbol": row.get("symbol"),
        "line_start": row.get("line_start"),
        "line_end": row.get("line_end"),
        "blob_hash": row.get("file_blob_hash"),
    }


def _decisions(db: Path, finding_id: str) -> list[dict[str, Any]]:
    """The finding's decision history, oldest first, with the time, the actor, its kind, the channel and the note."""
    with connect(db) as conn:
        rows = conn.execute(
            """SELECT decision_id, run_id, decision, note, actor, channel, superseded, created_at
                 FROM decisions WHERE finding_id=? ORDER BY decision_id ASC""",
            (finding_id,),
        ).fetchall()
    return [
        {
            "decision_id": int(row["decision_id"]),
            "run_id": row["run_id"],
            "decision": str(row["decision"]),
            "note": _scrubbed(row["note"]),
            "actor": str(row["actor"] or ""),
            "actor_kind": _actor_kind(row["channel"]),
            "channel": _channel(row["channel"]),
            "superseded": bool(row["superseded"]),
            "created_at": row["created_at"],
        }
        for row in rows
    ]


def _actor_kind(channel: Any) -> str:
    """The kind of actor a decision came from: the stored channel, or ``unknown`` for a row written before it."""
    text = str(channel or "").strip().lower()
    return text if text in learning.CHANNELS else learning.CHANNEL_UNKNOWN


def _channel(channel: Any) -> str | None:
    """The channel a decision was recorded with, or ``None`` for a row written before channels existed."""
    text = str(channel or "").strip().lower()
    if not text or text == learning.CHANNEL_UNKNOWN:
        return None
    return text if text in learning.CHANNELS else None


def _merges(row: Mapping[str, Any]) -> dict[str, Any]:
    """What the finding was merged into, how the merge matched, and every source it joined (ADR 0016 §4)."""
    from agi_maestro import finding_merge

    return {
        "into": row.get("merged_into_finding_id"),
        "method": finding_merge.merge_method_of(row),
        "from": [_scrubbed_object(source) for source in finding_merge.merged_sources(row)],
    }


def _repairs(db: Path, finding_id: str) -> list[dict[str, Any]]:
    """The finding's repair records, oldest first, with the attempts each one kept and its review."""
    with connect(db) as conn:
        rows = conn.execute(
            """SELECT r.record_id, r.exec_id, r.status, r.attempts_json, r.final_writer, r.test_isolation,
                      r.reviewer, r.review_verdict, r.review_issues_json, r.review_independence, r.escalated,
                      r.e3_json, r.created_at, r.updated_at,
                      e.run_id AS exec_run_id, e.status AS exec_status,
                      e.started_at AS exec_started_at, e.finished_at AS exec_finished_at
                 FROM finding_repair_records r
                 LEFT JOIN execution_runs e ON e.exec_id = r.exec_id
                WHERE r.finding_id=? ORDER BY r.record_id ASC""",
            (finding_id,),
        ).fetchall()
    return [
        {
            "exec_id": str(row["exec_id"]),
            "status": str(row["status"] or ""),
            "final_writer": row["final_writer"],
            "test_isolation": row["test_isolation"],
            "attempts": [_scrubbed_object(attempt) for attempt in _json_list(row["attempts_json"])],
            "review": {
                "reviewer": row["reviewer"],
                "verdict": row["review_verdict"],
                "independence": row["review_independence"],
                "issues": [_scrubbed_object(issue) for issue in _json_list(row["review_issues_json"])],
            },
            "escalated": bool(row["escalated"]),
            "e3": _json_object(row["e3_json"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "execution": {
                "run_id": row["exec_run_id"],
                "status": row["exec_status"],
                "started_at": row["exec_started_at"],
                "finished_at": row["exec_finished_at"],
            },
        }
        for row in rows
    ]


def _rechecks(repairs: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The tool, benchmark and UI rechecks the repair attempts recorded, oldest first (ADR 0014 §3, ADR 0017 §2, §3).

    A recheck is kept on the attempt that ran it, so the page reads them from the attempts in the order the repair
    loop wrote them: the record's own order, then the attempt's number.
    """
    out: list[dict[str, Any]] = []
    for repair in repairs:
        for attempt in repair.get("attempts") or []:
            if not isinstance(attempt, Mapping):
                continue
            for kind in RECHECK_KINDS:
                status = str(attempt.get(f"{kind}_recheck") or "").strip()
                if not status:
                    continue
                detail = attempt.get(f"{kind}_recheck_detail")
                out.append(
                    {
                        "kind": kind,
                        "status": status,
                        "detail": _scrubbed_object(detail) if isinstance(detail, Mapping) else {},
                        "attempt": attempt.get("attempt"),
                        "exec_id": repair.get("exec_id"),
                        "at": repair.get("updated_at"),
                    }
                )
    return out


# --- small helpers ---------------------------------------------------------------------------------------------------

def _scrubbed(value: Any) -> str | None:
    """One free-text field, scrubbed, or ``None`` when it is absent."""
    if value is None:
        return None
    text = str(value)
    return redaction.redact_text(text) if text else None


def _scrubbed_object(value: Any) -> Any:
    """:func:`_scrubbed` applied to every string of a JSON-like structure, keys left alone."""
    if isinstance(value, str):
        return redaction.redact_text(value)
    if isinstance(value, Mapping):
        return {key: _scrubbed_object(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrubbed_object(item) for item in value]
    return value


def _json_object(raw: Any) -> dict[str, Any]:
    """A JSON object stored in a text column, or an empty mapping when it is absent or unreadable."""
    try:
        value = json.loads(str(raw or "{}"))
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _json_list(raw: Any) -> list[Any]:
    """A JSON array stored in a text column, or an empty list when it is absent or unreadable."""
    try:
        value = json.loads(str(raw or "[]"))
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []
