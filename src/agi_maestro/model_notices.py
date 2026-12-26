"""AGI Maestro — model notices for the chat (stored in ``notification_outbox``).

The weekly model work (new models, measurements, automatic table changes, proposals that need the user) runs
unattended. Each outcome the user should hear about is stored as a notice; ``agimaestro_get_status`` returns the
recent ones and marks them delivered, so the agent tells the user once (``new: true``) and later calls still
show the history.

Since ADR 0015 §6 a notice is also a notification event: it goes through :func:`agi_maestro.notifications.notify`, so
it reaches the desktop and, when the user set one, the webhook — unless ``[notifications] events`` leaves its kind out
(``MEASURED`` is left out by default). The notice's own payload (the models, the changes, the command to run) is stored
next to the notification's title, ids and link, so ``recent_notices`` answers exactly what it always did.
"""

from __future__ import annotations

import json
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agi_maestro.db import connect

PROJECT_KEY = "_models"
KINDS = ("TABLE_CHANGED", "PROPOSAL_WAITING", "NEW_MODELS", "MODELS_REMOVED", "MEASURED", "MODEL_WITHDRAWN")
NOTICE_DAYS = 14

# The severity and the sentence each kind carries into the notification outbox (ADR 0015 §6). The sentence is the
# program's own English, never repository text.
NOTICE_SEVERITY: dict[str, str] = {
    "TABLE_CHANGED": "info",
    "PROPOSAL_WAITING": "warning",
    "NEW_MODELS": "info",
    "MODELS_REMOVED": "warning",
    "MEASURED": "info",
    "MODEL_WITHDRAWN": "warning",
}
NOTICE_TITLE: dict[str, str] = {
    "TABLE_CHANGED": "The routing table changed",
    "PROPOSAL_WAITING": "A routing proposal waits for your approval",
    "NEW_MODELS": "New models were added to the catalogue",
    "MODELS_REMOVED": "Models were removed from the catalogue",
    "MEASURED": "The new models were measured",
    "MODEL_WITHDRAWN": "A model was withdrawn",
}


def _notice_ids(payload: dict[str, Any]) -> dict[str, str]:
    """What makes two notices of one kind different: the models or the routing table version they name."""
    models = payload.get("models")
    if isinstance(models, (list, tuple)) and models:
        return {"models": ",".join(sorted(str(model) for model in models))}
    version = payload.get("version_id")
    if version:
        return {"version_id": str(version)}
    return {}


def add_notice(db_path: Path, kind: str, payload: dict[str, Any]) -> None:
    """Store one notice, and deliver it as a notification (ADR 0015 §6)."""
    if kind not in KINDS:
        raise ValueError(f"unknown notice kind {kind}")
    from agi_maestro import notifications

    notifications.notify(
        db_path,
        event=kind,
        project_key=PROJECT_KEY,
        severity=NOTICE_SEVERITY.get(kind, notifications.INFO),
        title=NOTICE_TITLE.get(kind, "A model notice"),
        ids=_notice_ids(payload),
        link=None,
        payload=payload,
    )


def recent_notices(db_path: Path | None, *, mark_delivered: bool = True, days: int = NOTICE_DAYS) -> list[dict[str, Any]]:
    if db_path is None or not Path(db_path).is_file():
        return []
    since = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with closing(connect(db_path)) as conn:
        rows = conn.execute(
            "SELECT notification_id, event_type, payload, status, created_at FROM notification_outbox "
            "WHERE project_key=? AND created_at>=? ORDER BY notification_id DESC LIMIT 20", (PROJECT_KEY, since),
        ).fetchall()
        pending = [r["notification_id"] for r in rows if r["status"] == "PENDING"]
        if mark_delivered and pending:
            conn.execute(f"UPDATE notification_outbox SET status='DELIVERED' WHERE notification_id IN "
                         f"({','.join('?' * len(pending))})", pending)
            conn.commit()
    out = []
    for r in rows:
        try:
            payload = json.loads(r["payload"])
        except ValueError:
            payload = {}
        out.append({"kind": r["event_type"], "created_at": r["created_at"], "new": r["status"] == "PENDING",
                    **payload})
    return out


def notices_from_sync(db_path: Path, result: dict[str, Any]) -> list[str]:
    """Store the notices a `models sync` result calls for; returns the kinds stored."""
    stored: list[str] = []
    added = [m.get("slug") if isinstance(m, dict) else m for m in (result.get("diff") or {}).get("added") or []]
    removed = [m.get("slug") if isinstance(m, dict) else m for m in (result.get("diff") or {}).get("removed") or []]
    meas = result.get("measurements") or {}
    if added:
        add_notice(db_path, "NEW_MODELS", {"models": added, "measured_now": sorted(meas.get("measured") or {}),
                                           "deferred": meas.get("deferred") or []})
        stored.append("NEW_MODELS")
    if removed:
        add_notice(db_path, "MODELS_REMOVED", {"models": removed})
        stored.append("MODELS_REMOVED")
    if meas.get("measured") and not added:
        add_notice(db_path, "MEASURED", {"models": sorted(meas["measured"]), "summary": meas.get("summary")})
        stored.append("MEASURED")
    auto = result.get("auto_approval") or {}
    proposal = result.get("proposal") or {}
    changes = [{k: r.get(k) for k in ("tier", "from", "to", "reason")}
               for r in proposal.get("rationale") or [] if r.get("changed")]
    if auto.get("status") == "APPROVED":
        from agi_maestro.model_routing_proposals import auto_approval_summary

        last = auto_approval_summary(db_path).get("last_auto_approval") or {}
        add_notice(db_path, "TABLE_CHANGED", {"version_id": auto.get("version_id"), "changes": changes,
                                              "undo_command": last.get("undo_command")})
        stored.append("TABLE_CHANGED")
    elif auto.get("status") in ("LEFT_FOR_USER", "OFF") and proposal.get("version_id"):
        add_notice(db_path, "PROPOSAL_WAITING", {
            "version_id": proposal["version_id"], "changes": changes, "reasons": auto.get("reasons") or [],
            "approve_command": f"agimaestro models proposal approve {proposal['version_id']}"})
        stored.append("PROPOSAL_WAITING")
    return stored
