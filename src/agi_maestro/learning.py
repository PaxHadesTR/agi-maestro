"""Learning from decisions: the channel, the patterns, the ranking, the suppression and the routing (ADR 0016 §5).

The program learns from the human decisions it already stores. This module owns the three parts of §5 that change
what the user sees without a prompt: **the ranking**, **the automatic suppression** and **the routing**.

**The channel.** ``decisions.channel`` says where a decision came from, and the server sets it from the calling
context, never from the caller's arguments:

- ``terminal``: the CLI, in an interactive terminal (stdin and stdout are TTYs);
- ``chat``: a registered MCP chat client, from the token's client kind;
- ``advisor``: the advisor's own short-lived ``advisor-session`` token;
- ``policy``: the auto-apply policy's own decisions;
- ``unknown``: everything else, including a CLI without a terminal and a row written before the column existed.

Learning counts only ``terminal`` and ``chat``, and never a ``LEGACY-*`` check.

**A pattern.** A pattern is ``(project, check id, exact file path, similar-finding group)``: never a glob over many
files. The group reuses §4's similarity: a finding joins an existing pattern's group when its similarity to the
pattern's exemplar is at or above the active provider's threshold, and the group id is recorded on the rule. The
exemplar text is :func:`agi_maestro.similarity.finding_text` without a repository, so it is the title, the check and
the file: a code change never moves a pattern's group.

**The rule.** A pattern is suppressed automatically when the user dismissed matching findings at least
:data:`MIN_DISMISSALS` times over at least :data:`MIN_RUNS` distinct runs and never applied one, counting only the
learning channels. A rule expires after :data:`RULE_EXPIRY_DAYS` days without a new matching dismissal. ``undo``
tombstones the pattern, so the same dismissals never learn it again.

**Applying a rule.** At finalization, after the merge pass, a new finding matching an active rule is still created,
with lifecycle ``SUPPRESSED`` and ``suppression_rule_id``. These are never suppressed automatically: any
``SEC-SECRETS`` finding, any CRITICAL, any HIGH of a ``SEC-*`` check or of ``INFRA-CI-SECURITY``, a finding with
runtime signals, and a finding of a check a rubric added, enabled or supplied text for (``findings.rubric_source``).
A finding the same finalization reopened because its code changed materially stays open for that run: the rule may
suppress it again only after a new matching dismissal by a human, never on the evidence it just lost.
``[learning] auto_suppress`` (default true, a strict boolean) turns the whole thing off.

**The switch.** ``[learning] auto_suppress`` is the default; ``agimaestro learning disable`` stores the answer in the
program's own ``app_settings`` table, globally or for one project, and ``learning enable`` clears it. A stored answer
wins over the file, so a human's terminal command is never undone by editing ``config.toml``.

**The ranking.** A finding's learned score is the smoothed rate at which the user applied its check and its
similar-finding group: ``(applies + a·p) / (applies + dismissals + a)``. ``p`` is the global prior over every
project's decisions for the check, and it applies alone until the project has :data:`RANK_MIN_PROJECT_DECISIONS`
decisions for that check; after that the project's own rate takes over. The score orders the findings inside their
severity band and never across one, so a CRITICAL finding and a finding with runtime signals stay in their band. It
is exposed as ``learned_rank`` on every listed finding, with its basis and its sample counts.

**The routing.** Verified-fix success is aggregated by check family and writer model from
``finding_repair_records``: every distinct writer that attempted a repair is a sample of it, a success only for the
final writer of a verified fix. A pair with at least :data:`MIN_ROUTING_SAMPLES` samples and a positive success rate
orders the repair candidates: a higher success rate first, while a measured 0%, a tie and an unmeasured pair keep the
routing decision's order. It is a measurement, never a ban: no candidate is removed.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Collection, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agi_maestro import similarity
from agi_maestro.db import connect, normalize_rel_path, record_event

# --- the channel --------------------------------------------------------------------------------------------------

CHANNEL_TERMINAL = "terminal"
CHANNEL_CHAT = "chat"
CHANNEL_GUI = "gui"
CHANNEL_ADVISOR = "advisor"
CHANNEL_POLICY = "policy"
CHANNEL_UNKNOWN = "unknown"
CHANNELS: tuple[str, ...] = (
    CHANNEL_TERMINAL,
    CHANNEL_CHAT,
    CHANNEL_GUI,
    CHANNEL_ADVISOR,
    CHANNEL_POLICY,
    CHANNEL_UNKNOWN,
)
# The channels learning counts (ADR 0016 §5, amended by ADR 0018 §3): a human's decision, from a terminal, confirmed
# in a chat, or made in the GUI with the GUI password where the decision is critical.
LEARNING_CHANNELS: frozenset[str] = frozenset({CHANNEL_TERMINAL, CHANNEL_CHAT, CHANNEL_GUI})

# The client kind of the advisor's own short-lived token (`advisor.ADVISOR_SESSION_KIND`), kept here so this module
# never imports the advisor's launch machinery.
ADVISOR_SESSION_KIND = "advisor-session"
# The client kind of the short-lived token one GUI panel turn gives the advisor (`mcp_auth.PANEL_KIND`, ADR 0018 §4):
# the panel is a second place to talk to the same advisor, so its decisions are the advisor's channel too. The
# card-enabled acting turn's token (`mcp_auth.PANEL_CARD_KIND`, ADR 0019 §3.3) is the same panel, so it is the same
# channel.
PANEL_SESSION_KIND = "advisor-panel"
PANEL_CARD_SESSION_KIND = "advisor-panel-cards"
# The role a process the program started as the advisor carries (`advisor.ENV_ROLE` and `advisor.ROLE_ADVISOR`), kept
# here for the same reason: the advisor's CLI runs in the foreground terminal, so its TTYs say nothing about who is
# typing.
ROLE_ENV = "AGI_MAESTRO_ROLE"
ROLE_ADVISOR = "advisor"

# --- the rule -----------------------------------------------------------------------------------------------------

MIN_DISMISSALS = 3
MIN_RUNS = 2
RULE_EXPIRY_DAYS = 90

LIFECYCLE_SUPPRESSED = "SUPPRESSED"
# The lifecycles a rule never touches: a human already decided, or the row is gone.
RULE_BLOCKED_LIFECYCLES: frozenset[str] = frozenset(
    {"DISMISSED", "DEFERRED", "SKIPPED", "RESOLVED", "ARCHIVED", "REJECTED", LIFECYCLE_SUPPRESSED}
)

RULE_STATE_ACTIVE = "ACTIVE"
RULE_STATE_UNDONE = "UNDONE"
RULE_STATES: tuple[str, ...] = (RULE_STATE_ACTIVE, RULE_STATE_UNDONE)

# --- the protected classes ----------------------------------------------------------------------------------------

SECRET_CHECK = "SEC-SECRETS"
SEC_PREFIX = "SEC-"
CI_SECURITY_CHECK = "INFRA-CI-SECURITY"
CRITICAL_SEVERITY = "CRITICAL"
HIGH_SEVERITY = "HIGH"
LEGACY_CHECK_PREFIX = "LEGACY"

# --- the ranking --------------------------------------------------------------------------------------------------

# The smoothing constant of the learned score: a check with no history sits at the prior, and a handful of decisions
# moves the score only part of the way to the observed rate.
RANK_PRIOR_ALPHA = 5.0
# The project's decisions for a check after which its own rate replaces the global prior (ADR 0016 §5).
RANK_MIN_PROJECT_DECISIONS = 10
# The prior a check with no decision anywhere starts from: no information, so neither applied nor dismissed.
DEFAULT_PRIOR = 0.5
BASIS_PROJECT = "project"
BASIS_GLOBAL = "global"
RANK_BASES: tuple[str, ...] = (BASIS_PROJECT, BASIS_GLOBAL)

# --- the routing --------------------------------------------------------------------------------------------------

# The samples a (check family, writer model) pair needs before its success rate orders the repair candidates.
MIN_ROUTING_SAMPLES = 5
# The repair status that counts as a verified fix (`finding_repair_records.status`).
ROUTING_VERIFIED_STATUS = "VERIFIED"

# --- the switch ---------------------------------------------------------------------------------------------------

LEARNING_SECTION = "learning"
AUTO_SUPPRESS_KEY = "auto_suppress"
LEARNING_SETTINGS: tuple[str, ...] = (AUTO_SUPPRESS_KEY,)
DEFAULT_AUTO_SUPPRESS = True
# The `app_settings` keys the stored answer lives under: the global one, and one per project.
AUTO_SUPPRESS_SETTING = "learning_auto_suppress"
AUTO_SUPPRESS_PROJECT_SETTING = "learning_auto_suppress:"

# --- the events ---------------------------------------------------------------------------------------------------

RULE_CREATED_EVENT = "LEARNING_RULE_CREATED"
RULE_UPDATED_EVENT = "LEARNING_RULE_UPDATED"
RULE_UNDONE_EVENT = "LEARNING_RULE_UNDONE"
FINDINGS_SUPPRESSED_EVENT = "FINDINGS_SUPPRESSED"
AUTO_SUPPRESS_CHANGED_EVENT = "LEARNING_AUTO_SUPPRESS_CHANGED"

# The command that undoes a rule, named in the report and in the SARIF justification.
UNDO_COMMAND = "agimaestro learning undo"


# --- the clock ----------------------------------------------------------------------------------------------------


def _moment(now: Any = None) -> datetime:
    """The module's clock: the given instant, or now, always aware UTC."""
    from agi_maestro.engine import jobs

    return (jobs.parse_timestamp(now) or jobs.utcnow()).astimezone(timezone.utc)


def _stamp(value: Any) -> str:
    """A time in the one format the database compares: UTC, ISO 8601, microseconds."""
    from agi_maestro.engine import jobs

    return str(jobs.stamp(value))


# --- the channel --------------------------------------------------------------------------------------------------


def normalize_channel(value: Any) -> str:
    """A stored channel; an unknown value is a ``ValueError``, never silently stored as ``unknown``.

    ``save_decisions`` calls this, so a caller that passes a typo learns about it instead of writing a row learning
    would silently ignore.
    """
    text = str(value or "").strip().lower()
    if text not in CHANNELS:
        raise ValueError(f"Unknown decision channel {value!r}: use one of {', '.join(CHANNELS)}.")
    return text


def channel_for_cli(*, stdin: Any = None, stdout: Any = None) -> str:
    """The CLI's channel: ``advisor`` under the advisor role, ``terminal`` when both streams are a TTY, else ``unknown``.

    A CLI without a terminal is a script or a headless agent, not a human's decision, so learning ignores it. The
    advisor's own CLI runs in the foreground terminal with both TTYs attached, so the role is checked first: a
    decision typed into the advisor session is the advisor's, never a human's (ADR 0016 §5). The streams are
    parameters so a test never needs a real terminal.
    """
    import os
    import sys

    if os.environ.get(ROLE_ENV, "").strip().lower() == ROLE_ADVISOR:
        return CHANNEL_ADVISOR
    in_stream = sys.stdin if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    try:
        interactive = bool(in_stream.isatty() and out_stream.isatty())
    except (AttributeError, ValueError):
        return CHANNEL_UNKNOWN
    return CHANNEL_TERMINAL if interactive else CHANNEL_UNKNOWN


def channel_for_mcp_client(client: Mapping[str, Any] | None) -> str:
    """The MCP session's channel, from the token's client kind (ADR 0016 §5).

    The ``advisor-session`` token is ``advisor``, and so is the ``advisor-panel`` token of one GUI panel turn (ADR
    0018 §4): the panel is a second place to talk to the same advisor. Every other registered kind is a chat client,
    so ``chat``. A session without a client row (library use, or an unauthenticated one) is ``unknown``: it is not a
    human's decision, and learning ignores it.
    """
    if not client:
        return CHANNEL_UNKNOWN
    from agi_maestro import mcp_auth

    kind = str(client.get("kind") or "").strip().lower()
    if kind in (ADVISOR_SESSION_KIND, PANEL_SESSION_KIND, PANEL_CARD_SESSION_KIND):
        return CHANNEL_ADVISOR
    if kind in mcp_auth.CLIENT_KINDS:
        return CHANNEL_CHAT
    return CHANNEL_UNKNOWN


def channel_for_policy() -> str:
    """The auto-apply policy's own decisions are ``policy`` (ADR 0016 §5)."""
    return CHANNEL_POLICY


def channel_for_gui() -> str:
    """The GUI's own decisions are ``gui`` (ADR 0016 §5, amended by ADR 0018 §3).

    A decision made in the GUI is the owner's: the session proves someone signed in with the GUI password, and a
    critical decision asks for that password again. Learning therefore counts it exactly as it counts a terminal's.
    """
    return CHANNEL_GUI


# --- the switch ---------------------------------------------------------------------------------------------------


def learning_settings(config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The ``[learning]`` section, validated like ``[retention]`` (ADR 0016 §5).

    ``auto_suppress`` is a strict boolean. Anything else is a ``ValueError`` naming the key, and so is a key the
    section does not have: a typo or a string would otherwise silently keep the suppression on (or off) against what
    the user wrote.
    """
    from agi_maestro import paths

    cfg = config
    if cfg is None:
        cfg = paths.load_config()
    out: dict[str, Any] = {AUTO_SUPPRESS_KEY: DEFAULT_AUTO_SUPPRESS}
    if not isinstance(cfg, Mapping):
        return out
    node = cfg.get(LEARNING_SECTION)
    if node is None:
        return out
    if not isinstance(node, Mapping):
        raise ValueError(f"[{LEARNING_SECTION}] must be a table of settings, not {type(node).__name__}.")
    unknown = sorted(str(key) for key in node if str(key) not in LEARNING_SETTINGS)
    if unknown:
        raise ValueError(
            f"[{LEARNING_SECTION}] has an unknown key: {', '.join(unknown)}; "
            f"known keys: {', '.join(sorted(LEARNING_SETTINGS))}."
        )
    raw = node.get(AUTO_SUPPRESS_KEY, DEFAULT_AUTO_SUPPRESS)
    if not isinstance(raw, bool):
        raise ValueError(f"[{LEARNING_SECTION}] {AUTO_SUPPRESS_KEY} must be true or false, not {raw!r}.")
    out[AUTO_SUPPRESS_KEY] = bool(raw)
    return out


def _stored_switch(conn: Any, key: str) -> bool | None:
    """A stored switch, or ``None`` when nothing is stored (or the table cannot be read)."""
    try:
        row = conn.execute(
            "SELECT setting_value FROM app_settings WHERE setting_key=?", (key,)
        ).fetchone()
    except sqlite3.OperationalError:
        return None
    if row is None:
        return None
    value = str(row["setting_value"] or "").strip().lower()
    if value in ("1", "true", "on", "yes"):
        return True
    if value in ("0", "false", "off", "no"):
        return False
    return None


def auto_suppress_enabled(
    config: Mapping[str, Any] | None = None,
    *,
    conn: Any | None = None,
    project_key: str | None = None,
) -> bool:
    """Whether the automatic suppression is on, for one project or for every project (ADR 0016 §5).

    The precedence is the project's stored answer, then the global stored answer, then ``[learning] auto_suppress``,
    then the built-in default (on). A stored answer wins over the file because it is what a human typed in a terminal.
    """
    if conn is not None:
        if project_key:
            stored = _stored_switch(conn, AUTO_SUPPRESS_PROJECT_SETTING + str(project_key))
            if stored is not None:
                return stored
        stored = _stored_switch(conn, AUTO_SUPPRESS_SETTING)
        if stored is not None:
            return stored
    return bool(learning_settings(config)[AUTO_SUPPRESS_KEY])


def set_auto_suppress(conn: Any, *, enabled: bool, project_key: str | None = None) -> dict[str, Any]:
    """Store the switch, globally or for one project, and return what was written.

    ``enabled`` is a strict boolean: ``learning disable`` passes ``False``, ``learning enable`` ``True``. The row is
    the program's own (``app_settings``), never ``config.toml``: the program does not rewrite the user's file.
    """
    if not isinstance(enabled, bool):
        raise ValueError(f"the automatic suppression switch must be true or false, not {enabled!r}.")
    key = AUTO_SUPPRESS_PROJECT_SETTING + str(project_key) if project_key else AUTO_SUPPRESS_SETTING
    conn.execute(
        """INSERT INTO app_settings(setting_key, setting_value, updated_at)
           VALUES(?, ?, datetime('now'))
           ON CONFLICT(setting_key) DO UPDATE SET
               setting_value=excluded.setting_value,
               updated_at=excluded.updated_at""",
        (key, "true" if enabled else "false"),
    )
    return {"setting_key": key, "enabled": enabled, "project_key": project_key}


# --- the pattern --------------------------------------------------------------------------------------------------


def is_legacy_check(check_id: Any) -> bool:
    """Whether a check id is a ``LEGACY-*`` one: learning never counts those (ADR 0016 §5)."""
    return str(check_id or "").strip().upper().startswith(LEGACY_CHECK_PREFIX)


def group_id_for(provider: similarity.SimilarityProvider, text: str) -> str:
    """The group id of a pattern: a stable hash of the provider, its model and the exemplar text.

    The same exemplar always yields the same id, so a rule's group is reproducible across runs and machines; a
    different exemplar is a different group.
    """
    digest = hashlib.sha256(
        f"{provider.name}|{provider.model}|{text}".encode("utf-8")
    ).hexdigest()
    return f"GRP-{digest[:16]}"


def _threshold_of(provider: similarity.SimilarityProvider) -> float:
    """The similarity at or above which a finding joins a pattern's group: the provider's own threshold."""
    try:
        return float(getattr(provider, "threshold", similarity.MERGE_THRESHOLD))
    except (TypeError, ValueError):
        return similarity.MERGE_THRESHOLD


def pattern_text(
    finding: Mapping[str, Any], provider: similarity.SimilarityProvider | None = None
) -> str:
    """The text a pattern's exemplar is embedded as: the finding's title, check and file, never its snippet.

    :func:`agi_maestro.similarity.finding_text` without a repository gives exactly that, so a code change never moves
    a pattern's group and the same finding keeps matching its rule. A provider that sends its text off the machine
    (ADR 0021 §3) is given the outbound text instead — ``similarity.embedding_text`` is the one function that decides
    it, the same one the live merge and the re-embed use — so the cache key hashes exactly what was sent.
    """
    return similarity.embedding_text(finding, None, provider)


def protected_reason(finding: Mapping[str, Any], *, runtime_seen: Any = None) -> str | None:
    """Why a finding is never suppressed automatically, or ``None`` when it may be (ADR 0016 §5).

    The protected classes are any ``SEC-SECRETS`` finding, any CRITICAL, any HIGH of a ``SEC-*`` check or of
    ``INFRA-CI-SECURITY``, a finding with runtime signals, and a finding of a check a rubric added, enabled or
    supplied text for (``findings.rubric_source``).
    """
    check_id = str(finding.get("check_id") or "").strip().upper()
    severity = str(finding.get("severity") or "").strip().upper()
    if check_id == SECRET_CHECK:
        return "a SEC-SECRETS finding is never suppressed"
    if severity == CRITICAL_SEVERITY:
        return "a CRITICAL finding is never suppressed"
    if severity == HIGH_SEVERITY and (check_id.startswith(SEC_PREFIX) or check_id == CI_SECURITY_CHECK):
        return f"a HIGH {check_id} finding is never suppressed"
    if runtime_seen:
        return "a finding with runtime signals is never suppressed"
    rubric_source = str(finding.get("rubric_source") or "").strip()
    if rubric_source:
        return f"a check a {rubric_source} rubric added or enabled is never suppressed"
    return None


def _provider(
    conn: Any,
    provider: similarity.SimilarityProvider | None,
    project_key: str | None = None,
    *,
    home: Any = None,
) -> similarity.SimilarityProvider:
    """The active provider: the one the caller passed, else the one this project's run matches with (ADR 0016 §4).

    The stored choice is read through ``embedding_settings.provider_for_project``, so a project whose
    ``embeddings_remote`` is ``never`` never sends a finding's text to the remote provider (ADR 0021 §3). ``home`` is
    the data directory the remote provider's key file lives in: a caller that runs with one of its own (the Engine
    job's ``ctx.app_home``) passes it, so the key is read from the right place (ADR 0021 §5).
    """
    if provider is not None:
        return provider
    from agi_maestro import embedding_settings

    return embedding_settings.provider_for_project(conn, project_key, home=home)[0]


def _similarity(
    conn: Any, provider: similarity.SimilarityProvider, left: str, right: str
) -> float:
    """How similar two texts are, through §4's provider and its cache."""
    return similarity.similarity_with_cache(conn, provider, left, right)


# --- reading the rules --------------------------------------------------------------------------------------------


def _rule_rows(conn: Any, project_key: str | None) -> list[dict[str, Any]]:
    sql = "SELECT * FROM learning_rules"
    params: list[Any] = []
    if project_key:
        sql += " WHERE project_key=?"
        params.append(project_key)
    sql += " ORDER BY project_key, check_id, file_path, rule_id"
    return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _tombstone_rows(conn: Any, project_key: str | None) -> list[dict[str, Any]]:
    sql = "SELECT * FROM learning_tombstones"
    params: list[Any] = []
    if project_key:
        sql += " WHERE project_key=?"
        params.append(project_key)
    sql += " ORDER BY project_key, check_id, file_path, tombstone_id"
    return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _expires_at(rule: Mapping[str, Any]) -> str | None:
    """When a rule expires: 90 days after its last matching dismissal (ADR 0016 §5)."""
    from agi_maestro.engine import jobs

    last = jobs.parse_timestamp(rule.get("last_dismissed_at"))
    if last is None:
        return None
    return _stamp(last + timedelta(days=RULE_EXPIRY_DAYS))


def rule_is_expired(rule: Mapping[str, Any], *, now: Any = None) -> bool:
    """Whether a rule has gone 90 days without a new matching dismissal."""
    from agi_maestro.engine import jobs

    last = jobs.parse_timestamp(rule.get("last_dismissed_at"))
    if last is None:
        return True
    return _moment(now) >= last + timedelta(days=RULE_EXPIRY_DAYS)


def rule_is_active(rule: Mapping[str, Any], *, now: Any = None) -> bool:
    """Whether a rule suppresses: active state, enough dismissals over enough runs, never applied, not expired."""
    if str(rule.get("state") or RULE_STATE_ACTIVE) != RULE_STATE_ACTIVE:
        return False
    if int(rule.get("applies") or 0) > 0:
        return False
    if int(rule.get("dismissals") or 0) < MIN_DISMISSALS:
        return False
    if int(rule.get("runs") or 0) < MIN_RUNS:
        return False
    return not rule_is_expired(rule, now=now)


def _rule_document(rule: Mapping[str, Any], *, now: Any = None, suppressed: int = 0) -> dict[str, Any]:
    """One rule as every read surface shows it."""
    run_ids = _json_list(rule.get("run_ids_json"))
    return {
        "rule_id": str(rule.get("rule_id") or ""),
        "project_key": str(rule.get("project_key") or ""),
        "check_id": str(rule.get("check_id") or ""),
        "file_path": str(rule.get("file_path") or ""),
        "group_id": str(rule.get("group_id") or ""),
        "exemplar_finding_id": rule.get("exemplar_finding_id"),
        "provider": str(rule.get("provider") or ""),
        "model": str(rule.get("model") or ""),
        "threshold": float(rule.get("threshold") or 0.0),
        "dismissals": int(rule.get("dismissals") or 0),
        "runs": int(rule.get("runs") or 0),
        "applies": int(rule.get("applies") or 0),
        "run_ids": run_ids,
        "first_dismissed_at": rule.get("first_dismissed_at"),
        "last_dismissed_at": rule.get("last_dismissed_at"),
        "expires_at": _expires_at(rule),
        "expired": rule_is_expired(rule, now=now),
        "state": str(rule.get("state") or RULE_STATE_ACTIVE),
        "active": rule_is_active(rule, now=now),
        "suppressed_findings": int(suppressed),
        "undo_command": f"{UNDO_COMMAND} {rule.get('rule_id')}",
    }


def _json_list(raw: Any) -> list[str]:
    if not raw:
        return []
    try:
        data = json.loads(str(raw))
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [str(item) for item in data]


def rules_document(
    db_path: Path | str,
    *,
    project_key: str | None = None,
    now: Any = None,
    config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The read surface of the learning rules (ADR 0016 §5).

    ``agimaestro learning rules``, the MCP tool ``agimaestro_learning_rules`` and ``GET /api/v1/learning/rules`` all
    build from this one function, so the three never disagree. It is read-only: it writes nothing, and it never
    changes a rule's state. ``routing`` is :func:`routing_document`'s measurement, carried here so the three read
    surfaces show the rules and the routing table from one builder.
    """
    moment = _moment(now)
    notice = ""
    with connect(Path(db_path)) as conn:
        rules = _rule_rows(conn, project_key)
        tombstones = _tombstone_rows(conn, project_key)
        counts: dict[str, int] = {}
        for row in conn.execute(
            """SELECT suppression_rule_id, COUNT(*) AS total FROM findings
               WHERE suppression_rule_id IS NOT NULL AND lifecycle='SUPPRESSED'
               GROUP BY suppression_rule_id"""
        ).fetchall():
            counts[str(row["suppression_rule_id"])] = int(row["total"])
        try:
            enabled = auto_suppress_enabled(config, conn=conn, project_key=project_key)
        except ValueError as exc:
            # A `[learning]` section that cannot be read never breaks a read surface: the switch reads as off and the
            # document says why, so `status` and the three readers still answer.
            enabled = False
            notice = str(exc)
    documents = [
        _rule_document(rule, now=moment, suppressed=counts.get(str(rule.get("rule_id")), 0))
        for rule in rules
    ]
    return {
        "generated_at": moment.isoformat(),
        "project_key": project_key,
        "auto_suppress": {
            "enabled": enabled,
            "project_key": project_key,
            "notice": notice,
            "disable_command": "agimaestro learning disable"
            + (f" --project {project_key}" if project_key else ""),
        },
        "count": len(documents),
        "active_count": sum(1 for one in documents if one["active"]),
        "rules": documents,
        "tombstones": [
            {
                "tombstone_id": str(row.get("tombstone_id") or ""),
                "project_key": str(row.get("project_key") or ""),
                "check_id": str(row.get("check_id") or ""),
                "file_path": str(row.get("file_path") or ""),
                "group_id": str(row.get("group_id") or ""),
                "rule_id": row.get("rule_id"),
                "reason": row.get("reason"),
                "created_at": row.get("created_at"),
            }
            for row in tombstones
        ],
        "tombstone_count": len(tombstones),
        # The routing measurement of §5: the verified-fix success per check family and writer model, and the pairs
        # that are still under the minimum. It is a measurement, never a ban, so it sits beside the rules.
        "routing": routing_document(db_path, now=moment),
    }


# --- learning from the decisions ----------------------------------------------------------------------------------


def _decision_rows(conn: Any, project_key: str) -> list[dict[str, Any]]:
    """The project's non-superseded decisions of the learning channels, oldest first.

    The join reads the finding's own check, file and title, which is what a pattern is made of. A decision whose
    finding is gone is left out by the join.
    """
    placeholders = ", ".join("?" for _ in sorted(LEARNING_CHANNELS))
    rows = conn.execute(
        f"""SELECT d.decision_id, d.decision, d.run_id, d.created_at, d.channel,
                   f.finding_id, f.check_id, f.file_path, f.title, f.evidence,
                   f.line_start, f.line_end, f.severity, f.rubric_source
              FROM decisions d JOIN findings f ON f.finding_id = d.finding_id
             WHERE f.project_key=? AND d.superseded=0 AND d.channel IN ({placeholders})
             ORDER BY d.created_at, d.decision_id""",
        (project_key, *sorted(LEARNING_CHANNELS)),
    ).fetchall()
    return [dict(row) for row in rows]


def _matches(
    conn: Any,
    provider: similarity.SimilarityProvider,
    text: str,
    check_id: str,
    file_path: str,
    candidates: Sequence[Mapping[str, Any]],
) -> Mapping[str, Any] | None:
    """The first candidate of the same check and file that is the same pattern.

    The exact key is tried first: the same exemplar text, then the same group id. A match therefore never depends on
    the provider being up: a provider that cannot embed answers 0.0 for every pair, which is below every threshold,
    so only the exact key matches then. The similarity is what widens the group, and it is asked last.
    """
    same = [
        candidate
        for candidate in candidates
        if str(candidate.get("check_id") or "").strip().upper() == check_id
        and normalize_rel_path(str(candidate.get("file_path") or "")) == file_path
    ]
    if not same:
        return None
    for candidate in same:
        if str(candidate.get("exemplar_text") or "") == text:
            return candidate
    group_id = group_id_for(provider, text)
    for candidate in same:
        if str(candidate.get("group_id") or "") == group_id:
            return candidate
    threshold = _threshold_of(provider)
    for candidate in same:
        score = _similarity(conn, provider, text, str(candidate.get("exemplar_text") or ""))
        if score >= threshold:
            return candidate
    return None


def _empty_bucket() -> dict[str, Any]:
    """One pattern's counters: its dismissals, the runs they came from, its applies and its dismissal window."""
    return {"dismissals": 0, "runs": set(), "applies": 0, "first": None, "last": None}


def _insert_rule(
    conn: Any,
    *,
    project_key: str,
    pattern: Mapping[str, Any],
    provider: similarity.SimilarityProvider,
    moment: datetime,
) -> tuple[str, bool]:
    """Insert the rule of a pattern, or find the one its unique key already holds.

    ``INSERT ... ON CONFLICT DO NOTHING``: a pattern whose rule already exists (a replay, or a group the similarity
    widened onto a stored one) is never a crashing duplicate insert, which would roll the whole finalization back.
    Returns the rule id and whether this call created it.
    """
    rule_id = f"LRULE-{moment.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    cursor = conn.execute(
        """INSERT INTO learning_rules(
               rule_id, project_key, check_id, file_path, group_id, exemplar_text,
               exemplar_finding_id, provider, model, threshold, state, created_at, updated_at
           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
           ON CONFLICT(project_key, check_id, file_path, group_id) DO NOTHING""",
        (
            rule_id,
            project_key,
            str(pattern.get("check_id") or ""),
            str(pattern.get("file_path") or ""),
            str(pattern.get("group_id") or ""),
            str(pattern.get("exemplar_text") or ""),
            str(pattern.get("exemplar_finding_id") or ""),
            provider.name,
            provider.model,
            _threshold_of(provider),
            _stamp(moment),
            _stamp(moment),
        ),
    )
    if cursor.rowcount:
        return rule_id, True
    row = conn.execute(
        """SELECT rule_id FROM learning_rules
            WHERE project_key=? AND check_id=? AND file_path=? AND group_id=?""",
        (
            project_key,
            str(pattern.get("check_id") or ""),
            str(pattern.get("file_path") or ""),
            str(pattern.get("group_id") or ""),
        ),
    ).fetchone()
    return (str(row["rule_id"]) if row is not None else rule_id), False


def learn_from_decisions(
    conn: Any,
    *,
    project_key: str,
    provider: similarity.SimilarityProvider | None = None,
    now: Any = None,
    jsonl_path: Path | None = None,
    app_home: Path | None = None,
) -> dict[str, Any]:
    """Rebuild the project's patterns from its decision history (ADR 0016 §5).

    The replay is deterministic and idempotent: every rule's counters are recomputed from the decisions, never
    incremented, so running the pass twice gives the same rules. It is order-independent too: a pattern's decisions
    are counted first (its dismissals, the distinct runs they came from and its applies) and the pattern is decided
    afterwards, so an ``APPLY`` that precedes the first dismissal still stops the rule. Any ``APPLY`` ever means no
    suppression. A dismissal that matches no rule creates one, with the finding's own text as its exemplar and the
    group id recorded on it; a dismissal that matches a tombstone is never learned again.

    Only ``terminal`` and ``chat`` decisions count, and never a ``LEGACY-*`` check. A finding without an exact file
    path is not a pattern: a rule is never a glob over many files.
    """
    moment = _moment(now)
    active = _provider(conn, provider, project_key, home=app_home)
    rules = _rule_rows(conn, project_key)
    tombstones = _tombstone_rows(conn, project_key)
    # The patterns: one per stored rule, plus one per decision pattern that has no rule yet. A pattern without a
    # dismissal never becomes a rule (an APPLY alone has nothing to suppress), but it is still a pattern, so a
    # dismissal that comes after the APPLY counts it.
    patterns: list[dict[str, Any]] = []
    counters: dict[str, dict[str, Any]] = {}
    for rule in rules:
        key = str(rule.get("rule_id"))
        patterns.append({**dict(rule), "_key": key})
        counters[key] = _empty_bucket()
    created: list[str] = []
    applied: list[str] = []
    ignored: list[dict[str, Any]] = []

    for row in _decision_rows(conn, project_key):
        check_id = str(row.get("check_id") or "").strip().upper()
        file_path = normalize_rel_path(str(row.get("file_path") or ""))
        decision = str(row.get("decision") or "").strip().upper()
        if is_legacy_check(check_id):
            ignored.append({"finding_id": row.get("finding_id"), "reason": "LEGACY check"})
            continue
        if not file_path:
            ignored.append({"finding_id": row.get("finding_id"), "reason": "no exact file path"})
            continue
        if decision not in ("DISMISS", "APPLY"):
            # A defer or a skip is not a decision about the pattern: it neither counts nor creates one.
            continue
        text = pattern_text(row, active)
        if _matches(conn, active, text, check_id, file_path, tombstones) is not None:
            ignored.append({"finding_id": row.get("finding_id"), "reason": "tombstoned pattern"})
            continue
        pattern = _matches(conn, active, text, check_id, file_path, patterns)
        if pattern is None:
            key = f"NEW-{len(patterns)}"
            pattern = {
                "_key": key,
                "rule_id": None,
                "project_key": project_key,
                "check_id": check_id,
                "file_path": file_path,
                "group_id": group_id_for(active, text),
                "exemplar_text": text,
                "exemplar_finding_id": str(row.get("finding_id") or ""),
            }
            patterns.append(pattern)
            counters[key] = _empty_bucket()
        bucket = counters[str(pattern["_key"])]
        if decision == "DISMISS":
            bucket["dismissals"] += 1
            run_id = str(row.get("run_id") or "").strip()
            if run_id:
                bucket["runs"].add(run_id)
            stamp = _stamp(row.get("created_at") or moment)
            if bucket["first"] is None or stamp < bucket["first"]:
                bucket["first"] = stamp
            if bucket["last"] is None or stamp > bucket["last"]:
                bucket["last"] = stamp
        else:
            bucket["applies"] += 1

    updated: list[dict[str, Any]] = []
    for pattern in patterns:
        bucket = counters[str(pattern["_key"])]
        rule_id = str(pattern.get("rule_id") or "")
        if not rule_id:
            if int(bucket["dismissals"]) <= 0:
                continue
            rule_id, was_created = _insert_rule(
                conn, project_key=project_key, pattern=pattern, provider=active, moment=moment
            )
            if was_created:
                created.append(rule_id)
        run_ids = sorted(bucket["runs"])
        conn.execute(
            """UPDATE learning_rules
                  SET dismissals=?, runs=?, applies=?, run_ids_json=?,
                      first_dismissed_at=?, last_dismissed_at=?, updated_at=?
                WHERE rule_id=?""",
            (
                int(bucket["dismissals"]),
                len(run_ids),
                int(bucket["applies"]),
                json.dumps(run_ids),
                bucket["first"],
                bucket["last"],
                _stamp(moment),
                rule_id,
            ),
        )
        if int(bucket["applies"]) > 0 and rule_id not in applied:
            applied.append(rule_id)
        row = conn.execute("SELECT * FROM learning_rules WHERE rule_id=?", (rule_id,)).fetchone()
        if row is not None:
            updated.append(_rule_document(dict(row), now=moment))

    if created:
        record_event(
            conn,
            RULE_CREATED_EVENT,
            project_key=project_key,
            details={"provider": active.name, "model": active.model, "rule_ids": created},
            jsonl_path=jsonl_path,
        )
    if applied:
        record_event(
            conn,
            RULE_UPDATED_EVENT,
            project_key=project_key,
            details={"reason": "an APPLY decision stops the rule", "rule_ids": applied},
            jsonl_path=jsonl_path,
        )
    return {
        "project_key": project_key,
        "provider": active.name,
        "model": active.model,
        "threshold": _threshold_of(active),
        "created": created,
        "applied": applied,
        "ignored": ignored,
        "rules": updated,
    }


# --- applying a rule ----------------------------------------------------------------------------------------------


def _run_findings(conn: Any, project_key: str, audit_run_id: str) -> list[dict[str, Any]]:
    """The run's current findings: the ones it created and the ones it last saw, minus the merged-away rows."""
    rows = conn.execute(
        """SELECT * FROM findings
            WHERE project_key=? AND (run_id=? OR last_seen_run_id=?)
              AND merged_into_finding_id IS NULL
            ORDER BY finding_id""",
        (project_key, audit_run_id, audit_run_id),
    ).fetchall()
    return [dict(row) for row in rows]


def _history(conn: Any, finding: Mapping[str, Any], *, run_id: str | None, previous: str, new: str,
             reason: str, actor: str) -> None:
    conn.execute(
        """INSERT INTO finding_history(
               finding_id, project_key, run_id, from_lifecycle, to_lifecycle,
               actor, reason, evidence_hash, file_blob_hash
           ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            str(finding.get("finding_id") or ""),
            str(finding.get("project_key") or ""),
            run_id,
            previous,
            new,
            actor,
            reason,
            finding.get("evidence_hash"),
            finding.get("file_blob_hash"),
        ),
    )


# The reasons the canonical promotion writes when a material change reopens a finding (verification.py).
MATERIAL_CHANGE_REASONS: tuple[str, ...] = (
    "SUPPRESSED_REOPENED_MATERIAL_CHANGE",
    "DISMISSED_REOPENED_MATERIAL_CHANGE",
)


def _reopened_on_this_evidence(conn: Any, finding: Mapping[str, Any]) -> bool:
    """Whether a material change reopened this finding and no human dismissed it since (ADR 0016 §5).

    The promotion writes a history row when it reopens a SUPPRESSED or DISMISSED finding because the code changed.
    From then on the rule that suppressed the old one never suppresses it again on its own, whatever later evidence
    the finding carries (the code may change again before anyone looks): only a new dismissal by a human, made after
    that reopening, gives the pattern a say again.
    """
    finding_id = str(finding.get("finding_id") or "")
    if not finding_id:
        return False
    placeholders = ", ".join("?" for _ in MATERIAL_CHANGE_REASONS)
    reopened = conn.execute(
        f"""SELECT MAX(created_at) FROM finding_history
             WHERE finding_id=? AND reason IN ({placeholders})""",
        (finding_id, *MATERIAL_CHANGE_REASONS),
    ).fetchone()
    reopened_at = reopened[0] if reopened is not None else None
    if not reopened_at:
        return False
    counted = ", ".join("?" for _ in LEARNING_CHANNELS)
    dismissed_since = conn.execute(
        f"""SELECT 1 FROM decisions
             WHERE finding_id=? AND decision='DISMISS' AND channel IN ({counted})
               AND datetime(created_at) > datetime(?)
             LIMIT 1""",
        (finding_id, *LEARNING_CHANNELS, str(reopened_at)),
    ).fetchone()
    return dismissed_since is None


def apply_rules(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    provider: similarity.SimilarityProvider | None = None,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
    jsonl_path: Path | None = None,
    exclude_finding_ids: Collection[str] | None = None,
    app_home: Path | None = None,
) -> dict[str, Any]:
    """Suppress the run's findings that match an active rule (ADR 0016 §5).

    Runs at finalization, after the merge pass, inside the caller's transaction. A matching finding is still created:
    its lifecycle becomes ``SUPPRESSED``, ``suppression_rule_id`` names the rule and ``execution_eligible`` is 0. A
    finding a human already decided on is never touched, and neither is a protected class
    (:func:`protected_reason`). ``[learning] auto_suppress`` off means nothing is suppressed at all.

    ``exclude_finding_ids`` is the set of findings this finalization reopened because their code changed materially:
    they stay open for this run, so the rule that suppressed them never suppresses the same evidence again. The
    caller passes them; the result names them under ``reopened``.
    """
    moment = _moment(now)
    excluded = {str(one) for one in exclude_finding_ids or ()}
    try:
        enabled = auto_suppress_enabled(config, conn=conn, project_key=project_key)
    except ValueError as exc:
        # A `[learning]` section that cannot be read never blocks a finalization: the suppression stays off and the
        # reason is in the result, so the run's stats name it instead of the whole promotion failing.
        return {
            "enabled": False,
            "project_key": project_key,
            "run_id": audit_run_id,
            "suppressed": [],
            "count": 0,
            "protected": [],
            "reopened": [],
            "notice": f"the automatic suppression is off: {exc}",
        }
    if not enabled:
        return {
            "enabled": False,
            "project_key": project_key,
            "run_id": audit_run_id,
            "suppressed": [],
            "count": 0,
            "protected": [],
            "reopened": [],
        }
    active = _provider(conn, provider, project_key, home=app_home)
    rules = [
        rule for rule in _rule_rows(conn, project_key) if rule_is_active(rule, now=moment)
    ]
    if not rules:
        return {
            "enabled": True,
            "project_key": project_key,
            "run_id": audit_run_id,
            "provider": active.name,
            "model": active.model,
            "suppressed": [],
            "count": 0,
            "protected": [],
            "reopened": [],
        }
    from agi_maestro.runtime_signals import usage as runtime_usage

    findings = _run_findings(conn, project_key, audit_run_id)
    seen = runtime_usage.runtime_seen_for_findings(conn, project_key, findings)
    suppressed: list[dict[str, Any]] = []
    protected: list[dict[str, Any]] = []
    reopened: list[dict[str, Any]] = []
    for finding in findings:
        finding_id = str(finding.get("finding_id") or "")
        if finding_id in excluded:
            # A finding this finalization reopened on a material change stays open for this run (ADR 0016 §5): the
            # rule may suppress it again only after a new matching dismissal, never on the evidence it just lost.
            reopened.append({"finding_id": finding_id, "reason": "reopened by a material change in this run"})
            continue
        lifecycle = str(finding.get("lifecycle") or "").strip().upper()
        if lifecycle in RULE_BLOCKED_LIFECYCLES:
            continue
        reason = protected_reason(finding, runtime_seen=seen.get(finding_id))
        if reason is not None:
            protected.append({"finding_id": finding.get("finding_id"), "reason": reason})
            continue
        check_id = str(finding.get("check_id") or "").strip().upper()
        file_path = normalize_rel_path(str(finding.get("file_path") or ""))
        if not file_path:
            continue
        text = pattern_text(finding, active)
        rule = _matches(conn, active, text, check_id, file_path, rules)
        if rule is None:
            continue
        if _reopened_on_this_evidence(conn, finding):
            # The same rule, one run later: the evidence is still the one the reopen produced, so it stays open.
            reopened.append({"finding_id": finding_id, "reason": "reopened on this evidence by a material change"})
            continue
        rule_id = str(rule.get("rule_id"))
        conn.execute(
            """UPDATE findings
                  SET lifecycle=?, suppression_rule_id=?, execution_eligible=0, updated_at=CURRENT_TIMESTAMP
                WHERE finding_id=?""",
            (LIFECYCLE_SUPPRESSED, rule_id, finding_id),
        )
        _history(
            conn,
            finding,
            run_id=audit_run_id,
            previous=lifecycle,
            new=LIFECYCLE_SUPPRESSED,
            reason=f"LEARNING_RULE_SUPPRESSED: {rule_id}",
            actor="control-plane",
        )
        suppressed.append(
            {
                "finding_id": finding.get("finding_id"),
                "rule_id": rule_id,
                "check_id": check_id,
                "file_path": file_path,
            }
        )
    if suppressed:
        record_event(
            conn,
            FINDINGS_SUPPRESSED_EVENT,
            project_key=project_key,
            run_id=audit_run_id,
            details={
                "provider": active.name,
                "model": active.model,
                "suppressed": suppressed,
                "undo_command": UNDO_COMMAND,
            },
            jsonl_path=jsonl_path,
        )
    return {
        "enabled": True,
        "project_key": project_key,
        "run_id": audit_run_id,
        "provider": active.name,
        "model": active.model,
        "suppressed": suppressed,
        "count": len(suppressed),
        "protected": protected,
        "reopened": reopened,
    }


# --- ranking ------------------------------------------------------------------------------------------------------


def smoothed_rate(applies: Any, dismissals: Any, prior: Any, *, alpha: float = RANK_PRIOR_ALPHA) -> float:
    """The smoothed applied rate of a pattern: ``(applies + a·prior) / (applies + dismissals + a)``.

    ``prior`` is what the rate falls back to when there is no decision at all, and ``alpha`` is how many decisions it
    takes to move the rate halfway to the observed one. A negative count reads as zero and a prior outside ``[0, 1]``
    is clamped, so a caller can never produce a score outside the range the ordering expects.
    """
    a = max(0.0, float(alpha))
    p = min(1.0, max(0.0, float(prior)))
    applied = max(0, int(applies or 0))
    dismissed = max(0, int(dismissals or 0))
    denominator = applied + dismissed + a
    if denominator <= 0:
        return p
    return (applied + a * p) / denominator


def learned_rank(
    *,
    check_id: Any,
    applies: Any = 0,
    dismissals: Any = 0,
    project_applies: Any = 0,
    project_dismissals: Any = 0,
    global_applies: Any = 0,
    global_dismissals: Any = 0,
) -> dict[str, Any]:
    """The learned rank of one finding: its score, its basis and the counts the score was computed from.

    ``applies`` and ``dismissals`` are the finding's own pattern's counts (its check, its exact file and its
    similar-finding group); ``project_*`` are the project's counts for the check, and ``global_*`` every project's.
    The global prior applies alone until the project has :data:`RANK_MIN_PROJECT_DECISIONS` decisions for the check;
    from then on the project's own rate is the prior the pattern's counts are smoothed toward, so a pattern with no
    decision of its own still reads as its project's rate.
    """
    prior = smoothed_rate(global_applies, global_dismissals, DEFAULT_PRIOR)
    project_decisions = max(0, int(project_applies or 0)) + max(0, int(project_dismissals or 0))
    if project_decisions < RANK_MIN_PROJECT_DECISIONS:
        score = prior
        basis = BASIS_GLOBAL
    else:
        project_rate = smoothed_rate(project_applies, project_dismissals, prior)
        score = smoothed_rate(applies, dismissals, project_rate)
        basis = BASIS_PROJECT
    return {
        "check_id": str(check_id or "").strip().upper(),
        "score": round(score, 6),
        "basis": basis,
        "applies": max(0, int(applies or 0)),
        "dismissals": max(0, int(dismissals or 0)),
        "project_decisions": project_decisions,
        "global_applies": max(0, int(global_applies or 0)),
        "global_dismissals": max(0, int(global_dismissals or 0)),
        "prior": round(prior, 6),
        "min_project_decisions": RANK_MIN_PROJECT_DECISIONS,
    }


def _counts_from_rows(rows: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, int]]:
    """``{check_id: {"applies", "dismissals"}}`` from grouped decision rows; a ``LEGACY-*`` check never counts."""
    counts: dict[str, dict[str, int]] = {}
    for row in rows:
        check_id = str(row.get("check_id") or "").strip().upper()
        if not check_id or is_legacy_check(check_id):
            continue
        decision = str(row.get("decision") or "").strip().upper()
        if decision not in ("APPLY", "DISMISS"):
            continue
        bucket = counts.setdefault(check_id, {"applies": 0, "dismissals": 0})
        bucket["applies" if decision == "APPLY" else "dismissals"] += int(row.get("total") or 0)
    return counts


def _global_check_counts(conn: Any) -> dict[str, dict[str, int]]:
    """Every project's learning-channel decisions per check: the counts the global prior is computed from."""
    placeholders = ", ".join("?" for _ in sorted(LEARNING_CHANNELS))
    rows = conn.execute(
        f"""SELECT f.check_id AS check_id, d.decision AS decision, COUNT(*) AS total
              FROM decisions d JOIN findings f ON f.finding_id = d.finding_id
             WHERE d.superseded=0 AND d.channel IN ({placeholders})
             GROUP BY f.check_id, d.decision""",
        tuple(sorted(LEARNING_CHANNELS)),
    ).fetchall()
    return _counts_from_rows([dict(row) for row in rows])


def _project_check_counts(conn: Any, project_key: str) -> dict[str, dict[str, int]]:
    """One project's learning-channel decisions per check: the counts its own rate is computed from."""
    placeholders = ", ".join("?" for _ in sorted(LEARNING_CHANNELS))
    rows = conn.execute(
        f"""SELECT f.check_id AS check_id, d.decision AS decision, COUNT(*) AS total
              FROM decisions d JOIN findings f ON f.finding_id = d.finding_id
             WHERE f.project_key=? AND d.superseded=0 AND d.channel IN ({placeholders})
             GROUP BY f.check_id, d.decision""",
        (project_key, *sorted(LEARNING_CHANNELS)),
    ).fetchall()
    return _counts_from_rows([dict(row) for row in rows])


def _pattern_buckets(
    conn: Any,
    project_key: str,
    provider: similarity.SimilarityProvider,
    check_ids: Collection[str] | None = None,
) -> list[dict[str, Any]]:
    """The project's patterns from its learning-channel decisions: check, file, group, applies and dismissals.

    The buckets are built exactly as :func:`learn_from_decisions` builds its patterns, so a finding's score reads the
    same pattern its rule would: the same check, the same exact file and the same similar-finding group.
    ``check_ids`` limits the work to the checks a listing actually shows; a finding only ever reads its own check.
    """
    buckets: list[dict[str, Any]] = []
    for row in _decision_rows(conn, project_key):
        check_id = str(row.get("check_id") or "").strip().upper()
        if is_legacy_check(check_id):
            continue
        if check_ids is not None and check_id not in check_ids:
            continue
        file_path = normalize_rel_path(str(row.get("file_path") or ""))
        if not file_path:
            continue
        decision = str(row.get("decision") or "").strip().upper()
        if decision not in ("DISMISS", "APPLY"):
            continue
        text = pattern_text(row, provider)
        bucket = _matches(conn, provider, text, check_id, file_path, buckets)
        if bucket is None:
            bucket = {
                "check_id": check_id,
                "file_path": file_path,
                "group_id": group_id_for(provider, text),
                "exemplar_text": text,
                "applies": 0,
                "dismissals": 0,
            }
            buckets.append(bucket)
        bucket["applies" if decision == "APPLY" else "dismissals"] += 1
    return buckets


def learned_ranks(
    conn: Any,
    project_key: str,
    findings: Sequence[Mapping[str, Any]],
    *,
    provider: similarity.SimilarityProvider | None = None,
) -> dict[str, dict[str, Any]]:
    """``{finding_id: learned_rank}`` for the findings, from the project's history of their check and group.

    Only ``terminal`` and ``chat`` decisions count, and never a ``LEGACY-*`` check, exactly as the suppression does.
    A finding whose check has no decision anywhere reads as the default prior, so a project with no history keeps
    the order it had.
    """
    if not findings:
        return {}
    active = _provider(conn, provider, project_key)
    global_counts = _global_check_counts(conn)
    project_counts = _project_check_counts(conn, project_key)
    wanted = {
        str(finding.get("check_id") or "").strip().upper()
        for finding in findings
        if str(finding.get("check_id") or "").strip()
    }
    buckets = _pattern_buckets(conn, project_key, active, wanted)
    out: dict[str, dict[str, Any]] = {}
    for finding in findings:
        finding_id = str(finding.get("finding_id") or "")
        if not finding_id:
            continue
        check_id = str(finding.get("check_id") or "").strip().upper()
        file_path = normalize_rel_path(str(finding.get("file_path") or ""))
        applies = 0
        dismissals = 0
        if check_id and file_path and not is_legacy_check(check_id):
            bucket = _matches(conn, active, pattern_text(finding, active), check_id, file_path, buckets)
            if bucket is not None:
                applies = int(bucket["applies"])
                dismissals = int(bucket["dismissals"])
        project = project_counts.get(check_id) or {}
        everywhere = global_counts.get(check_id) or {}
        out[finding_id] = learned_rank(
            check_id=check_id,
            applies=applies,
            dismissals=dismissals,
            project_applies=project.get("applies", 0),
            project_dismissals=project.get("dismissals", 0),
            global_applies=everywhere.get("applies", 0),
            global_dismissals=everywhere.get("dismissals", 0),
        )
    return out


def attach_learned_rank(
    db_path: Path | str,
    project_key: str,
    findings: Sequence[dict[str, Any]],
    *,
    provider: similarity.SimilarityProvider | None = None,
) -> list[dict[str, Any]]:
    """Add ``learned_rank`` to every finding, in place (ADR 0016 §5, ranking).

    The findings listing, the review report and the MCP and API answers all read the same key, so what the user sees
    and what orders it never disagree.
    """
    if not findings:
        return list(findings)
    with connect(Path(db_path)) as conn:
        ranks = learned_ranks(conn, project_key, findings, provider=provider)
    for finding in findings:
        rank = ranks.get(str(finding.get("finding_id") or ""))
        if rank is not None:
            finding["learned_rank"] = rank
    return list(findings)


def _learned_score(finding: Mapping[str, Any]) -> float:
    """A finding's learned score, or the default prior when it carries none."""
    rank = finding.get("learned_rank")
    if not isinstance(rank, Mapping):
        return DEFAULT_PRIOR
    try:
        return float(rank.get("score"))
    except (TypeError, ValueError):
        return DEFAULT_PRIOR


def rank_order_key(finding: Mapping[str, Any]) -> tuple[int, float, int, int, str]:
    """The order of a findings listing: severity, the learned score, then §3's tie-breakers.

    The severity is the first key, so the learned score never crosses a severity band: a CRITICAL finding, and a
    finding with runtime signals, stay in their band whatever the history says. Inside the band a higher learned
    score comes first, and the rest is the existing order (confidence, runtime evidence, id), so the runtime boost of
    §3 stays a tiebreaker and only ever raises a finding's position.
    """
    from agi_maestro.runtime_signals import usage as runtime_usage

    severity_rank, confidence_rank, runtime_rank, finding_id = runtime_usage.finding_order_key(finding)
    return (severity_rank, -_learned_score(finding), confidence_rank, runtime_rank, finding_id)


# --- routing ------------------------------------------------------------------------------------------------------


def _normalized_ref(value: Any) -> str:
    """A writer ref as the routing table compares it: stripped and lower case (ADR 0016 §5).

    ``repair.ranked_refs`` lowercases every candidate through ``_qualified_ref``, while ``_outcome_writer`` and
    ``_escalation_refs`` keep the raw ``ModelInfo.ref``/``requested_model`` casing. A comparison that normalized only
    one side would split one model's samples in two and never match its candidate.
    """
    return str(value or "").strip().lower()


def _attempt_models(raw: Any) -> list[str]:
    """The models of a repair row's attempts, oldest first, normalized; a row that cannot be read has none."""
    if not raw:
        return []
    try:
        data = json.loads(str(raw))
    except (TypeError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [_normalized_ref(one.get("model")) for one in data if isinstance(one, Mapping)]


def _repair_writers(row: Mapping[str, Any]) -> list[str]:
    """Every distinct model that attempted a repair row, oldest first, normalized (ADR 0016 §5).

    A multi-candidate cycle attributes the row to every writer that actually ran, never to one of them: with
    candidates ``[A, B]``, a row where A exhausted its ``max_attempts`` and B then succeeded (or also failed) is a
    failure sample of A as well, so the first-ranked candidate accumulates its failures instead of keeping a 1.0 rate
    forever. The final writer is always one of them, and a row with no attempt recorded falls back to it.
    """
    writers: list[str] = []
    for model in _attempt_models(row.get("attempts_json")):
        if model and model not in writers:
            writers.append(model)
    final = _normalized_ref(row.get("final_writer"))
    if final and final not in writers:
        writers.append(final)
    return writers


def routing_pairs(conn: Any) -> list[dict[str, Any]]:
    """Verified-fix success per (check family, writer model) from ``finding_repair_records`` (ADR 0016 §5).

    One sample is one (repair row, writer) pair: every distinct model that attempted the repair in ``attempts_json``
    gets one, and a row with no attempt recorded falls back to its ``final_writer``. ``VERIFIED`` is a success for the
    final writer only; every other writer of the row, and every writer of a give-up, is a failure. The family is the
    finding's check family (:func:`agi_maestro.finding_merge.check_family`), so two checks of one family share their
    history. A pair under :data:`MIN_ROUTING_SAMPLES` samples is listed with ``measured`` false and never orders a
    candidate.
    """
    from agi_maestro.finding_merge import check_family

    rows = conn.execute(
        """SELECT r.status AS status, r.final_writer AS final_writer, r.attempts_json AS attempts_json,
                  f.check_id AS check_id
             FROM finding_repair_records r JOIN findings f ON f.finding_id = r.finding_id
            ORDER BY r.record_id"""
    ).fetchall()
    counts: dict[tuple[str, str], dict[str, int]] = {}
    for raw in rows:
        row = dict(raw)
        family = check_family(row.get("check_id"))
        if not family:
            continue
        verified = str(row.get("status") or "").strip().upper() == ROUTING_VERIFIED_STATUS
        final = _normalized_ref(row.get("final_writer"))
        for writer in _repair_writers(row):
            bucket = counts.setdefault((family, writer), {"samples": 0, "verified": 0})
            bucket["samples"] += 1
            if verified and writer == final:
                bucket["verified"] += 1
    pairs = [
        {
            "check_family": family,
            "writer": writer,
            "samples": bucket["samples"],
            "verified": bucket["verified"],
            "success_rate": round(bucket["verified"] / bucket["samples"], 6),
            "measured": bucket["samples"] >= MIN_ROUTING_SAMPLES,
        }
        for (family, writer), bucket in counts.items()
    ]
    pairs.sort(
        key=lambda one: (
            0 if one["measured"] else 1,
            -float(one["success_rate"]) if one["measured"] else 0.0,
            -int(one["samples"]),
            str(one["check_family"]),
            str(one["writer"]),
        )
    )
    return pairs


def routing_document(db_path: Path | str, *, now: Any = None) -> dict[str, Any]:
    """The read surface of the routing measurement (ADR 0016 §5).

    ``agimaestro learning rules``, the MCP tool ``agimaestro_learning_rules`` and ``GET /api/v1/learning/rules``
    carry it under ``routing``, so the three never disagree. It is read-only: it writes nothing.
    """
    moment = _moment(now)
    with connect(Path(db_path)) as conn:
        pairs = routing_pairs(conn)
    return {
        "generated_at": moment.isoformat(),
        "min_samples": MIN_ROUTING_SAMPLES,
        "count": len(pairs),
        "measured_count": sum(1 for one in pairs if one["measured"]),
        "pairs": pairs,
        "families": sorted({str(one["check_family"]) for one in pairs}),
        "writers": sorted({str(one["writer"]) for one in pairs}),
    }


def routing_preference(
    candidates: Sequence[str],
    family: str | None,
    pairs: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Reorder the repair candidates by their measured success on ``family`` (ADR 0016 §5, routing).

    A soft preference, never a ban: the same candidates, reordered. A candidate whose (family, writer) pair has at
    least :data:`MIN_ROUTING_SAMPLES` samples and a **positive** success rate moves ahead of one without, and a higher
    rate goes first; a measured 0%, a tie and every pair under the minimum keep the order the routing decision gave
    them, exactly as ``model_benchmarks.category_preference`` never lets a 0.0-measured candidate jump ahead of an
    unmeasured one. Writers are compared normalized (``strip().lower()``), because the routing decision's refs are
    lowercased while a repair record keeps the writer's raw casing.
    """
    if not family:
        return list(candidates)
    rates: dict[str, float] = {}
    for pair in pairs:
        if str(pair.get("check_family") or "") != str(family):
            continue
        if not bool(pair.get("measured")):
            continue
        writer = _normalized_ref(pair.get("writer"))
        if not writer:
            continue
        try:
            rates[writer] = float(pair.get("success_rate"))
        except (TypeError, ValueError):
            continue

    def rank(ref: str) -> tuple[int, float]:
        rate = rates.get(_normalized_ref(ref))
        return (0, -rate) if rate is not None and rate > 0 else (1, 0.0)

    return sorted(candidates, key=rank)


# --- undo ---------------------------------------------------------------------------------------------------------


def undo_rule(
    db_path: Path | str,
    rule_id: str,
    *,
    actor: str = "user",
    now: Any = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Undo one rule: tombstone its pattern and reopen its current findings at once (ADR 0016 §5).

    The rule's state becomes ``UNDONE`` and a tombstone records the pattern, so the same dismissals never learn it
    again. Every finding the rule currently suppresses goes back to ``OPEN`` with ``suppression_rule_id`` cleared and
    its execution eligibility restored from its own verification state, and each one gets a history row. An unknown
    rule is a ``ValueError``.
    """
    moment = _moment(now)
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM learning_rules WHERE rule_id=?", (str(rule_id),)).fetchone()
        if row is None:
            raise ValueError(f"Unknown learning rule '{rule_id}'.")
        rule = dict(row)
        conn.execute(
            "UPDATE learning_rules SET state=?, updated_at=? WHERE rule_id=?",
            (RULE_STATE_UNDONE, _stamp(moment), str(rule_id)),
        )
        tombstone_id = f"LTOMB-{moment.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
        conn.execute(
            """INSERT INTO learning_tombstones(
                   tombstone_id, project_key, check_id, file_path, group_id, exemplar_text, rule_id, reason,
                   created_at
               ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(project_key, check_id, file_path, group_id) DO UPDATE SET
                   rule_id=excluded.rule_id,
                   reason=excluded.reason""",
            (
                tombstone_id,
                str(rule.get("project_key") or ""),
                str(rule.get("check_id") or ""),
                str(rule.get("file_path") or ""),
                str(rule.get("group_id") or ""),
                str(rule.get("exemplar_text") or ""),
                str(rule_id),
                f"undone by {actor}",
                _stamp(moment),
            ),
        )
        stored = conn.execute(
            """SELECT tombstone_id FROM learning_tombstones
                WHERE project_key=? AND check_id=? AND file_path=? AND group_id=?""",
            (
                str(rule.get("project_key") or ""),
                str(rule.get("check_id") or ""),
                str(rule.get("file_path") or ""),
                str(rule.get("group_id") or ""),
            ),
        ).fetchone()
        if stored is not None:
            # A pattern undone twice keeps the tombstone it already had: the row is the record, not this call.
            tombstone_id = str(stored["tombstone_id"])
        rows = conn.execute(
            """SELECT * FROM findings
                WHERE suppression_rule_id=? AND lifecycle=?
                ORDER BY finding_id""",
            (str(rule_id), LIFECYCLE_SUPPRESSED),
        ).fetchall()
        reopened: list[str] = []
        for finding_row in rows:
            finding = dict(finding_row)
            eligible = (
                1
                if str(finding.get("verification_status") or "").upper() in ("VERIFIED", "CONFIRMED")
                and int(finding.get("remediation_safe") if finding.get("remediation_safe") is not None else 1) == 1
                and str(finding.get("evidence_class") or "E2").upper() != "E4"
                else 0
            )
            conn.execute(
                """UPDATE findings
                      SET lifecycle='OPEN', suppression_rule_id=NULL, execution_eligible=?,
                          updated_at=CURRENT_TIMESTAMP
                    WHERE finding_id=?""",
                (eligible, str(finding.get("finding_id") or "")),
            )
            _history(
                conn,
                finding,
                run_id=str(finding.get("last_seen_run_id") or finding.get("run_id") or "") or None,
                previous=LIFECYCLE_SUPPRESSED,
                new="OPEN",
                reason=f"LEARNING_RULE_UNDONE: {rule_id}",
                actor=actor,
            )
            reopened.append(str(finding.get("finding_id") or ""))
        record_event(
            conn,
            RULE_UNDONE_EVENT,
            project_key=str(rule.get("project_key") or ""),
            details={
                "rule_id": str(rule_id),
                "tombstone_id": tombstone_id,
                "reopened": reopened,
                "actor": actor,
            },
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return {
        "rule_id": str(rule_id),
        "project_key": str(rule.get("project_key") or ""),
        "state": RULE_STATE_UNDONE,
        "tombstone_id": tombstone_id,
        "reopened": reopened,
        "reopened_count": len(reopened),
    }


def disable(
    db_path: Path | str,
    *,
    project_key: str | None = None,
    enabled: bool = False,
    actor: str = "user",
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Turn the automatic suppression off (or back on) for one project or for every project.

    ``learning disable`` passes ``enabled=False``, ``learning enable`` ``True``. The answer is stored in the
    program's own ``app_settings`` table, so it survives a restart and wins over ``[learning] auto_suppress``.
    """
    with connect(Path(db_path)) as conn:
        written = set_auto_suppress(conn, enabled=enabled, project_key=project_key)
        record_event(
            conn,
            AUTO_SUPPRESS_CHANGED_EVENT,
            project_key=project_key,
            details={"enabled": enabled, "setting_key": written["setting_key"], "actor": actor},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return {
        "project_key": project_key,
        "enabled": enabled,
        "setting_key": written["setting_key"],
        "actor": actor,
    }
