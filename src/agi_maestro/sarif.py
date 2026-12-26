"""SARIF 2.1.0 export of an audit run (ADR 0016 §1).

One document, one SARIF ``run`` per audit run: the catalog checks that have findings become the driver's rules, and
the findings become the results. The defects (E1-E3) are always there; the advisories (E4) only when the caller asks
for them, as ``kind: informational`` results at ``level: note``.

- **The location.** A finding with a file gets a ``physicalLocation``: the repository-relative path with forward
  slashes and the line range. A finding without one has no ``locations`` and carries
  ``properties.scope = "repository"``, so a consumer (and the upload) can treat it apart.
- **The fingerprint.** ``partialFingerprints["agimaestro/v1"]`` is the finding's own fingerprint, which the database
  keeps stable across runs (``UNIQUE(project_key, fingerprint)``), so code scanning tracks a finding across audits.
- **The suppressions.** A dismissed or suppressed finding is not left out: it carries a SARIF ``suppressions`` entry
  with the reason the decision recorded.
- **The rejected findings.** A finding the second-pass verifier falsified (``verification_status`` or ``lifecycle``
  ``REJECTED``) is not a result: the review report leaves it out of its active defects, and so does the document.
- **The redaction.** Every message and every property string goes through
  :func:`agi_maestro.redaction.redact_report_text`, and a ``SEC-SECRETS`` finding never carries its evidence quote:
  only its rule, a message without the quote, and its location.
- **The determinism.** The results are ordered by severity, then file, line and finding id, and the document holds no
  timestamp but the run's own, so two builds of the same run are byte-identical after
  ``json.dumps(..., sort_keys=True)``.

The upload is never automatic. :func:`preflight_upload` checks everything GitHub needs before a byte is sent, and
:func:`upload_sarif` sends the gzipped, base64 document through ``gh api``. The CLI owns the human gate (a terminal
and a typed confirmation); nothing here is reachable from MCP or the HTTP API. A ``[host/]owner/name`` slug is parsed
once (:func:`parse_repository_slug`), so a GitHub Enterprise host reaches ``gh`` as ``--hostname`` and never as part
of the API path.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from agi_maestro import __version__, osplatform
from agi_maestro.audit_catalog import CatalogError, check_by_id
from agi_maestro.audit_scope import DEFAULT_BRANCH_NAMES
from agi_maestro.db import connect, normalize_rel_path
from agi_maestro.redaction import redact_report_text, redact_text

# The schema the documents validate against (ADR 0016 §1's gate); the program itself keeps no dependency.
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "AGI Maestro"
# The key of the finding's own fingerprint in `partialFingerprints`.
FINGERPRINT_KEY = "agimaestro/v1"
# `properties.scope` of a result that cites no file: code scanning needs a location, so the upload leaves it out.
REPOSITORY_SCOPE = "repository"
# A finding of this check never carries its evidence quote (ADR 0014 §3, ADR 0016 §1).
SECRETS_CHECK_ID = "SEC-SECRETS"
ADVISORY_EVIDENCE_CLASS = "E4"
E3_EVIDENCE_CLASS = "E3"
DEFAULT_EVIDENCE_CLASS = "E2"
LEGACY_CHECK_ID = "LEGACY"
# The lifecycles a decision closed: the finding stays in the document, with its suppression.
SUPPRESSED_LIFECYCLES = ("DISMISSED", "SUPPRESSED")
# The status and the lifecycle the second-pass verifier writes when it falsifies a finding: the review report leaves
# it out of its active defects, and so does the document.
REJECTED_STATUS = "REJECTED"
# CRITICAL and HIGH are errors, MEDIUM a warning, LOW and INFO a note (ADR 0016 §1).
SEVERITY_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
SEVERITY_ORDER = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}
UNKNOWN_SEVERITY_ORDER = len(SEVERITY_ORDER) + 1
# The `gh` calls of the upload: one timeout for every one of them, and the scope GitHub requires.
GH_TIMEOUT_SECONDS = 120
SECURITY_EVENTS_SCOPE = "security_events"
SARIF_UPLOAD_PATH = "repos/{repository_path}/code-scanning/sarifs"
# How many of the document's paths a confirmation names, and the credential the upload uses — by name only, because
# the token itself is the `gh` CLI's and never reaches the program (ADR 0019 §2.1, §2.4).
UPLOAD_PLAN_PATHS = 5
UPLOAD_CREDENTIAL = "the gh CLI's login"
# A repository slug is `owner/name` or `host/owner/name`, and each segment is checked before it reaches a `gh`
# argument or a path: `.` and `..` would climb out of `repos/`, and a character outside the set would change the
# argument. The host is held to `[A-Za-z0-9.-]`: a scheme or a port never belongs in a `gh` hostname.
REPOSITORY_SEGMENT_PATTERN = re.compile(r"[A-Za-z0-9_.-]+")
REPOSITORY_HOST_PATTERN = re.compile(r"[A-Za-z0-9.-]+")

# Test seam: the gh/git runner, as in `advisories` and `auto_delivery`.
Runner = Callable[[list[str], Path], subprocess.CompletedProcess]


class SarifError(RuntimeError):
    """The run cannot be exported: it does not exist, or its document cannot be built."""


class SarifUploadError(RuntimeError):
    """The upload was refused before anything was sent, or ``gh`` failed."""


def _default_runner(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=GH_TIMEOUT_SECONDS,
        stdin=subprocess.DEVNULL,
        **osplatform.no_window_kwargs(),
    )


RUN: Runner = _default_runner


# --- reading the run -------------------------------------------------------------------------------------------------


def _row_text(row: Any, key: str) -> str:
    """One text field of a row, whether it is a dict or a ``sqlite3.Row``; empty when it is absent or NULL."""
    try:
        return str(row[key] or "").strip()
    except (KeyError, IndexError, TypeError):
        return ""


def _row_int(row: Any, key: str) -> int | None:
    """One integer field of a row, whether it is a dict or a ``sqlite3.Row``; ``None`` when it is absent or NULL."""
    try:
        value = row[key]
    except (KeyError, IndexError, TypeError):
        return None
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _run_row(db_path: Path, run_id: str) -> dict[str, Any]:
    """One audit run, or :class:`SarifError` when the id names none."""
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (str(run_id),)).fetchone()
    if row is None:
        raise SarifError(f"Unknown audit run '{run_id}'.")
    return dict(row)


def _project_row(db_path: Path, project_key: str) -> dict[str, Any] | None:
    """The project of a run, or ``None`` when its row is gone."""
    with connect(db_path) as conn:
        row = conn.execute("SELECT * FROM projects WHERE project_key=?", (str(project_key),)).fetchone()
    return dict(row) if row is not None else None


def _snapshot_commit(db_path: Path, run_id: str) -> str:
    """The commit the run's snapshot pinned, when ``audit_runs.base_commit`` is empty."""
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT base_commit_sha FROM audit_snapshots WHERE run_id=?", (str(run_id),)
        ).fetchone()
    return _row_text(row, "base_commit_sha") if row is not None else ""


def _run_findings(db_path: Path, project_key: str, run_id: str) -> list[dict[str, Any]]:
    """The findings of one run: its own and the ones it last saw, as the review report lists them.

    A finding the second-pass verifier falsified is left out, as the review report leaves it out of its active
    defects (``verification.py`` writes both the status and the lifecycle when it rejects one). The active decision's
    note is read with the row, so a dismissed finding carries the reason the user gave without a second query per
    finding.
    """
    sql = """
        SELECT f.finding_id, f.project_key, f.run_id, f.last_seen_run_id, f.fingerprint, f.title, f.category,
               f.check_id, f.evidence_class, f.severity, f.confidence, f.file_path, f.symbol,
               f.line_start, f.line_end, f.evidence, f.impact, f.recommendation, f.lifecycle,
               f.verification_status, f.repro_json, f.dismissed_reason, f.merge_method,
               f.suppression_rule_id,
               (
                   SELECT d.decision FROM decisions d
                   WHERE d.finding_id = f.finding_id AND d.superseded = 0
                   ORDER BY d.decision_id DESC LIMIT 1
               ) AS active_decision,
               (
                   SELECT d.note FROM decisions d
                   WHERE d.finding_id = f.finding_id AND d.superseded = 0
                   ORDER BY d.decision_id DESC LIMIT 1
               ) AS decision_note
        FROM findings f
        WHERE f.project_key = ? AND (f.run_id = ? OR f.last_seen_run_id = ?)
          AND f.merged_into_finding_id IS NULL
    """
    with connect(db_path) as conn:
        rows = [dict(row) for row in conn.execute(sql, (project_key, run_id, run_id)).fetchall()]
    rows = [row for row in rows if not _is_rejected(row)]
    # Runtime evidence (ADR 0016 §3): the count and last seen time of the signatures that map to each location.
    from agi_maestro.runtime_signals import usage as runtime_usage

    runtime_usage.attach_runtime_seen(db_path, project_key, rows)
    return rows


def _is_rejected(finding: Any) -> bool:
    """Whether the second-pass verifier falsified the finding: the review report leaves it out of its active defects."""
    return (
        _row_text(finding, "verification_status").upper() == REJECTED_STATUS
        or _row_text(finding, "lifecycle").upper() == REJECTED_STATUS
    )


# --- the document ----------------------------------------------------------------------------------------------------


def _check_id(finding: Any) -> str:
    """The finding's catalog check; ``LEGACY`` for a row written before the catalog existed."""
    return _row_text(finding, "check_id") or LEGACY_CHECK_ID


def _evidence_class(finding: Any) -> str:
    """The finding's evidence class; ``E2`` for a row written before the classes existed."""
    return (_row_text(finding, "evidence_class") or DEFAULT_EVIDENCE_CLASS).upper()


def _level_for(severity: Any) -> str:
    """The SARIF level of a severity: CRITICAL/HIGH error, MEDIUM warning, LOW/INFO note."""
    return SEVERITY_LEVELS.get(str(severity or "").strip().upper(), "warning")


def _severity_rank(severity: Any) -> int:
    return SEVERITY_ORDER.get(str(severity or "").strip().upper(), UNKNOWN_SEVERITY_ORDER)


def _sort_key(finding: Any) -> tuple[int, str, int, str]:
    """Severity, then file, line and finding id: the one order two builds of a run share."""
    return (
        _severity_rank(_row_text(finding, "severity")),
        normalize_rel_path(_row_text(finding, "file_path")),
        _row_int(finding, "line_start") or 0,
        _row_text(finding, "finding_id"),
    )


def _rule_for(check_id: str, findings: Sequence[Any]) -> dict[str, Any]:
    """One driver rule: the catalog check's id, name and help, with the level of its worst finding.

    A check the catalog does not know (``LEGACY``, or an id a newer catalog dropped) still gets a rule, so every
    result's ``ruleId`` names one: it says plainly that the installation has no description for it.
    """
    level = _level_for(min((_row_text(f, "severity") for f in findings), key=_severity_rank, default=""))
    try:
        check = check_by_id(check_id)
    except CatalogError:
        check = None
    if check is None:
        return {
            "id": check_id,
            "name": check_id,
            "shortDescription": {"text": redact_report_text(f"Findings recorded under check {check_id}")},
            "help": {
                "text": redact_report_text(
                    "This check is not in the audit catalog of this installation, so it has no description."
                )
            },
            "defaultConfiguration": {"level": level},
        }
    title = redact_report_text(str(check.get("title") or check_id))
    focus = redact_report_text(str(check.get("focus") or title))
    return {
        "id": check_id,
        "name": title,
        "shortDescription": {"text": title},
        "help": {"text": focus},
        "defaultConfiguration": {"level": level},
    }


def _rules_for(findings: Sequence[Any]) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """The rules of the checks that have findings, by check id, and each one's index."""
    by_check: dict[str, list[Any]] = {}
    for finding in findings:
        by_check.setdefault(_check_id(finding), []).append(finding)
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    for position, check_id in enumerate(sorted(by_check)):
        index[check_id] = position
        rules.append(_rule_for(check_id, by_check[check_id]))
    return rules, index


def _message_text(finding: Any) -> str:
    """The result's message: the title and the impact, and never the evidence quote of a secret.

    A ``SEC-SECRETS`` finding carries its title alone: the quote is the secret itself, and the report's redaction
    cannot be relied on to recognise every shape a credential takes (ADR 0016 §1).
    """
    title = _row_text(finding, "title")
    if _check_id(finding).upper() == SECRETS_CHECK_ID:
        return redact_report_text(title)
    impact = _row_text(finding, "impact")
    if not impact or impact == title:
        return redact_report_text(title)
    separator = "" if title.endswith((".", "!", "?")) else "."
    return redact_report_text(f"{title}{separator} {impact}")


def _location(finding: Any) -> dict[str, Any] | None:
    """The finding's ``physicalLocation``, or ``None`` when it cites no file."""
    path = normalize_rel_path(_row_text(finding, "file_path"))
    if not path:
        return None
    physical: dict[str, Any] = {"artifactLocation": {"uri": path}}
    start = _row_int(finding, "line_start")
    if start is not None:
        region: dict[str, Any] = {"startLine": max(1, start)}
        end = _row_int(finding, "line_end")
        if end is not None and end >= max(1, start):
            region["endLine"] = end
        physical["region"] = region
    return {"physicalLocation": physical}


def _repro_of(finding: Any) -> dict[str, Any]:
    """The finding's pinned repro record (``repro_json``), or an empty mapping when it has none."""
    raw = _row_text(finding, "repro_json")
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _runtime_seen_text(evidence: dict[str, Any]) -> str:
    """The runtime evidence of a result as one property string (ADR 0016 §3)."""
    from agi_maestro.runtime_signals.usage import runtime_seen_text

    return runtime_seen_text(evidence)


def _runtime_watch_text(watch: dict[str, Any]) -> str:
    """The after-deploy watch of a result as one property string (ADR 0016 §3)."""
    from agi_maestro.runtime_signals.usage import watch_text

    return watch_text(watch)


def _properties(finding: Any) -> dict[str, Any]:
    """The result's properties: the check, the class, the confidence, the status, the id and the E3 repro."""
    properties: dict[str, Any] = {
        "check_id": _check_id(finding),
        "evidence_class": _evidence_class(finding),
        "confidence": _row_text(finding, "confidence"),
        "verification_status": _row_text(finding, "verification_status"),
        "finding_id": _row_text(finding, "finding_id"),
    }
    # The merge (ADR 0016 §4): which method matched the finding to its other sources, so a consumer can tell a
    # cross-source dedup from a drifted fingerprint.
    merge_method = _row_text(finding, "merge_method")
    if merge_method:
        properties["merge_method"] = merge_method
    # Runtime evidence (ADR 0016 §3): the count and the last seen time of the signatures that map to this location.
    runtime_seen = finding.get("runtime_seen") if isinstance(finding, dict) else None
    if isinstance(runtime_seen, dict) and runtime_seen:
        properties["runtime_seen"] = _runtime_seen_text(runtime_seen)
    runtime_watch = finding.get("runtime_watch") if isinstance(finding, dict) else None
    if isinstance(runtime_watch, dict) and runtime_watch:
        properties["runtime_watch"] = _runtime_watch_text(runtime_watch)
    if not normalize_rel_path(_row_text(finding, "file_path")):
        properties["scope"] = REPOSITORY_SCOPE
    if _evidence_class(finding) == E3_EVIDENCE_CLASS:
        repro = _repro_of(finding)
        path = str(repro.get("path") or "").strip()
        digest = str(repro.get("hash") or "").strip()
        if path:
            properties["repro_path"] = path
        if digest:
            properties["repro_hash"] = digest
    return {key: redact_report_text(value) for key, value in properties.items()}


def _suppression(finding: Any) -> dict[str, Any] | None:
    """The SARIF suppression of a dismissed or suppressed finding, with the reason the decision recorded.

    A finding a learning rule suppressed names the rule in its justification (ADR 0016 §5), so a reader of the SARIF
    document can find the pattern and undo it with ``agimaestro learning undo <rule_id>``.
    """
    lifecycle = _row_text(finding, "lifecycle").upper()
    if lifecycle not in SUPPRESSED_LIFECYCLES:
        return None
    rule_id = _row_text(finding, "suppression_rule_id").strip()
    reason = _row_text(finding, "decision_note") or _row_text(finding, "dismissed_reason")
    if lifecycle == "SUPPRESSED" and rule_id:
        # The learning rule is the reason, whatever a decision note says: the finding was never dismissed.
        reason = f"suppressed by learning rule {rule_id} (undo: agimaestro learning undo {rule_id})"
    if not reason:
        decision = _row_text(finding, "active_decision").upper()
        if decision:
            reason = f"dismissed by the user ({decision})"
        else:
            reason = "suppressed" if lifecycle == "SUPPRESSED" else "dismissed by the user"
    return {"kind": "external", "status": "accepted", "justification": redact_report_text(reason)}


def _result_for(finding: Any, rule_index: dict[str, int]) -> dict[str, Any]:
    """One SARIF result for one finding."""
    check_id = _check_id(finding)
    result: dict[str, Any] = {
        "ruleId": check_id,
        "ruleIndex": rule_index[check_id],
        "level": _level_for(_row_text(finding, "severity")),
        "message": {"text": _message_text(finding)},
        "partialFingerprints": {FINGERPRINT_KEY: _row_text(finding, "fingerprint")},
        "properties": _properties(finding),
    }
    if _evidence_class(finding) == ADVISORY_EVIDENCE_CLASS:
        # An advisory is an opinion with a direction, never a defect: informational, and never an error.
        result["kind"] = "informational"
        result["level"] = "note"
    location = _location(finding)
    if location is not None:
        result["locations"] = [location]
    suppression = _suppression(finding)
    if suppression is not None:
        result["suppressions"] = [suppression]
    return result


def build_sarif(db_path: Path, run_id: str, *, include_advisories: bool = False) -> dict[str, Any]:
    """The SARIF 2.1.0 document of one audit run (ADR 0016 §1).

    The defects (E1-E3) are always included; the advisories (E4) only with ``include_advisories``. Every finding
    appears exactly once, in one deterministic order, and the document holds no timestamp but the run's own, so two
    builds of the same run are byte-identical after ``json.dumps(..., sort_keys=True)``.
    """
    run = _run_row(db_path, run_id)
    project_key = _row_text(run, "project_key")
    findings = _run_findings(db_path, project_key, _row_text(run, "run_id"))
    selected = [
        finding
        for finding in findings
        if include_advisories or _evidence_class(finding) != ADVISORY_EVIDENCE_CLASS
    ]
    selected.sort(key=_sort_key)
    rules, rule_index = _rules_for(selected)
    results = [_result_for(finding, rule_index) for finding in selected]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "run_id": redact_report_text(_row_text(run, "run_id")),
                    "project_key": redact_report_text(project_key),
                    "status": redact_report_text(_row_text(run, "status")),
                    "started_at": redact_report_text(_row_text(run, "started_at")),
                    "finished_at": redact_report_text(_row_text(run, "finished_at")),
                    "base_commit": redact_report_text(_row_text(run, "base_commit")),
                    "profile": redact_report_text(_row_text(run, "profile")),
                    "include_advisories": bool(include_advisories),
                    "result_count": len(results),
                },
            }
        ],
    }


# --- the upload ------------------------------------------------------------------------------------------------------


def _slug_refusal(value: str) -> str:
    """The one message a refused slug gets, whatever segment failed."""
    return f"'{value}' is not a GitHub repository slug (owner/name or host/owner/name)."


def _valid_segment(segment: str, pattern: re.Pattern[str]) -> bool:
    """Whether one slug segment is safe: not empty, not `.` or `..`, no leading `-`, only the allowed characters."""
    return (
        bool(segment)
        and segment not in (".", "..")
        and not segment.startswith("-")
        and bool(pattern.fullmatch(segment))
    )


def parse_repository_slug(value: Any) -> tuple[str, str, str]:
    """``(host, owner, name)`` of a ``[host/]owner/name`` slug, or :class:`SarifUploadError`.

    The slug is parsed once, here, so no caller interpolates the raw text into a ``gh api`` path: a segment that is
    ``.``, ``..``, empty or outside ``[A-Za-z0-9_.-]`` would climb out of ``repos/`` or read as another argument, and
    the host is held to ``[A-Za-z0-9.-]`` so a scheme or a port never reaches ``--hostname``.
    """
    text = str(value or "")
    if not text or text != text.strip() or text.startswith("-"):
        raise SarifUploadError(_slug_refusal(text))
    parts = text.split("/")
    if len(parts) == 2:
        host, owner, name = "", parts[0], parts[1]
    elif len(parts) == 3:
        host, owner, name = parts
        if not _valid_segment(host, REPOSITORY_HOST_PATTERN):
            raise SarifUploadError(_slug_refusal(text))
    else:
        raise SarifUploadError(_slug_refusal(text))
    if not _valid_segment(owner, REPOSITORY_SEGMENT_PATTERN) or not _valid_segment(name, REPOSITORY_SEGMENT_PATTERN):
        raise SarifUploadError(_slug_refusal(text))
    return host, owner, name


def _host_flags(host: str) -> list[str]:
    """``--hostname <host>`` for a GitHub Enterprise host; nothing for github.com, which is ``gh``'s own default."""
    return ["--hostname", host] if host else []


def _gh_auth_status(runner: Runner, cwd: Path, host: str = "") -> tuple[bool, str]:
    """``gh auth status`` for the target host: whether ``gh`` is present and logged in, and its output.

    The output is scrubbed with :func:`agi_maestro.redaction.redact_text` before it leaves this function: a debug or
    auth error may quote a ``gho_``/``ghp_`` token or an ``Authorization`` header, and the caller puts it in an
    exception that reaches an HTTP answer (ADR 0019 §2.4).
    """
    try:
        res = runner(["gh", "auth", "status", *_host_flags(host)], cwd)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, redact_text(f"`gh` could not be run: {exc}")
    output = "\n".join(part for part in ((res.stdout or ""), (res.stderr or "")) if part).strip()
    if res.returncode != 0:
        return False, redact_text(f"`gh` is not logged in: {output[:300] or 'no output'}")
    return True, output


def _scopes_of(line: str) -> set[str]:
    """The scopes a ``Token scopes:`` line lists, lowercased and without their quotes."""
    raw = line.split(":", 1)[1] if ":" in line else ""
    return {part.strip().strip("'\"").lower() for part in raw.split(",") if part.strip()}


def _active_token_scopes(output: str) -> set[str]:
    """The scopes of the active account in ``gh auth status`` output, and nothing else.

    The output holds one block per account, and only the block whose ``Active account: true`` line names the login
    ``gh`` uses carries the scopes that matter: a scope named in another account's block, or anywhere else in the
    output, is not the login's. When the output names no active account at all (an older ``gh``), the first block's
    scopes are the only ones there are.
    """
    active: bool | None = None
    fallback: set[str] = set()
    for line in output.splitlines():
        text = line.strip()
        lowered = text.lower()
        if "logged in to" in lowered:
            # A new account block: the marker and the scopes that follow belong to this account alone.
            active = None
        elif "active account:" in lowered:
            active = lowered.rsplit(":", 1)[-1].strip() == "true"
        elif "token scopes:" in lowered:
            scopes = _scopes_of(text)
            if active:
                return scopes
            if active is None and not fallback:
                fallback = scopes
    return fallback


def _has_security_events_scope(output: str) -> bool:
    """Whether the active account's token carries the scope GitHub requires for a code scanning upload."""
    return SECURITY_EVENTS_SCOPE in _active_token_scopes(output)


def _repository_facts(runner: Runner, path: str, cwd: Path, host: str = "") -> tuple[bool, str, str]:
    """Whether GitHub accepts code scanning uploads for the repository, and its visibility when GitHub names it.

    ``public``, or private with Advanced Security, accepts an upload. The visibility is ``public``, ``private`` or
    empty when GitHub's answer does not name it, so a confirmation can say who sees the results without a second
    call (ADR 0019 §2.1).
    """
    display = f"{host}/{path}" if host else path
    try:
        res = runner(["gh", "api", f"repos/{path}", *_host_flags(host)], cwd)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, redact_text(f"`gh api repos/{path}` could not be run: {exc}"), ""
    if res.returncode != 0:
        detail = redact_text((res.stderr or res.stdout or "").strip()[:300])
        return False, f"`gh api repos/{path}` failed: {detail or 'no output'}", ""
    try:
        payload = json.loads(res.stdout or "{}")
    except ValueError as exc:
        return False, redact_text(f"`gh api repos/{path}` did not return JSON: {exc}"), ""
    if not isinstance(payload, dict):
        return False, f"`gh api repos/{path}` did not return a JSON object.", ""
    visibility = str(payload.get("visibility") or "").strip().lower()
    if visibility not in ("public", "private"):
        visibility = "private" if payload.get("private") is True else ""
    if payload.get("private") is False or visibility == "public":
        return True, "", "public"
    analysis = payload.get("security_and_analysis")
    advanced = analysis.get("advanced_security") if isinstance(analysis, dict) else None
    status = str((advanced or {}).get("status") or "").strip().lower() if isinstance(advanced, dict) else ""
    if status == "enabled":
        return True, "", visibility or "private"
    return False, (
        f"the repository '{display}' is private and GitHub Advanced Security is not enabled "
        f"(security_and_analysis.advanced_security.status = {status or 'absent'}); GitHub accepts code scanning "
        "uploads for public repositories and for private ones with Advanced Security"
    ), visibility or "private"


def _default_branch(repo: Path, runner: Runner) -> str | None:
    """The repository's default branch, read with the same runner as every other call.

    ``origin/HEAD`` when it resolves, else the first of ``main`` and ``master`` that exists locally or on the remote
    (the rule ``audit_scope.default_branch`` applies, routed through the runner so a test fakes every call).
    """
    try:
        res = runner(
            ["git", "-C", str(repo), "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"], repo
        )
    except (OSError, subprocess.SubprocessError):
        res = None
    if res is not None and res.returncode == 0:
        name = (res.stdout or "").strip()
        if name.startswith("origin/"):
            name = name[len("origin/"):]
        if name:
            return name
    for name in DEFAULT_BRANCH_NAMES:
        for ref in (f"refs/heads/{name}", f"refs/remotes/origin/{name}"):
            try:
                res = runner(["git", "-C", str(repo), "rev-parse", "--verify", "--quiet", ref], repo)
            except (OSError, subprocess.SubprocessError):
                continue
            if res.returncode == 0 and (res.stdout or "").strip():
                return name
    return None


def _current_branch(repo: Path, runner: Runner) -> str:
    """The branch the repository has checked out, or ``""`` (a detached HEAD, a git that cannot be run)."""
    try:
        res = runner(["git", "-C", str(repo), "rev-parse", "--abbrev-ref", "HEAD"], repo)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (res.stdout or "").strip() if res.returncode == 0 else ""


def _ref_containing(repo: Path, runner: Runner, sha: str, branch: str | None) -> str | None:
    """``refs/heads/<branch>`` of a local branch that contains ``sha``; ``None`` when git cannot answer.

    The run's ref used to be the default branch whatever branch the commit was on, so an audit of a feature branch was
    filed under ``main`` or rejected by GitHub. ``git for-each-ref --contains`` says which refs hold the commit: the
    default branch is kept when it does, else the checked-out branch, else the first one listed. ``""`` means no
    branch contains it at all, which the caller refuses; a failed command keeps the default branch, as before.
    """
    try:
        res = runner(
            ["git", "-C", str(repo), "for-each-ref", "--contains", str(sha), "--format=%(refname)",
             "refs/heads", "refs/remotes/origin"],
            repo,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    refs: list[str] = []
    for line in (res.stdout or "").splitlines():
        name = line.strip()
        if not name or name.endswith("/HEAD"):
            continue
        if name.startswith("refs/remotes/origin/"):
            name = "refs/heads/" + name[len("refs/remotes/origin/"):]
        if name.startswith("refs/heads/") and name not in refs:
            refs.append(name)
    if not refs:
        return ""
    if branch and f"refs/heads/{branch}" in refs:
        return f"refs/heads/{branch}"
    current = _current_branch(repo, runner)
    if current and f"refs/heads/{current}" in refs:
        return f"refs/heads/{current}"
    return refs[0]


def preflight_upload(
    db_path: Path,
    run_id: str,
    *,
    repo: str | None = None,
    runner: Runner | None = None,
) -> dict[str, Any]:
    """Everything the upload needs, checked before a byte is sent (ADR 0016 §1).

    Each refusal names its reason, and every refusal is collected before one error is raised, so the user sees all
    of them at once: ``gh`` present and logged in with the ``security_events`` scope of the active account for the
    target host, the repository public or private with GitHub Advanced Security, and the run's commit sha and ref
    known. Without ``--repo`` the repository is resolved first, and only when the project's repository directory
    exists, because its URL names the host whose login is checked: a failure to resolve is one more refusal, never an
    early abort.
    """
    from agi_maestro.advisories import AdvisoryExportError, resolve_repository_with_host

    gh = runner or RUN
    run = _run_row(db_path, run_id)
    project_key = _row_text(run, "project_key")
    project = _project_row(db_path, project_key)
    repo_text = _row_text(project, "repo_path") if project is not None else ""
    repo_path = Path(repo_text) if repo_text else None
    cwd = repo_path if repo_path is not None and repo_path.is_dir() else Path.cwd()

    repository = str(repo or "").strip()
    host = ""
    owner = ""
    name = ""
    repository_path = ""
    if repository:
        # A slug that is not `[host/]owner/name` is a usage error, refused before any `gh` call.
        host, owner, name = parse_repository_slug(repository)
        repository_path = f"{owner}/{name}"

    refusals: list[str] = []
    resolve_error = ""
    if not repository:
        # The repository's own URL names its host before the login is checked: `gh auth status` without one checks
        # github.com, so a user logged in to github.com and to an Enterprise host got the wrong one checked.
        if project is None:
            resolve_error = (
                f"the project '{project_key}' is not registered, so its repository is unknown; "
                "pass --repo <owner/name>"
            )
        elif repo_path is None or not repo_path.is_dir():
            resolve_error = (
                f"the project '{project_key}' has no repository directory, so its GitHub repository is unknown; "
                "pass --repo <owner/name>"
            )
        else:
            try:
                resolved = resolve_repository_with_host(repo_path, runner=gh)
                host, owner, name = parse_repository_slug(resolved)
            except (AdvisoryExportError, SarifUploadError) as exc:
                resolve_error = str(exc)
            else:
                repository = resolved
                repository_path = f"{owner}/{name}"

    logged_in, auth_output = _gh_auth_status(gh, cwd, host)
    scope_ok = False
    if not logged_in:
        refusals.append(auth_output)
    elif not _has_security_events_scope(auth_output):
        refresh = f"gh auth refresh -h {host} -s security_events" if host else "gh auth refresh -s security_events"
        refusals.append(
            f"the `gh` login for {host or 'github.com'} has no 'security_events' scope, which GitHub requires to "
            f"upload code scanning results; run `{refresh}`"
        )
    else:
        scope_ok = True
    if resolve_error:
        refusals.append(resolve_error)

    visibility = ""
    if scope_ok and repository_path:
        accepted, reason, visibility = _repository_facts(gh, repository_path, cwd, host)
        if not accepted:
            refusals.append(reason)

    commit_sha = _row_text(run, "base_commit") or _snapshot_commit(db_path, _row_text(run, "run_id"))
    if not commit_sha:
        refusals.append(
            "the run records no commit sha (audit_runs.base_commit and audit_snapshots.base_commit_sha are empty)"
        )
    ref = ""
    if repo_path is not None and repo_path.is_dir():
        branch = _default_branch(repo_path, gh)
        containing = _ref_containing(repo_path, gh, commit_sha, branch) if commit_sha else None
        # git could not list the refs holding the commit: the default branch is what the upload always named.
        ref = containing if containing is not None else (f"refs/heads/{branch}" if branch else "")
    if not ref:
        refusals.append(
            "the run's ref is unknown: no branch of the project's repository contains the run's commit, or the "
            "repository has no default branch to name in refs/heads/<branch>; run `git remote set-head origin -a` "
            "in the repository and try again"
        )
    if refusals:
        raise SarifUploadError("; ".join(refusals))
    return {
        "run_id": _row_text(run, "run_id"),
        "project_key": project_key,
        "repository": repository,
        "host": host,
        "owner": owner,
        "name": name,
        "repository_path": repository_path,
        "visibility": visibility,
        "commit_sha": commit_sha,
        "ref": ref,
        "repo_path": str(repo_path) if repo_path is not None else "",
    }


def _document_digest(document: Mapping[str, Any]) -> str:
    """The SHA-256 of a document exactly as it is sent: the payload a confirmation pins and the commit rechecks.

    Two builds of the same run are byte-identical (the module's determinism rule), so the digest is stable across the
    preview and the commit; a finding that changed between them changes it, and the commit is ``409 state_changed``
    instead of sending a document the owner never saw (ADR 0019 §2.1).
    """
    return hashlib.sha256(
        json.dumps(document, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def upload_plan(
    db_path: Path,
    run_id: str,
    *,
    repo: str | None = None,
    include_advisories: bool = False,
    runner: Runner | None = None,
) -> dict[str, Any]:
    """Everything the upload will send, as a confirmation names it, without sending anything (ADR 0019 §2.1).

    The pre-flight's own answer plus the document's facts: how many results and rules it carries, how many files it
    names and the first few of them, and the credential the upload uses — the ``gh`` CLI's own login, by name, never
    its token. It is the one function the command's confirmation and the GUI's ``report.upload`` preview read, so the
    confirmation and the upload never disagree about what leaves the machine. Nothing is sent: the document is built
    in memory and the ``gh`` calls are the pre-flight's own reads.

    The counts are the ones :func:`upload_sarif` sends, not the ones the run holds: the document goes through
    :func:`without_repository_scope` first, exactly as the upload does, so a run whose findings all cite no location
    is confirmed as "0 results" and not as "N results" that never leave the machine. ``total_results`` is what the run
    held and ``repository_scope_results`` what stays local. ``digest`` is the SHA-256 of the document that is sent, so
    the preview token covers the whole payload and not only its counts, and ``document`` is that document itself, so
    the commit sends the one the owner confirmed instead of building a third copy.
    """
    preflight = preflight_upload(db_path, run_id, repo=repo, runner=runner)
    document = build_sarif(db_path, run_id, include_advisories=include_advisories)
    total = sum(len(run.get("results") or []) for run in document.get("runs") or [] if isinstance(run, dict))
    uploaded, dropped = without_repository_scope(document)
    runs = [run for run in uploaded.get("runs") or [] if isinstance(run, dict)]
    results = [result for run in runs for result in run.get("results") or [] if isinstance(result, dict)]
    rules: list[Any] = []
    for run in runs:
        tool = run.get("tool") if isinstance(run.get("tool"), dict) else {}
        driver = tool.get("driver") if isinstance(tool.get("driver"), dict) else {}
        rules.extend(rule for rule in driver.get("rules") or [] if isinstance(rule, dict))
    paths: list[str] = []
    for result in results:
        for location in result.get("locations") or []:
            physical = location.get("physicalLocation") if isinstance(location, dict) else None
            artifact = physical.get("artifactLocation") if isinstance(physical, dict) else None
            uri = str((artifact or {}).get("uri") or "").strip() if isinstance(artifact, dict) else ""
            if uri and uri not in paths:
                paths.append(uri)
    return {
        **preflight,
        "include_advisories": bool(include_advisories),
        "results": len(results),
        "total_results": total,
        "repository_scope_results": dropped,
        "rules": len(rules),
        "files": len(paths),
        "paths": paths[:UPLOAD_PLAN_PATHS],
        "credential": UPLOAD_CREDENTIAL,
        "digest": _document_digest(uploaded),
        "document": document,
    }


def without_repository_scope(document: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """The document without its repository-level results, and how many were left out.

    Code scanning needs a location, so a result that carries ``properties.scope = "repository"`` is not part of the
    uploaded copy; the caller reports the count (ADR 0016 §1). A run's ``properties.result_count`` is the number of
    results it carries, so the copy updates it: the uploaded document never claims a result it does not hold.
    """
    runs: list[dict[str, Any]] = []
    dropped = 0
    for run in document.get("runs") or []:
        if not isinstance(run, dict):
            continue
        results: list[Any] = []
        for result in run.get("results") or []:
            properties = result.get("properties") if isinstance(result, dict) else None
            if isinstance(properties, dict) and properties.get("scope") == REPOSITORY_SCOPE:
                dropped += 1
                continue
            results.append(result)
        copy = {**run, "results": results}
        properties = run.get("properties")
        if isinstance(properties, dict) and "result_count" in properties:
            copy["properties"] = {**properties, "result_count": len(results)}
        runs.append(copy)
    return {**document, "runs": runs}, dropped


def upload_sarif(
    db_path: Path,
    run_id: str,
    *,
    preflight: dict[str, Any],
    include_advisories: bool = False,
    runner: Runner | None = None,
    document: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Send the run's SARIF document to GitHub code scanning through ``gh api`` (ADR 0016 §1).

    The caller owns the human gate and passes the :func:`preflight_upload` answer it confirmed, so nothing here can
    send a document the user did not see. ``document`` is the one the confirmation read (:func:`upload_plan`'s own),
    so the commit sends exactly what was confirmed instead of building a third copy; without it the document is built
    here. The document is gzipped and base64-encoded, and its repository-level results are left out and counted:
    ``results`` is what was sent, ``total_results`` what the run held, and ``repository_scope_results`` what was left
    out.
    """
    gh = runner or RUN
    if document is None:
        document = build_sarif(db_path, run_id, include_advisories=include_advisories)
    total = sum(len(run.get("results") or []) for run in document.get("runs") or [] if isinstance(run, dict))
    uploaded, dropped = without_repository_scope(document)
    sent = sum(len(run.get("results") or []) for run in uploaded.get("runs") or [] if isinstance(run, dict))
    payload = base64.b64encode(
        gzip.compress(
            json.dumps(uploaded, ensure_ascii=False, sort_keys=True).encode("utf-8"), mtime=0
        )
    ).decode("ascii")
    repository = str(preflight["repository"])
    host = str(preflight.get("host") or "")
    repository_path = str(preflight["repository_path"])
    body = {"commit_sha": str(preflight["commit_sha"]), "ref": str(preflight["ref"]), "sarif": payload}
    cwd = Path(str(preflight.get("repo_path") or "")) if preflight.get("repo_path") else Path.cwd()
    if not cwd.is_dir():
        cwd = Path.cwd()
    # The body goes through a file (`--input`), never the command line: a base64 document of a large run exceeds
    # the Windows command-line limit. The file lives only for the call.
    handle, body_path = tempfile.mkstemp(prefix="agimaestro-sarif-", suffix=".json")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            json.dump(body, stream)
        cmd = [
            "gh", "api", "-X", "POST", SARIF_UPLOAD_PATH.format(repository_path=repository_path),
            "-H", "Accept: application/vnd.github+json", "--input", body_path, *_host_flags(host),
        ]
        try:
            res = gh(cmd, cwd)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SarifUploadError(redact_text(f"`gh api` could not be run: {exc}")) from exc
    finally:
        try:
            os.unlink(body_path)
        except OSError:
            pass
    if res.returncode != 0:
        detail = redact_text((res.stderr or res.stdout or "").strip()[:300])
        raise SarifUploadError(f"`gh api` refused the upload: {detail or 'no output'}")
    try:
        answer = json.loads(res.stdout or "{}")
    except ValueError:
        answer = {}
    if not isinstance(answer, dict):
        answer = {}
    return {
        "status": "UPLOADED",
        "run_id": str(preflight["run_id"]),
        "project_key": str(preflight["project_key"]),
        "repository": repository,
        "commit_sha": str(preflight["commit_sha"]),
        "ref": str(preflight["ref"]),
        "upload_id": answer.get("id"),
        "url": answer.get("url"),
        "results": sent,
        "total_results": total,
        "repository_scope_results": dropped,
    }
