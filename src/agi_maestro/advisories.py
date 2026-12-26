"""Advisory issue export (ADR 0014 §3, step 6).

An advisory (E4) is never applied and never becomes an issue on its own: the user asks for it, in a terminal. This
module owns the query, the issue body and the ``gh`` call; the CLI owns the interactive confirmation, so nothing here
can run without a human.

The body is built only from program fields - the title, the check id and category, the location, the impact, the
recommendation, the run id and the fixed note - and every text field goes through
:func:`agi_maestro.redaction.redact_report_text`. Repository text never enters it beyond what the finding already
stores, and the finding's evidence quote is not part of it.

The command runner is a module-level seam (:data:`RUN`), so a test never calls ``gh``.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agi_maestro.redaction import redact_report_text, redact_text

# The one sentence every exported issue carries: an advisory is an opinion with a direction, not a defect.
ADVISORY_EXPORT_NOTE = "Exported by AGI Maestro from an advisory (E4); not verified as a defect."
GH_TIMEOUT_SECONDS = 120
# The labels every exported issue carries: the program's own, the kind of issue, and the advisory's severity. They are
# the program's fields, never repository text, and a confirmation names them before the issue is opened (ADR 0019 §2.1).
ISSUE_LABEL = "agimaestro"
ADVISORY_LABEL = "advisory"
# A repository that has never exported an advisory does not have these labels yet, and GitHub refuses an issue whose
# label does not exist. The export creates the missing ones with these colours and descriptions, and falls back to no
# label at all when it cannot: an advisory is never lost to a missing label (ADR 0014 §3).
ISSUE_LABEL_COLOR = "5319e7"
ADVISORY_LABEL_COLOR = "fbca04"
SEVERITY_LABEL_COLORS = {
    "critical": "b60205",
    "high": "d93f0b",
    "medium": "fbca04",
    "low": "0e8a16",
    "info": "c2e0c6",
}
UNKNOWN_LABEL_COLOR = "ededed"
LABEL_DESCRIPTIONS = {
    ISSUE_LABEL: "Opened by AGI Maestro",
    ADVISORY_LABEL: "An advisory (E4): an opinion with a direction, not a verified defect",
}
# A GitHub repository slug: ``owner/name`` or ``host/owner/name``. No leading ``-`` (it would read as a flag to
# ``gh``), no whitespace and no control character (they would break the confirmation prompt and the argument list).
REPOSITORY_SLUG_PATTERN = re.compile(r"^(?:[A-Za-z0-9.-]+/)?[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$")

Runner = Callable[[list[str], Path], subprocess.CompletedProcess]


def is_valid_repository_slug(value: Any) -> bool:
    """Whether ``value`` is a repository slug that is safe to hand to ``gh`` and to show in a confirmation."""
    text = str(value or "")
    if not text or text != text.strip() or text.startswith("-"):
        return False
    return bool(REPOSITORY_SLUG_PATTERN.fullmatch(text))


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
    )


RUN: Runner = _default_runner


class AdvisoryExportError(RuntimeError):
    """One advisory could not be exported; the others still are."""


class InvalidRepositorySlug(AdvisoryExportError):
    """The repository is not a GitHub ``[host/]owner/name`` slug: it is never handed to ``gh`` or shown."""


def _row_text(row: Any, key: str) -> str:
    """One text field of a finding row, whether it is a dict or a ``sqlite3.Row``; empty when absent or NULL."""
    try:
        return str(row[key] or "").strip()
    except (KeyError, IndexError, TypeError):
        return ""


def _row_int(row: Any, key: str) -> int | None:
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


def origin_label(origin: Any) -> str:
    """How an advisory's origin reads (ADR 0014 §3): ``candidate`` is an E2 candidate the code alone does not prove."""
    from agi_maestro.verification import ADVISORY_ORIGIN_LABELS

    return ADVISORY_ORIGIN_LABELS.get(str(origin or "").strip(), "came in as an advisory")


def format_location(finding: Any) -> str:
    """``file:line`` of an advisory, or ``(repository-wide)`` when it cites no location (ADR 0014 §3)."""
    file_path = _row_text(finding, "file_path")
    if not file_path:
        return "(repository-wide)"
    line_start = _row_int(finding, "line_start")
    line_end = _row_int(finding, "line_end")
    if line_start is not None and line_end is not None and line_end != line_start:
        return f"{file_path}:{line_start}-{line_end}"
    if line_start is not None:
        return f"{file_path}:{line_start}"
    return file_path


def list_open_advisories(
    db_path: Path,
    *,
    project_key: str,
    run_id: str | None = None,
) -> list[dict[str, Any]]:
    """The project's open advisories, by verified severity and then confidence (ADR 0014 §3).

    An advisory is a canonical finding with ``evidence_class='E4'`` that the user has not dismissed, deferred or
    skipped, and that a learning rule has not suppressed (ADR 0016 §5). ``run_id`` narrows the list to one run (its
    own findings and the ones it last saw). The closed lifecycles are the one list the noise cap counts against too
    (``verification.CLOSED_ADVISORY_LIFECYCLES``).
    """
    from agi_maestro.db import connect
    from agi_maestro.verification import CLOSED_ADVISORY_LIFECYCLES

    closed = ", ".join("?" for _ in CLOSED_ADVISORY_LIFECYCLES)
    sql = f"""
        SELECT finding_id, project_key, run_id, last_seen_run_id, fingerprint, title, category, check_id,
               subcategory, evidence_class, advisory_origin, issue_url, severity, confidence,
               file_path, symbol, line_start, line_end, impact, recommendation,
               lifecycle, verification_status, execution_eligible, created_at, updated_at
        FROM findings
        WHERE project_key = ? AND evidence_class = 'E4'
          AND lifecycle NOT IN ({closed})
    """
    params: list[Any] = [project_key, *CLOSED_ADVISORY_LIFECYCLES]
    if run_id:
        sql += " AND (run_id = ? OR last_seen_run_id = ?)"
        params.extend([run_id, run_id])
    sql += """
        ORDER BY
            CASE severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                ELSE 5
            END,
            CASE confidence
                WHEN 'CONFIRMED' THEN 1
                WHEN 'LIKELY' THEN 2
                ELSE 3
            END,
            finding_id
    """
    with connect(db_path) as conn:
        return [dict(row) for row in conn.execute(sql, params).fetchall()]


def _repo_view(repo_path: Path, fields: str, *, runner: Runner | None = None) -> dict[str, Any]:
    """``gh repo view --json <fields>`` as a JSON object, or the error the caller reports per advisory.

    ``gh``'s own output is scrubbed with :func:`agi_maestro.redaction.redact_text` before it enters the error: a debug
    or auth failure may quote a ``gho_``/``ghp_`` token or an ``Authorization`` header, and the error reaches an HTTP
    answer and the GUI's banner (ADR 0019 §2.4).
    """
    run = runner or RUN
    try:
        res = run(["gh", "repo", "view", "--json", fields], Path(repo_path))
    except (OSError, subprocess.SubprocessError) as exc:
        raise AdvisoryExportError(redact_text(f"`gh` could not be run: {exc}")) from exc
    if res.returncode != 0:
        detail = redact_text((res.stderr or res.stdout or "").strip()[:300])
        raise AdvisoryExportError(
            "could not read the project's GitHub repository with `gh repo view` "
            f"(is gh installed and logged in?): {detail or 'no output'}"
        )
    try:
        payload = json.loads(res.stdout or "{}")
    except ValueError as exc:
        raise AdvisoryExportError(redact_text(f"`gh repo view` did not return JSON: {exc}")) from exc
    return payload if isinstance(payload, dict) else {}


def _repository_slug(payload: Mapping[str, Any]) -> str:
    """The slug a ``gh repo view`` answer names, refused when it is not a GitHub ``[host/]owner/name``."""
    slug = str(payload.get("nameWithOwner") or "").strip()
    if not slug:
        raise AdvisoryExportError("`gh repo view` returned no repository name; pass --repo <owner/name>.")
    if not is_valid_repository_slug(slug):
        raise InvalidRepositorySlug(
            f"`gh repo view` returned '{slug}', which is not a GitHub repository slug (owner/name or "
            "host/owner/name); pass --repo <owner/name>."
        )
    return slug


def repository_host(url: Any) -> str:
    """The host a repository URL names, or ``""`` for github.com and for an answer without a URL.

    ``""`` is ``gh``'s own default host, so every call for a github.com repository keeps its plain form.
    """
    text = str(url or "").strip()
    if not text:
        return ""
    host = (urlsplit(text).hostname or "").strip().lower()
    return "" if host in ("", "github.com", "www.github.com", "api.github.com") else host


def _hosted_slug(payload: Mapping[str, Any]) -> str:
    """The ``[host/]owner/name`` a ``gh repo view`` answer names; no host means github.com, ``gh``'s own default."""
    slug = _repository_slug(payload)
    host = repository_host(payload.get("url"))
    return f"{host}/{slug}" if host and slug.count("/") == 1 else slug


def resolve_repository_with_host(repo_path: Path, *, runner: Runner | None = None) -> str:
    """The project's GitHub repository as ``[host/]owner/name``, the host taken from ``gh``'s own ``url``.

    ``nameWithOwner`` never carries the host, so a user logged in to github.com and to an Enterprise host got the
    wrong one checked and queried. The repository's own URL names the host; an empty host means github.com, which is
    ``gh``'s default, and the plain ``owner/name`` is returned then. A missing, unauthenticated or failing ``gh`` is an
    error the caller reports, and a slug that is not a GitHub ``[host/]owner/name`` is refused here too.
    """
    return _hosted_slug(_repo_view(repo_path, "nameWithOwner,url", runner=runner))


def resolve_repository_facts(repo_path: Path, *, runner: Runner | None = None) -> dict[str, Any]:
    """The project's GitHub repository and its visibility, read the way the delivery code reads it.

    ``gh repo view`` is the delivery code's own source of the slug (``auto_delivery``), so the export names the same
    repository a pull request would go to, with its host as :func:`resolve_repository_with_host` reads it. The
    visibility is ``public``, ``private`` or empty when the answer does not name it, so a confirmation can say who sees
    the issues without a second call. A missing, unauthenticated or failing ``gh`` is an error the caller reports per
    advisory, and a slug that is not a GitHub ``[host/]owner/name`` is refused here too.
    """
    payload = _repo_view(repo_path, "nameWithOwner,visibility,url", runner=runner)
    visibility = str(payload.get("visibility") or "").strip().lower()
    return {
        "repository": _hosted_slug(payload),
        "visibility": visibility if visibility in ("public", "private") else "",
    }


def issue_labels(finding: Any) -> list[str]:
    """The labels one exported issue carries: the program's own, the kind of issue and the advisory's severity.

    The labels are the program's own fields, never repository text, and they are what the confirmation names before
    the issue is opened (ADR 0019 §2.1). A finding with no severity carries the two fixed labels alone.
    """
    labels = [ISSUE_LABEL, ADVISORY_LABEL]
    severity = _row_text(finding, "severity").lower()
    if severity:
        labels.append(severity)
    return labels


def build_issue_body(finding: Any) -> str:
    """The issue body of one advisory, built only from program fields and redacted (ADR 0014 §3).

    Nothing here is repository text beyond what the finding already stores: the title, the check and its category, the
    location, the impact, the recommendation, the run id and the fixed note. The evidence quote is deliberately left
    out, so a secret the audit quoted cannot reach an issue.
    """
    origin = _row_text(finding, "advisory_origin")
    origin_text = origin_label(origin)
    lines = [
        f"# {_row_text(finding, 'title')}",
        "",
        f"- **Check:** `{_row_text(finding, 'check_id') or 'LEGACY'}` "
        f"(`{_row_text(finding, 'category') or 'unknown'}`)",
        f"- **Origin:** {origin_text}",
        f"- **Location:** {format_location(finding)}",
        f"- **Verified Severity:** `{_row_text(finding, 'severity') or 'INFO'}` "
        f"| **Confidence:** `{_row_text(finding, 'confidence') or 'SPECULATIVE'}`",
        f"- **Run:** `{_row_text(finding, 'run_id') or 'unknown'}`",
        "",
        "## Impact",
        "",
        _row_text(finding, "impact"),
        "",
        "## Recommendation",
        "",
        _row_text(finding, "recommendation"),
        "",
        "---",
        "",
        ADVISORY_EXPORT_NOTE,
        "",
    ]
    return redact_report_text("\n".join(lines))


def _issue_title(finding: Any) -> str:
    """The issue title: the finding's own title, redacted and bounded to what GitHub accepts."""
    title = redact_report_text(_row_text(finding, "title")) or "Advisory"
    return title[:250]


def _label_color(label: str) -> str:
    """The colour a label is created with: the program's own for its two labels, the severity's for the third."""
    if label == ISSUE_LABEL:
        return ISSUE_LABEL_COLOR
    if label == ADVISORY_LABEL:
        return ADVISORY_LABEL_COLOR
    return SEVERITY_LABEL_COLORS.get(label, UNKNOWN_LABEL_COLOR)


def _label_description(label: str) -> str:
    """The description a label is created with: the program's own sentence, or the severity it names."""
    return LABEL_DESCRIPTIONS.get(label, f"AGI Maestro advisory severity: {label}")


def _existing_labels(repo: str, repo_path: Path, runner: Runner) -> set[str] | None:
    """The repository's label names, or ``None`` when ``gh`` cannot list them."""
    try:
        res = runner(
            ["gh", "label", "list", "--repo", repo, "--json", "name", "--limit", "200"], Path(repo_path)
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode != 0:
        return None
    try:
        payload = json.loads(res.stdout or "[]")
    except ValueError:
        return None
    if not isinstance(payload, list):
        return None
    return {str(item.get("name") or "").strip() for item in payload if isinstance(item, dict)}


def _create_label(repo: str, label: str, repo_path: Path, runner: Runner) -> bool:
    """Create one label, and answer whether it exists now."""
    cmd = [
        "gh", "label", "create", label,
        "--repo", repo,
        "--color", _label_color(label),
        "--description", _label_description(label),
    ]
    try:
        res = runner(cmd, Path(repo_path))
    except (OSError, subprocess.SubprocessError):
        return False
    return res.returncode == 0


def ensure_labels(
    repo: str, labels: Sequence[str], repo_path: Path, *, runner: Runner | None = None
) -> list[str]:
    """The labels of ``labels`` the repository has, creating the missing ones.

    GitHub refuses an issue whose label does not exist, so the export creates the program's own labels first and falls
    back to no label at all when it cannot: an advisory is never lost to a missing label (ADR 0014 §3). A label that
    cannot be created is left out of the answer, and the issue is opened without it.
    """
    run = runner or RUN
    wanted: list[str] = []
    for raw in labels:
        text = str(raw or "").strip()
        if text and text not in wanted:
            wanted.append(text)
    if not wanted:
        return []
    existing = _existing_labels(repo, repo_path, run)
    if existing is None:
        return []
    kept: list[str] = []
    for label in wanted:
        if label in existing or _create_label(repo, label, repo_path, run):
            kept.append(label)
    return kept


def _missing_label(detail: str) -> bool:
    """Whether ``gh issue create`` failed because a label does not exist, in GitHub's own wording."""
    lowered = str(detail or "").lower()
    return "label" in lowered and ("not found" in lowered or "does not exist" in lowered)


def _issue_create(
    *,
    repo: str,
    finding: Any,
    repo_path: Path,
    runner: Runner,
    labels: Sequence[str],
) -> tuple[str, str]:
    """One ``gh issue create`` attempt: its issue URL, or the error ``gh`` gave (already redacted)."""
    body = build_issue_body(finding)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", suffix=".md", prefix="agimaestro-advisory-", delete=False
        ) as handle:
            handle.write(body)
            tmp_path = Path(handle.name)
        cmd = [
            "gh", "issue", "create",
            "--repo", repo,
            "--title", _issue_title(finding),
            "--body-file", str(tmp_path),
        ]
        for label in labels:
            cmd.extend(["--label", label])
        try:
            res = runner(cmd, Path(repo_path))
        except (OSError, subprocess.SubprocessError) as exc:
            return "", redact_text(f"`gh issue create` could not be run: {exc}")
        if res.returncode != 0:
            detail = redact_text((res.stderr or res.stdout or "").strip()[:300])
            return "", f"`gh issue create` failed (is gh installed and logged in?): {detail or 'no output'}"
        lines = (res.stdout or "").strip().splitlines()
        return (lines[-1].strip() if lines else ""), ""
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def _create_issue(
    *,
    repo: str,
    finding: Any,
    repo_path: Path,
    runner: Runner,
) -> str:
    """Create one issue with an argument list (never a shell) and return its URL.

    A repository that has never exported an advisory does not have the program's labels yet, and GitHub refuses an
    issue whose label does not exist. The first attempt carries every label; when ``gh`` refuses one as missing, the
    missing labels are created and the issue is retried once, and a label that cannot be created is dropped rather
    than losing the advisory. The terminal and the GUI both reach this function, so both behave the same way.
    """
    labels = issue_labels(finding)
    url, error = _issue_create(
        repo=repo, finding=finding, repo_path=repo_path, runner=runner, labels=labels
    )
    if not error:
        return url
    if not labels or not _missing_label(error):
        raise AdvisoryExportError(error)
    kept = ensure_labels(repo, labels, repo_path, runner=runner)
    url, error = _issue_create(
        repo=repo, finding=finding, repo_path=repo_path, runner=runner, labels=kept
    )
    if error:
        raise AdvisoryExportError(error)
    return url


def export_advisories(
    db_path: Path,
    *,
    project_key: str,
    finding_ids: Sequence[str],
    repo: str | None = None,
    runner: Runner | None = None,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Open one GitHub issue per chosen advisory, on the user's request (ADR 0014 §3).

    An advisory that already has an ``issue_url`` is skipped and said so: it is never exported twice. A ``gh`` that is
    missing, not authenticated or failing gives a clear error for that advisory, and the others still export. The
    repository is ``repo`` when given, else the project's GitHub remote, read the way the delivery code reads it; a
    value that is not a GitHub ``[host/]owner/name`` slug is refused before any ``gh`` call.

    Only an open advisory is exported: the query applies the same ``CLOSED_ADVISORY_LIFECYCLES`` filter
    :func:`list_open_advisories` and :func:`export_plan` apply, so an advisory a decision closed between the
    confirmation and the export is refused instead of opened as an issue.
    """
    from agi_maestro.db import connect, record_event
    from agi_maestro.verification import CLOSED_ADVISORY_LIFECYCLES

    run = runner or RUN
    repository = str(repo or "").strip()
    if repository and not is_valid_repository_slug(repository):
        raise InvalidRepositorySlug(
            f"'{repository}' is not a GitHub repository slug (owner/name or host/owner/name)."
        )
    wanted: list[str] = []
    for raw in finding_ids:
        text = str(raw or "").strip()
        if text and text not in wanted:
            wanted.append(text)
    if not wanted:
        raise AdvisoryExportError("Name at least one advisory id with --ids.")

    closed = ", ".join("?" for _ in CLOSED_ADVISORY_LIFECYCLES)
    with connect(db_path) as conn:
        project = conn.execute("SELECT * FROM projects WHERE project_key=?", (project_key,)).fetchone()
        if project is None:
            raise AdvisoryExportError(f"Unknown project '{project_key}'.")
        repo_path = Path(str(project["repo_path"]))
        rows = {
            str(row["finding_id"]): dict(row)
            for row in conn.execute(
                "SELECT * FROM findings WHERE project_key=? AND evidence_class='E4' "
                f"AND lifecycle NOT IN ({closed})",
                (project_key, *CLOSED_ADVISORY_LIFECYCLES),
            ).fetchall()
        }

    missing = [fid for fid in wanted if fid not in rows]
    if missing:
        closed_ids = _closed_advisory_ids(db_path, project_key, missing)
        if closed_ids:
            raise AdvisoryExportError(
                f"Not an open advisory of project '{project_key}': {', '.join(closed_ids)}."
            )
        raise AdvisoryExportError(
            f"Not an advisory of project '{project_key}': {', '.join(missing)}."
        )

    repository = repository or resolve_repository_with_host(repo_path, runner=run)

    exported: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    failed: list[dict[str, Any]] = []
    for fid in wanted:
        finding = rows[fid]
        existing_url = _row_text(finding, "issue_url")
        if existing_url:
            skipped.append({"finding_id": fid, "issue_url": existing_url, "reason": "already exported"})
            continue
        try:
            url = _create_issue(repo=repository, finding=finding, repo_path=repo_path, runner=run)
        except AdvisoryExportError as exc:
            failed.append({"finding_id": fid, "error": str(exc)})
            continue
        if not url:
            failed.append({"finding_id": fid, "error": "`gh issue create` returned no issue URL."})
            continue
        with connect(db_path) as conn:
            conn.execute(
                "UPDATE findings SET issue_url=?, updated_at=CURRENT_TIMESTAMP WHERE finding_id=?",
                (url, fid),
            )
            record_event(
                conn,
                "ADVISORY_ISSUE_EXPORTED",
                project_key=project_key,
                run_id=_row_text(finding, "run_id") or None,
                details={"finding_id": fid, "repository": repository, "issue_url": url},
                jsonl_path=jsonl_path,
            )
            conn.commit()
        exported.append({"finding_id": fid, "issue_url": url})

    return {
        "project_key": project_key,
        "repository": repository,
        "requested": len(wanted),
        "exported": exported,
        "skipped": skipped,
        "failed": failed,
    }


def _closed_advisory_ids(db_path: Path, project_key: str, finding_ids: Sequence[str]) -> list[str]:
    """The ids of ``finding_ids`` that are advisories of the project a decision closed, in the order given."""
    from agi_maestro.db import connect
    from agi_maestro.verification import CLOSED_ADVISORY_LIFECYCLES

    wanted = [str(fid) for fid in finding_ids]
    if not wanted:
        return []
    closed = ", ".join("?" for _ in CLOSED_ADVISORY_LIFECYCLES)
    placeholders = ", ".join("?" for _ in wanted)
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT finding_id FROM findings WHERE project_key=? AND evidence_class='E4' "
            f"AND lifecycle IN ({closed}) AND finding_id IN ({placeholders})",
            (project_key, *CLOSED_ADVISORY_LIFECYCLES, *wanted),
        ).fetchall()
    found = {str(row["finding_id"]) for row in rows}
    return [fid for fid in wanted if fid in found]


def export_plan(
    db_path: Path,
    *,
    project_key: str,
    finding_ids: Sequence[str],
    run_id: str | None = None,
    repo: str | None = None,
    runner: Runner | None = None,
) -> dict[str, Any]:
    """What an export will open, as a confirmation names it, without opening anything (ADR 0019 §2.1).

    The repository the issues are opened in and its visibility when ``gh`` names it, one entry per issue with its
    title and its labels, and the advisories that already have an issue and are skipped — each with its title, its
    labels and the issue it already has, so a confirmation names them as it names the ones it opens. An id that is not
    an open advisory of the project is refused here, exactly as the command refuses it before its confirmation. An
    empty ``finding_ids`` is every open advisory of the run (or of the project when no run is named), which is the read
    the GUI's checklist makes before it names its own selection. Nothing is created: the only ``gh`` call is the read
    that resolves the repository, and it is not made at all when every named advisory already has an issue — an
    idempotent re-run without ``--repo`` stays offline, exactly as the command's own early return did.
    """
    from agi_maestro.db import connect

    run = runner or RUN
    repository = str(repo or "").strip()
    if repository and not is_valid_repository_slug(repository):
        raise InvalidRepositorySlug(
            f"'{repository}' is not a GitHub repository slug (owner/name or host/owner/name)."
        )
    wanted: list[str] = []
    for raw in finding_ids:
        text = str(raw or "").strip()
        if text and text not in wanted:
            wanted.append(text)
    open_rows = {
        str(row["finding_id"]): row
        for row in list_open_advisories(db_path, project_key=project_key, run_id=run_id)
    }
    if not wanted:
        wanted = list(open_rows)
    if not wanted:
        raise AdvisoryExportError(f"Project '{project_key}' has no open advisory to export.")
    unknown = [fid for fid in wanted if fid not in open_rows]
    if unknown:
        raise AdvisoryExportError(
            f"Not an open advisory of project '{project_key}': {', '.join(unknown)}."
        )
    pending = [fid for fid in wanted if not _row_text(open_rows[fid], "issue_url")]
    visibility = ""
    if not repository and pending:
        with connect(db_path) as conn:
            project = conn.execute(
                "SELECT repo_path FROM projects WHERE project_key=?", (project_key,)
            ).fetchone()
        if project is None:
            raise AdvisoryExportError(f"Unknown project '{project_key}'.")
        facts = resolve_repository_facts(Path(str(project["repo_path"])), runner=run)
        repository = str(facts["repository"])
        visibility = str(facts["visibility"])
    issues: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for fid in wanted:
        finding = open_rows[fid]
        existing_url = _row_text(finding, "issue_url")
        if existing_url:
            skipped.append(
                {
                    "finding_id": fid,
                    "title": _issue_title(finding),
                    "labels": issue_labels(finding),
                    "severity": _row_text(finding, "severity"),
                    "location": format_location(finding),
                    "issue_url": existing_url,
                    "reason": "already exported",
                }
            )
            continue
        issues.append(
            {
                "finding_id": fid,
                "title": _issue_title(finding),
                "labels": issue_labels(finding),
                "severity": _row_text(finding, "severity"),
                "location": format_location(finding),
            }
        )
    return {
        "project_key": project_key,
        "repository": repository or None,
        "visibility": visibility,
        "requested": len(wanted),
        "issues": issues,
        "skipped": skipped,
    }


def export_document(
    db_path: Path,
    *,
    project_key: str,
    finding_ids: Sequence[str],
    run_id: str | None = None,
    repo: str | None = None,
    runner: Runner | None = None,
    jsonl_path: Path | None = None,
    plan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Open the issues the plan names, and answer the command's own document (ADR 0019 §2.1).

    The one function ``agimaestro advisories export`` and the GUI's ``advisories.export`` family run after their
    confirmation: the plan's pending advisories are exported, the ones that already have an issue are reported as
    skipped, and ``requested`` counts every advisory the caller named. Nothing is exported when every one of them
    already has an issue, and the document then names no repository, exactly as the command answers. ``plan`` is the
    plan the caller already showed, so the terminal's confirmation and its export are one read of the state, and the
    GUI's commit exports the plan its preview token verified instead of resolving the repository a second time.
    """
    chosen = plan if plan is not None else export_plan(
        db_path, project_key=project_key, finding_ids=finding_ids, run_id=run_id, repo=repo, runner=runner
    )
    pending = [str(item["finding_id"]) for item in chosen["issues"]]
    if not pending:
        return {
            "project_key": project_key,
            "repository": None,
            "requested": int(chosen["requested"]),
            "exported": [],
            "skipped": [dict(item) for item in chosen["skipped"]],
            "failed": [],
        }
    result = export_advisories(
        db_path,
        project_key=project_key,
        finding_ids=pending,
        repo=str(chosen["repository"]),
        runner=runner,
        jsonl_path=jsonl_path,
    )
    result["skipped"] = [*result["skipped"], *[dict(item) for item in chosen["skipped"]]]
    result["requested"] = int(chosen["requested"])
    return result
