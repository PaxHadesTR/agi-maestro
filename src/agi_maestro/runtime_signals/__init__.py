"""Runtime signals wave 1: sources, in-memory pipeline, signature storage and their deterministic use (ADR 0016 §3).

Raw log lines are processed strictly in memory and discarded once signatures are extracted. Only scrubbed
signatures are persisted in ``runtime_signatures`` (and pruned by ``[retention] runtime_signature_days``).

The signatures are then used deterministically, never to decide anything on their own:

- :mod:`agi_maestro.runtime_signals.usage` gives a matching finding ``runtime_seen`` and a higher rank, steers the
  audit's focus to the files the runtime saw failing, and decides per project whether a dispatch may carry a scrubbed
  template (``runtime_exposure``: ``none``, ``local`` or ``all``).
- :mod:`agi_maestro.runtime_signals.watches` records whether a delivered fix reached the default branch and whether
  its signature is gone afterwards. It is informational evidence: it never closes or reopens a finding.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agi_maestro import ci_check, paths, redaction
from agi_maestro.db import connect, record_event
from agi_maestro.runtime_signals import usage, watches
from agi_maestro.runtime_signals.pipeline import (
    DEFAULT_WINDOW_HOURS,
    ExtractedSignature,
    StackFrame,
    extract_frames,
    map_frame_to_repo,
    map_frames_to_repo,
    mine_template,
    process_log_lines,
    scrub_fields,
    scrub_text,
)
from agi_maestro.runtime_signals.sources import (
    COMMAND_RUNNER,
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_LINES,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WINDOW,
    DOCKER_NAME_RE,
    FORBIDDEN_SHELLS,
    FORBIDDEN_WRAPPERS,
    SCRIPTING_INTERPRETERS,
    SOURCE_KINDS,
    CommandRunner,
    ParsedSource,
    RuntimeSourceError,
    clean_command_env,
    credential_reason,
    fetch_command_source,
    fetch_docker_source,
    fetch_file_source,
    fetch_source,
    normalize_program_name,
    parse_source_spec,
    validate_command_argv,
    validate_docker_name,
    validate_regular_file,
)

RUNTIME_PULL_FAILED_EVENT = "RUNTIME_SIGNAL_PULL_FAILED"
RUNTIME_PULL_DONE_EVENT = "RUNTIME_SIGNAL_PULL_DONE"
RUNTIME_SOURCE_ADDED_EVENT = "RUNTIME_SOURCE_ADDED"
RUNTIME_SOURCE_REMOVED_EVENT = "RUNTIME_SOURCE_REMOVED"
RUNTIME_EXPOSURE_CHANGED_EVENT = "RUNTIME_EXPOSURE_CHANGED"

# The keys ``[runtime]`` has. A key the section does not have is refused, like ``[retention]``.
RUNTIME_SETTINGS: tuple[str, ...] = ("keep_samples", "gone_after_days", "watch_max_days")


def runtime_settings(config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The ``[runtime]`` section, validated like ``[retention]`` (ADR 0016 §3).

    ``keep_samples`` is a strict boolean, ``gone_after_days`` and ``watch_max_days`` positive integers (1..365).
    Anything else is a ``ValueError`` naming the key, and so is a key the section does not have: a typo or a string
    would otherwise silently keep no samples (or keep them) against what the user wrote.
    """
    cfg = config
    if cfg is None:
        # An unreadable config.toml refuses to load, like `[retention]`: it never silently means "no samples".
        cfg = paths.load_config()
    out: dict[str, Any] = {
        "keep_samples": False,
        "gone_after_days": watches.DEFAULT_GONE_AFTER_DAYS,
        "watch_max_days": watches.DEFAULT_WATCH_MAX_DAYS,
    }
    if not isinstance(cfg, Mapping):
        return out
    node = cfg.get("runtime")
    if node is None:
        return out
    if not isinstance(node, Mapping):
        raise ValueError(f"[runtime] must be a table of settings, not {type(node).__name__}.")
    unknown = sorted(str(key) for key in node if str(key) not in RUNTIME_SETTINGS)
    if unknown:
        raise ValueError(
            f"[runtime] has an unknown key: {', '.join(unknown)}; "
            f"known keys: {', '.join(sorted(RUNTIME_SETTINGS))}."
        )
    raw = node.get("keep_samples", False)
    if not isinstance(raw, bool):
        raise ValueError(f"[runtime] keep_samples must be true or false, not {raw!r}.")
    out["keep_samples"] = bool(raw)
    days = node.get("gone_after_days", watches.DEFAULT_GONE_AFTER_DAYS)
    if isinstance(days, bool) or not isinstance(days, int):
        raise ValueError(f"[runtime] gone_after_days must be a whole number of days, not {days!r}.")
    if not 1 <= int(days) <= watches.MAX_GONE_AFTER_DAYS:
        raise ValueError(
            f"[runtime] gone_after_days must be between 1 and {watches.MAX_GONE_AFTER_DAYS}, not {days!r}."
        )
    out["gone_after_days"] = int(days)
    max_days = node.get("watch_max_days", watches.DEFAULT_WATCH_MAX_DAYS)
    if isinstance(max_days, bool) or not isinstance(max_days, int):
        raise ValueError(f"[runtime] watch_max_days must be a whole number of days, not {max_days!r}.")
    if not 1 <= int(max_days) <= watches.MAX_WATCH_MAX_DAYS:
        raise ValueError(
            f"[runtime] watch_max_days must be between 1 and {watches.MAX_WATCH_MAX_DAYS}, not {max_days!r}."
        )
    out["watch_max_days"] = int(max_days)
    return out


def keep_samples_enabled(config: Mapping[str, Any] | None = None) -> bool:
    """``[runtime] keep_samples``: a strict boolean, validated like ``[retention]`` (ADR 0016 §3)."""
    return bool(runtime_settings(config)["keep_samples"])


def gone_after_days(config: Mapping[str, Any] | None = None) -> int:
    """``[runtime] gone_after_days`` (default 7): how long after the merge an absent signature counts as gone."""
    return int(runtime_settings(config)["gone_after_days"])


def watch_max_days(config: Mapping[str, Any] | None = None) -> int:
    """``[runtime] watch_max_days`` (default 60): how long an unmerged delivered fix keeps its watch active."""
    return int(runtime_settings(config)["watch_max_days"])


def _utc_sql_now(now: datetime | None = None) -> str:
    dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def add_source(
    db_path: Path | str,
    *,
    project_key: str,
    raw_spec: str,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Validate, scrub and store a runtime log source for ``project_key``."""
    parsed = parse_source_spec(raw_spec)
    if parsed.kind == "file":
        validate_regular_file(parsed.spec["path"])
    spec_json = parsed.spec_json()
    with connect(Path(db_path)) as conn:
        project = conn.execute(
            "SELECT project_key FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()
        if project is None:
            raise RuntimeSourceError(f"Unknown project {project_key!r}.")
        try:
            cur = conn.execute(
                """INSERT INTO runtime_sources(project_key, kind, spec_json, display_spec)
                   VALUES (?, ?, ?, ?)""",
                (project_key, parsed.kind, spec_json, parsed.display_spec),
            )
            source_id = int(cur.lastrowid or 0)
        except sqlite3.IntegrityError as exc:
            raise RuntimeSourceError(
                f"Source {parsed.display_spec!r} is already configured for project {project_key!r}."
            ) from exc
        record_event(
            conn,
            RUNTIME_SOURCE_ADDED_EVENT,
            project_key=project_key,
            details={"source_id": source_id, "kind": parsed.kind, "display_spec": parsed.display_spec},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return {
        "source_id": source_id,
        "project_key": project_key,
        "kind": parsed.kind,
        "spec": parsed.spec,
        "display_spec": parsed.display_spec,
    }


def remove_source(
    db_path: Path | str,
    *,
    project_key: str,
    source_id: int,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Remove a configured runtime log source for ``project_key``."""
    with connect(Path(db_path)) as conn:
        row = conn.execute(
            """SELECT source_id, kind, display_spec FROM runtime_sources
                WHERE project_key=? AND source_id=?""",
            (project_key, int(source_id)),
        ).fetchone()
        if row is None:
            raise RuntimeSourceError(
                f"Runtime source {source_id} was not found for project {project_key!r}."
            )
        conn.execute(
            "DELETE FROM runtime_sources WHERE project_key=? AND source_id=?",
            (project_key, int(source_id)),
        )
        record_event(
            conn,
            RUNTIME_SOURCE_REMOVED_EVENT,
            project_key=project_key,
            details={"source_id": int(source_id), "kind": str(row["kind"]), "display_spec": str(row["display_spec"])},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return {
        "removed": True,
        "source_id": int(source_id),
        "project_key": project_key,
        "display_spec": str(row["display_spec"]),
    }


def list_sources(
    db_path: Path | str,
    *,
    project_key: str | None = None,
) -> list[dict[str, Any]]:
    """List configured runtime sources (read-only), optionally filtered by ``project_key``."""
    with connect(Path(db_path)) as conn:
        if project_key:
            rows = conn.execute(
                """SELECT source_id, project_key, kind, spec_json, display_spec,
                          created_at, last_pulled_at, last_error
                     FROM runtime_sources
                    WHERE project_key=?
                    ORDER BY source_id ASC""",
                (project_key,),
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT source_id, project_key, kind, spec_json, display_spec,
                          created_at, last_pulled_at, last_error
                     FROM runtime_sources
                    ORDER BY project_key ASC, source_id ASC"""
            ).fetchall()
    out: list[dict[str, Any]] = []
    for row in rows:
        try:
            spec = json.loads(str(row["spec_json"] or "{}"))
        except ValueError:
            spec = {}
        out.append({
            "source_id": int(row["source_id"]),
            "project_key": str(row["project_key"]),
            "kind": str(row["kind"]),
            "spec": spec,
            "display_spec": str(row["display_spec"]),
            "created_at": str(row["created_at"] or ""),
            "last_pulled_at": row["last_pulled_at"],
            "last_error": row["last_error"],
        })
    return out


def upsert_signatures(
    conn: sqlite3.Connection,
    *,
    project_key: str,
    source_id: int | None,
    signatures: list[ExtractedSignature],
    keep_samples: bool = False,
) -> int:
    """Upsert extracted signatures into ``runtime_signatures`` keyed by ``(project_key, signature_hash)``.

    ``count`` is cumulative: a conflict adds the new count to the stored one, so the column is the lifetime number of
    occurrences, not the count of the last pull. ``mapped_location`` is the latest known location: a new non-NULL
    mapping replaces the stored one, and a pull that mapped nothing keeps the old value.
    """
    written = 0
    for sig in signatures:
        sample = sig.sample if keep_samples else None
        conn.execute(
            """INSERT INTO runtime_signatures(
                   project_key, source_id, signature_hash, template, level,
                   count, first_seen_at, last_seen_at, mapped_location, sample
               )
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(project_key, signature_hash) DO UPDATE SET
                   source_id = COALESCE(excluded.source_id, runtime_signatures.source_id),
                   template = excluded.template,
                   level = excluded.level,
                   count = runtime_signatures.count + excluded.count,
                   first_seen_at = CASE
                       WHEN datetime(excluded.first_seen_at) < datetime(runtime_signatures.first_seen_at)
                       THEN excluded.first_seen_at
                       ELSE runtime_signatures.first_seen_at
                   END,
                   last_seen_at = CASE
                       WHEN datetime(excluded.last_seen_at) > datetime(runtime_signatures.last_seen_at)
                       THEN excluded.last_seen_at
                       ELSE runtime_signatures.last_seen_at
                   END,
                   mapped_location = COALESCE(excluded.mapped_location, runtime_signatures.mapped_location),
                   sample = CASE
                       WHEN ? THEN COALESCE(excluded.sample, runtime_signatures.sample)
                       ELSE NULL
                   END""",
            (
                project_key,
                source_id,
                sig.signature_hash,
                sig.template,
                sig.level,
                int(sig.count),
                sig.first_seen_at,
                sig.last_seen_at,
                sig.mapped_location,
                sample,
                1 if keep_samples else 0,
            ),
        )
        written += 1
    return written


def pull_project_sources(
    db_path: Path | str,
    *,
    project_key: str,
    repo_path: Path | None = None,
    config: Mapping[str, Any] | None = None,
    window: str = DEFAULT_WINDOW,
    window_hours: int = DEFAULT_WINDOW_HOURS,
    max_lines: int = DEFAULT_MAX_LINES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    runtime: ci_check.DockerRuntime | None = None,
    base_env: Mapping[str, str] | None = None,
    runner: CommandRunner | None = None,
    now: datetime | None = None,
    jsonl_path: Path | None = None,
    watch_runner: watches.Runner | None = None,
) -> dict[str, Any]:
    """Pull all configured runtime sources for ``project_key`` in memory and upsert signatures.

    A failing source is recorded as an event (without any raw log output) and never raises to abort other sources
    or an audit. After the sources, the project's after-deploy watches are created, their merges recorded and the
    pull told to each of them (ADR 0016 §3): a watch never fails the pull either.
    """
    settings = runtime_settings(config)
    keep_samples = bool(settings["keep_samples"])
    with connect(Path(db_path)) as conn:
        proj = conn.execute(
            "SELECT project_key, repo_path FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()
        if proj is None:
            raise RuntimeSourceError(f"Unknown project {project_key!r}.")
        effective_repo = repo_path if repo_path is not None else (Path(str(proj["repo_path"])) if proj["repo_path"] else None)
        sources = conn.execute(
            """SELECT source_id, kind, spec_json, display_spec
                 FROM runtime_sources
                WHERE project_key=?
                ORDER BY source_id ASC""",
            (project_key,),
        ).fetchall()

    results: list[dict[str, Any]] = []
    total_signatures = 0
    failed_count = 0
    seen_hashes: set[str] = set()
    stamp = _utc_sql_now(now)

    for row in sources:
        source_id = int(row["source_id"])
        kind = str(row["kind"])
        display_spec = str(row["display_spec"])
        try:
            spec = json.loads(str(row["spec_json"] or "{}"))
        except ValueError:
            spec = {}

        try:
            raw_lines = fetch_source(
                kind,
                spec,
                window=window,
                max_lines=max_lines,
                max_bytes=max_bytes,
                timeout=timeout,
                runtime=runtime,
                base_env=base_env,
                runner=runner,
            )
            signatures = process_log_lines(
                raw_lines,
                repo_path=effective_repo,
                keep_samples=keep_samples,
                window_hours=window_hours,
                now=now,
            )
            # Discard raw lines immediately before touching the database.
            del raw_lines
            seen_hashes.update(sig.signature_hash for sig in signatures)
            with connect(Path(db_path)) as conn:
                written = upsert_signatures(
                    conn,
                    project_key=project_key,
                    source_id=source_id,
                    signatures=signatures,
                    keep_samples=keep_samples,
                )
                conn.execute(
                    "UPDATE runtime_sources SET last_pulled_at=?, last_error=NULL WHERE source_id=?",
                    (stamp, source_id),
                )
                record_event(
                    conn,
                    RUNTIME_PULL_DONE_EVENT,
                    project_key=project_key,
                    details={
                        "source_id": source_id,
                        "kind": kind,
                        "signatures_upserted": written,
                    },
                    jsonl_path=jsonl_path,
                )
                conn.commit()
            total_signatures += written
            results.append({
                "source_id": source_id,
                "kind": kind,
                "display_spec": display_spec,
                "ok": True,
                "signatures": written,
            })
        except Exception as exc:  # noqa: BLE001 - a failing source never fails the pull or the audit
            failed_count += 1
            safe_error = redaction.sanitize_exception(exc)
            with connect(Path(db_path)) as conn:
                conn.execute(
                    "UPDATE runtime_sources SET last_pulled_at=?, last_error=? WHERE source_id=?",
                    (stamp, safe_error, source_id),
                )
                record_event(
                    conn,
                    RUNTIME_PULL_FAILED_EVENT,
                    project_key=project_key,
                    level="WARNING",
                    details={
                        "source_id": source_id,
                        "kind": kind,
                        "error": safe_error,
                    },
                    jsonl_path=jsonl_path,
                )
                conn.commit()
            results.append({
                "source_id": source_id,
                "kind": kind,
                "display_spec": display_spec,
                "ok": False,
                "error": safe_error,
            })

    return {
        "project_key": project_key,
        "sources_checked": len(sources),
        "sources_failed": failed_count,
        "signatures_upserted": total_signatures,
        "keep_samples": keep_samples,
        "sources": results,
        "watches": watches.after_pull(
            db_path,
            project_key=project_key,
            repo_path=effective_repo,
            seen_hashes=seen_hashes,
            pulled_at=now,
            gone_after_days=int(settings["gone_after_days"]),
            runner=watch_runner,
            jsonl_path=jsonl_path,
            # A source that failed may have held the signature: its absence is not evidence, so the pull is not
            # recorded against the watches (ADR 0016 §3).
            record=bool(sources) and failed_count == 0,
        ),
    }


def set_exposure(
    db_path: Path | str,
    *,
    project_key: str,
    exposure: str,
    jsonl_path: Path | None = None,
) -> dict[str, Any]:
    """Store a project's model exposure (human-only, ADR 0016 §3) and record the change."""
    with connect(Path(db_path)) as conn:
        document = usage.set_exposure(conn, project_key, exposure)
        record_event(
            conn,
            RUNTIME_EXPOSURE_CHANGED_EVENT,
            project_key=project_key,
            details={"runtime_exposure": document["runtime_exposure"]},
            jsonl_path=jsonl_path,
        )
        conn.commit()
    return document


def exposure_of(db_path: Path | str, project_key: str) -> str:
    """The project's model exposure (``none`` when it has none or the value is unknown)."""
    with connect(Path(db_path)) as conn:
        return usage.exposure_of(conn, project_key)


def focus_files(db_path: Path | str, project_key: str, *, limit: int = usage.MAX_FOCUS_FILES) -> list[str]:
    """The repository-relative files the runtime saw failing, most frequent first (ADR 0016 §3, focus)."""
    return usage.focus_files(db_path, project_key, limit=limit)


def focus_entries(
    db_path: Path | str, project_key: str, *, limit: int = usage.MAX_FOCUS_FILES
) -> list[dict[str, Any]]:
    """The mapped frames of :func:`focus_files`, with their count and last seen time."""
    return usage.focus_entries(db_path, project_key, limit=limit)


def attach_runtime_seen(
    db_path: Path | str, project_key: str, findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Add ``runtime_seen`` and ``runtime_watch`` to the findings a signature matches (ADR 0016 §3, priority)."""
    return usage.attach_runtime_seen(db_path, project_key, findings)


def has_active_watch(
    db_path: Path | str,
    project_key: str,
    *,
    config: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> bool:
    """Whether a delivered fix is still being watched for its signature to disappear (ADR 0016 §3).

    A merged fix is watched until its signature is gone; a delivered fix that is not on the default branch yet is
    watched too, so a ``NO_CHANGES`` audit still pulls to detect the merge, but only for ``[runtime] watch_max_days``
    (default 60) after the watch was created.
    """
    return watches.has_active_watch(
        db_path,
        project_key,
        watch_max_days=int(runtime_settings(config)["watch_max_days"]),
        now=now,
    )


__all__ = [
    "COMMAND_RUNNER",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_LINES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WINDOW",
    "DEFAULT_WINDOW_HOURS",
    "DOCKER_NAME_RE",
    "FORBIDDEN_SHELLS",
    "FORBIDDEN_WRAPPERS",
    "RUNTIME_PULL_DONE_EVENT",
    "RUNTIME_PULL_FAILED_EVENT",
    "RUNTIME_SETTINGS",
    "RUNTIME_SOURCE_ADDED_EVENT",
    "RUNTIME_SOURCE_REMOVED_EVENT",
    "RUNTIME_EXPOSURE_CHANGED_EVENT",
    "SCRIPTING_INTERPRETERS",
    "SOURCE_KINDS",
    "CommandRunner",
    "ExtractedSignature",
    "ParsedSource",
    "RuntimeSourceError",
    "StackFrame",
    "add_source",
    "attach_runtime_seen",
    "clean_command_env",
    "credential_reason",
    "exposure_of",
    "extract_frames",
    "fetch_command_source",
    "fetch_docker_source",
    "fetch_file_source",
    "fetch_source",
    "focus_entries",
    "focus_files",
    "gone_after_days",
    "has_active_watch",
    "keep_samples_enabled",
    "list_sources",
    "map_frame_to_repo",
    "map_frames_to_repo",
    "mine_template",
    "normalize_program_name",
    "parse_source_spec",
    "process_log_lines",
    "pull_project_sources",
    "remove_source",
    "runtime_settings",
    "scrub_fields",
    "scrub_text",
    "set_exposure",
    "upsert_signatures",
    "usage",
    "validate_command_argv",
    "validate_docker_name",
    "validate_regular_file",
    "watch_max_days",
    "watches",
]
