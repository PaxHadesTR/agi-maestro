"""Storage and the one document of the benchmarks (ADR 0017 §3).

``benchmark_measurements`` keeps one row per measurement: the benchmark's name and metric, the argv's SHA-256, the base
and head commits, the seed, the samples, the medians, the MAD of the paired ratios, the budget, the status and the
reason, and whether the host was held exclusively. Rows are pruned by ``[retention] record_days`` on ``created_at``,
and ``ON DELETE CASCADE`` takes them with their run.

:func:`benchmarks_document` is the single builder of the document the CLI (``agimaestro bench list``), the MCP read
tool (``agimaestro_benchmarks``) and the HTTP API (``GET /api/v1/benchmarks``) all return. Per project it carries
:func:`agi_maestro.benchmarks.declarations.resolve_benchmarks`'s answer — the benchmarks, the UI flows, the refused
entries, the repository's approval state and each source's counts — plus the latest measurements, at most
:data:`MAX_MEASUREMENTS` per project.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from agi_maestro import paths
from agi_maestro.benchmarks.declarations import resolve_benchmarks
from agi_maestro.db import connect

# The latest measurements one project's block carries.
MAX_MEASUREMENTS = 20

# The columns of `benchmark_measurements`, in the order the insert writes them.
MEASUREMENT_COLUMNS: tuple[str, ...] = (
    "measurement_id",
    "run_id",
    "finding_id",
    "project_key",
    "name",
    "metric",
    "unit",
    "direction",
    "argv_sha256",
    "base_commit",
    "head_commit",
    "seed",
    "base_samples_json",
    "head_samples_json",
    "head_raw_json",
    "base_median",
    "head_median",
    "ratio_median",
    "ratio_mad",
    "budget_json",
    "status",
    "reason",
    "exclusive",
    "created_at",
)


class BenchmarksError(ValueError):
    """A measurement cannot be stored, or a project is unknown."""


def _utc_stamp(now: Any = None) -> str:
    """A stored timestamp: UTC, ``YYYY-MM-DD HH:MM:SS``, the format the other tables write."""
    if isinstance(now, datetime):
        moment = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    elif now is not None:
        from agi_maestro.engine import jobs

        moment = jobs.parse_timestamp(now) or datetime.now(timezone.utc)
    else:
        moment = datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _text_or_none(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _int_or_none(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _float_or_none(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _json(value: Any) -> str | None:
    """A JSON column: ``None`` stays ``NULL``, and a list or a table is stored compactly."""
    if value is None:
        return None
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _loads(raw: Any, fallback: Any) -> Any:
    """A stored JSON column, or ``fallback`` when it is missing or unreadable."""
    if raw is None:
        return fallback
    try:
        return json.loads(str(raw))
    except ValueError:
        return fallback


def save_measurement(conn: sqlite3.Connection, measurement: Mapping[str, Any]) -> dict[str, Any]:
    """Store one measurement and return the row as it was written.

    ``project_key``, ``name`` and ``metric`` are required; everything else has a documented default, so part B can
    record a failed run as ``unmeasured`` with only the reason.
    """
    project_key = str(measurement.get("project_key") or "").strip()
    name = str(measurement.get("name") or "").strip()
    metric = str(measurement.get("metric") or "").strip()
    if not project_key or not name or not metric:
        raise BenchmarksError("a measurement needs a project_key, a name and a metric")
    row: dict[str, Any] = {
        "measurement_id": str(measurement.get("measurement_id") or uuid.uuid4().hex),
        "run_id": _text_or_none(measurement.get("run_id")),
        "finding_id": _text_or_none(measurement.get("finding_id")),
        "project_key": project_key,
        "name": name,
        "metric": metric,
        "unit": str(measurement.get("unit") or "s"),
        "direction": str(measurement.get("direction") or "lower"),
        "argv_sha256": str(measurement.get("argv_sha256") or ""),
        "base_commit": _text_or_none(measurement.get("base_commit")),
        "head_commit": str(measurement.get("head_commit") or ""),
        "seed": _int_or_none(measurement.get("seed")),
        "base_samples_json": _json(measurement.get("base_samples")),
        "head_samples_json": _json(measurement.get("head_samples")),
        "head_raw_json": _json(measurement.get("head_raw")),
        "base_median": _float_or_none(measurement.get("base_median")),
        "head_median": _float_or_none(measurement.get("head_median")),
        "ratio_median": _float_or_none(measurement.get("ratio_median")),
        "ratio_mad": _float_or_none(measurement.get("ratio_mad")),
        "budget_json": _json(measurement.get("budget")),
        "status": str(measurement.get("status") or "unmeasured"),
        "reason": _text_or_none(measurement.get("reason")),
        "exclusive": 1 if measurement.get("exclusive") else 0,
        "created_at": _utc_stamp(measurement.get("created_at")),
    }
    placeholders = ", ".join("?" for _ in MEASUREMENT_COLUMNS)
    conn.execute(
        f"INSERT INTO benchmark_measurements({', '.join(MEASUREMENT_COLUMNS)}) VALUES({placeholders})",
        tuple(row[column] for column in MEASUREMENT_COLUMNS),
    )
    return row


def _measurement_from_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """One stored row as the document's measurement block."""
    return {
        "measurement_id": str(row["measurement_id"]),
        "run_id": row["run_id"],
        "finding_id": row["finding_id"],
        "project_key": str(row["project_key"]),
        "name": str(row["name"]),
        "metric": str(row["metric"]),
        "unit": str(row["unit"]),
        "direction": str(row["direction"]),
        "argv_sha256": str(row["argv_sha256"] or ""),
        "base_commit": row["base_commit"],
        "head_commit": str(row["head_commit"] or ""),
        "seed": row["seed"],
        "base_samples": _loads(row["base_samples_json"], []),
        "head_samples": _loads(row["head_samples_json"], []),
        "head_raw": _loads(row["head_raw_json"], []),
        "base_median": row["base_median"],
        "head_median": row["head_median"],
        "ratio_median": row["ratio_median"],
        "ratio_mad": row["ratio_mad"],
        "budget": _loads(row["budget_json"], None),
        "status": str(row["status"]),
        "reason": row["reason"],
        "exclusive": bool(row["exclusive"]),
        "created_at": str(row["created_at"] or ""),
    }


def latest_measurements(
    conn: sqlite3.Connection, project_key: str | None = None, *, limit: int = MAX_MEASUREMENTS
) -> list[dict[str, Any]]:
    """The newest measurements, newest first, at most ``limit`` of them per project.

    With no ``project_key`` the cap is per project, not over the whole table: one project's measurements never push
    another project's out of the document.
    """
    if project_key is not None:
        rows = conn.execute(
            """SELECT * FROM benchmark_measurements WHERE project_key=?
                ORDER BY created_at DESC, rowid DESC LIMIT ?""",
            (str(project_key), int(limit)),
        ).fetchall()
        return [_measurement_from_row(row) for row in rows]
    rows = conn.execute(
        """SELECT * FROM (
               SELECT *, rowid AS measurement_rowid,
                      ROW_NUMBER() OVER (
                          PARTITION BY project_key ORDER BY created_at DESC, rowid DESC
                      ) AS measurement_rank
               FROM benchmark_measurements
           ) WHERE measurement_rank <= ?
           ORDER BY created_at DESC, measurement_rowid DESC""",
        (int(limit),),
    ).fetchall()
    return [_measurement_from_row(row) for row in rows]


def _project_rows(conn: sqlite3.Connection, project_key: str | None) -> list[Mapping[str, Any]]:
    """The projects the document lists: the named one, or every registered project."""
    if project_key is not None:
        row = conn.execute(
            "SELECT project_key, repo_path, repo_rubric_hash FROM projects WHERE project_key=?",
            (project_key,),
        ).fetchone()
        if row is None:
            raise BenchmarksError(f"project {project_key!r} is not registered")
        return [row]
    return conn.execute(
        "SELECT project_key, repo_path, repo_rubric_hash FROM projects ORDER BY project_key ASC"
    ).fetchall()


def benchmarks_document(
    db_path: Path | str,
    project_key: str | None = None,
    *,
    config: Mapping[str, Any] | None = None,
    now: Any = None,
) -> dict[str, Any]:
    """The benchmarks document: per project the declarations and the latest measurements.

    ``project_key`` limits the document to one project (an unknown one is a :class:`BenchmarksError`). ``config`` is
    the parsed ``config.toml``; when it is ``None`` the file is read here, and a file that cannot be read is a
    :class:`BenchmarksError` rather than a silent empty owner source.
    """
    key = str(project_key).strip() if project_key else None
    with connect(Path(db_path)) as conn:
        projects = _project_rows(conn, key)
        measurements = latest_measurements(conn, key)
    if config is None:
        try:
            config = paths.load_config()
        except paths.ConfigError as exc:
            raise BenchmarksError(f"the configuration file cannot be read: {exc}") from exc
    entries: list[dict[str, Any]] = []
    for row in projects:
        project = str(row["project_key"])
        repo_path = row["repo_path"]
        approved = row["repo_rubric_hash"] if "repo_rubric_hash" in row.keys() else None
        resolved = resolve_benchmarks(
            project,
            config=config,
            repo_path=Path(str(repo_path)) if repo_path else None,
            approved_hash=str(approved) if approved else None,
        )
        resolved["measurements"] = [
            measurement for measurement in measurements if measurement["project_key"] == project
        ]
        entries.append(resolved)
    return {
        "generated_at": _utc_stamp(now),
        "project_key": key,
        "count": len(entries),
        "projects": entries,
    }


__all__ = [
    "MAX_MEASUREMENTS",
    "MEASUREMENT_COLUMNS",
    "BenchmarksError",
    "benchmarks_document",
    "latest_measurements",
    "save_measurement",
]
