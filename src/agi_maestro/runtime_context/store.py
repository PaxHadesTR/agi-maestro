"""Storage and the one document of the runtime context (ADR 0017 §1).

``runtime_contexts`` holds one row per project: the mode, the canonical specification, the compose path and its
SHA-256, the pinned image IDs, who approved the declaration and when. The row is kept while the project exists: no
``[retention]`` limit prunes it, and it goes with its project through ``ON DELETE CASCADE``.

:func:`context_document` is the single builder of the document the CLI (``agimaestro context show``), the MCP read
tool (``agimaestro_runtime_context``) and the HTTP API (``GET /api/v1/context``) all return. Per project it carries
the stored declaration, the pins, who approved it and when, and ``state``:

- ``none``: the project declared no runtime context;
- ``ready``: the declaration is stored and its pins still hold;
- ``stale``: a pin no longer holds, with the reasons. The reason text is exactly
  ``context approval stale; run agimaestro context set --project <key>`` plus the specific cause.

In this part staleness checks only the compose file: a missing file, a file that is now a link, or a SHA-256 that
differs from the pin. Image-ID staleness needs Docker, so the document says ``images_checked: false`` and part B
checks the images at start. :func:`check_pins` does both and is what part B and ``context show --check-images`` use.

The pins fail closed: a stored context with no compose SHA-256 in compose mode, with no image IDs, or with an image
the stored IDs do not cover is ``stale`` with a reason, never ``ready``. A :class:`DeclarationError` while checking
the images is one more reason, never a replacement for the ones already collected.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import ci_check
from agi_maestro.db import connect
from agi_maestro.runtime_context.compose import ComposeError, compose_digest, parse_compose, read_compose_bytes
from agi_maestro.runtime_context.declaration import (
    Declaration,
    DeclarationError,
    Inspect,
    resolve_image_id,
)

# The states a project's context has.
STATES: tuple[str, ...] = ("none", "ready", "stale")

# The exact prefix of a stale reason (ADR 0017 §1).
STALE_PREFIX = "context approval stale; run agimaestro context set --project {project_key}"

# The reason a compose pin cannot be checked at all.
REASON_NO_REPOSITORY = "the project has no registered repository"


class ContextError(ValueError):
    """A runtime context cannot be stored, read or removed."""


def stale_reason(project_key: str, cause: str) -> str:
    """The stale reason text: the exact sentence the ADR names, plus the specific cause."""
    return f"{STALE_PREFIX.format(project_key=project_key)}: {cause}"


# --- storage ---------------------------------------------------------------------------------------------------------

def save_context(
    conn: sqlite3.Connection,
    decl: Declaration,
    approved_by: str,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Store (or replace) one project's declaration and its pins, and return the stored row."""
    approver = str(approved_by or "").strip()
    if not approver:
        raise ContextError("the declaration needs the name of the person who approved it")
    spec_json = json.dumps(decl.spec(), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    image_ids_json = json.dumps(decl.image_ids, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    compose_path = decl.compose.path if decl.compose is not None else None
    compose_sha256 = decl.compose.sha256 if decl.compose is not None else None
    stamp = _utc_stamp(now)
    conn.execute(
        """INSERT INTO runtime_contexts(
               project_key, mode, spec_json, compose_path, compose_sha256, image_ids_json,
               approved_by, approved_at, updated_at
           )
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(project_key) DO UPDATE SET
               mode = excluded.mode,
               spec_json = excluded.spec_json,
               compose_path = excluded.compose_path,
               compose_sha256 = excluded.compose_sha256,
               image_ids_json = excluded.image_ids_json,
               approved_by = excluded.approved_by,
               approved_at = excluded.approved_at,
               updated_at = excluded.updated_at""",
        (
            decl.project_key,
            decl.mode,
            spec_json,
            compose_path,
            compose_sha256,
            image_ids_json,
            approver,
            stamp,
            stamp,
        ),
    )
    stored = load_context(conn, decl.project_key)
    if stored is None:  # pragma: no cover - the insert above always leaves a row
        raise ContextError(f"the runtime context of project {decl.project_key!r} was not stored")
    return stored


def remove_context(conn: sqlite3.Connection, project_key: str) -> dict[str, Any]:
    """Remove one project's declaration; a project without one is refused."""
    key = str(project_key or "").strip()
    if not key:
        raise ContextError("a project key is required")
    row = conn.execute(
        "SELECT project_key FROM runtime_contexts WHERE project_key=?", (key,)
    ).fetchone()
    if row is None:
        raise ContextError(f"project {key!r} has no runtime context")
    conn.execute("DELETE FROM runtime_contexts WHERE project_key=?", (key,))
    return {"removed": True, "project_key": key}


def load_context(conn: sqlite3.Connection, project_key: str) -> dict[str, Any] | None:
    """One project's stored declaration and pins, or ``None`` when it has none."""
    row = conn.execute(
        "SELECT * FROM runtime_contexts WHERE project_key=?", (str(project_key),)
    ).fetchone()
    if row is None:
        return None
    return _context_from_row(row)


def _context_from_row(row: Mapping[str, Any]) -> dict[str, Any]:
    """One stored row as the document's context block."""
    return {
        "project_key": str(row["project_key"]),
        "mode": str(row["mode"]),
        "spec": _loads(row["spec_json"], {}),
        "compose_path": row["compose_path"],
        "compose_sha256": row["compose_sha256"],
        "image_ids": _loads(row["image_ids_json"], {}),
        "approved_by": str(row["approved_by"] or ""),
        "approved_at": str(row["approved_at"] or ""),
        "updated_at": str(row["updated_at"] or ""),
    }


def _loads(raw: Any, fallback: Any) -> Any:
    """A stored JSON column, or ``fallback`` when it is missing or unreadable."""
    if raw is None:
        return fallback
    try:
        return json.loads(str(raw))
    except ValueError:
        return fallback


def _utc_stamp(now: datetime | None = None) -> str:
    """A stored timestamp: UTC, ``YYYY-MM-DD HH:MM:SS``, the format the other tables write."""
    moment = now or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# --- the pins ---------------------------------------------------------------------------------------------------------

def check_pins(
    context: Mapping[str, Any],
    *,
    repo_root: Path | None,
    inspect: Inspect | None = None,
    runtime: ci_check.DockerRuntime | None = None,
) -> list[str]:
    """Every reason the declaration's pins no longer hold: the compose file's SHA-256 and each image's local ID.

    ``repo_root`` is the directory the compose path is read from: the sandbox passes the *exported snapshot*, never
    the live working tree. ``runtime`` is the Docker runtime the image IDs are checked through; ``None`` detects it.
    """
    return _pin_reasons(
        context, repo_root=repo_root, inspect=inspect, runtime=runtime, check_images=True
    )


def check_image_pins(
    context: Mapping[str, Any],
    *,
    inspect: Inspect | None = None,
    runtime: ci_check.DockerRuntime | None = None,
) -> list[str]:
    """Every reason the declaration's image pins no longer hold, checked live; no compose file is read.

    A benchmark that does not need the application runs with ``--network none`` and only the pinned image, so the
    compose file of either side's snapshot plays no part in its measurement (ADR 0017 §3): only the stored image IDs
    are checked, each against the local image Docker has now.
    """
    return _image_pin_reasons(
        context, _declared_images(context), inspect, runtime=runtime, check_images=True
    )


def _pin_reasons(
    context: Mapping[str, Any],
    *,
    repo_root: Path | None,
    inspect: Inspect | None,
    runtime: ci_check.DockerRuntime | None = None,
    check_images: bool,
) -> list[str]:
    """The pin reasons: the compose file's pin, then the image pins when ``check_images`` asks Docker.

    The pins fail closed: a stored context that names no compose SHA-256, that stores no image IDs, or that names an
    image the stored IDs do not cover is stale, never ready.
    """
    reasons: list[str] = []
    images: list[str] = []
    if str(context.get("mode") or "") == "compose":
        compose_reasons, images = _compose_pin_reasons(context, repo_root)
        reasons.extend(compose_reasons)
    else:
        images = _declared_images(context)
    reasons.extend(
        _image_pin_reasons(context, images, inspect, runtime=runtime, check_images=check_images)
    )
    return reasons


def _declared_images(context: Mapping[str, Any]) -> list[str]:
    """The image references the stored declaration names, in image mode."""
    spec = context.get("spec")
    if not isinstance(spec, Mapping):
        return []
    image = spec.get("image")
    return [str(image)] if isinstance(image, str) and image else []


def _compose_pin_reasons(
    context: Mapping[str, Any], repo_root: Path | None
) -> tuple[list[str], list[str]]:
    """The compose file's pin and the images it declares: missing, now a link, or a SHA-256 that differs."""
    path = context.get("compose_path")
    pinned = context.get("compose_sha256")
    if not path:
        return ["the declaration names no compose file"], []
    if not pinned:
        return [f"the declaration stores no sha256 for the compose file {path}"], []
    if repo_root is None:
        return [REASON_NO_REPOSITORY], []
    try:
        data = read_compose_bytes(Path(repo_root), str(path))
    except ComposeError as exc:
        return [str(exc)], []
    digest = compose_digest(data)
    reasons: list[str] = []
    if digest != str(pinned):
        reasons.append(f"the compose file {path} changed (sha256 {digest}, pinned {pinned})")
    return reasons, _compose_images(context, data)


def _compose_images(context: Mapping[str, Any], data: bytes) -> list[str]:
    """The image references the compose file declares, or none when it no longer reads as a plan."""
    spec = context.get("spec")
    if not isinstance(spec, Mapping):
        return []
    compose = spec.get("compose")
    service = compose.get("service") if isinstance(compose, Mapping) else None
    if not isinstance(service, str) or not service:
        return []
    port = spec.get("port")
    try:
        plan = parse_compose(
            data,
            service=service,
            port=port if isinstance(port, int) and not isinstance(port, bool) else None,
        )
    except ComposeError:
        return []
    return plan.images()


def _image_pin_reasons(
    context: Mapping[str, Any],
    images: list[str],
    inspect: Inspect | None,
    *,
    runtime: ci_check.DockerRuntime | None = None,
    check_images: bool,
) -> list[str]:
    """Each image's pin: no stored ID, missing locally, or an ID that no longer matches the stored one."""
    image_ids = context.get("image_ids")
    if not isinstance(image_ids, Mapping) or not image_ids:
        return ["the declaration stores no image IDs"]
    reasons: list[str] = []
    for reference in images:
        if reference not in image_ids:
            reasons.append(f'image "{reference}" has no pinned ID')
    if not check_images:
        return reasons
    for reference, pinned in sorted(image_ids.items()):
        try:
            current = resolve_image_id(str(reference), inspect=inspect, runtime=runtime)
        except DeclarationError as exc:
            # A Docker failure is one more reason, never a replacement for the ones already collected.
            reasons.append(str(exc))
            continue
        if current is None:
            reasons.append(f'image "{reference}" is not present locally')
            continue
        if str(current) != str(pinned):
            reasons.append(f'image "{reference}" now has ID {current}, pinned {pinned}')
    return reasons


# --- the one document -------------------------------------------------------------------------------------------------

def context_document(
    db_path: Path | str,
    project_key: str | None = None,
    *,
    repo_root_for: Callable[[str], Path | None] | None = None,
    inspect: Inspect | None = None,
    check_images: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """The runtime context document: per project, the declaration, the pins and the state.

    ``project_key`` limits the document to one project (an unknown one is a :class:`ContextError`). ``repo_root_for``
    maps a project key to its registered repository; it is read from the database when it is ``None``. ``check_images``
    asks Docker for each image's ID, which is what ``context show --check-images`` and part B do; the default document
    says ``images_checked: false`` and checks only the compose file.
    """
    key = str(project_key).strip() if project_key else None
    with connect(Path(db_path)) as conn:
        projects = _project_keys(conn, key)
        contexts = {row_key: _context_from_row(row) for row_key, row in _context_rows(conn, key).items()}
    resolver = repo_root_for if repo_root_for is not None else _repo_root_reader(Path(db_path))
    entries: list[dict[str, Any]] = []
    for project in projects:
        context = contexts.get(project)
        if context is None:
            entries.append(_empty_entry(project))
            continue
        reasons = _pin_reasons(
            context,
            repo_root=resolver(project) if context["mode"] == "compose" else None,
            inspect=inspect,
            check_images=check_images,
        )
        entries.append(_entry(project, context, reasons))
    return {
        "generated_at": _utc_stamp(now),
        "project_key": key,
        "count": len(entries),
        "images_checked": bool(check_images),
        "contexts": entries,
    }


def _project_keys(conn: sqlite3.Connection, project_key: str | None) -> list[str]:
    """The projects the document lists: the named one, or every registered project."""
    if project_key is not None:
        row = conn.execute(
            "SELECT project_key FROM projects WHERE project_key=?", (project_key,)
        ).fetchone()
        if row is None:
            raise ContextError(f"project {project_key!r} is not registered")
        return [str(row["project_key"])]
    return [
        str(row["project_key"])
        for row in conn.execute("SELECT project_key FROM projects ORDER BY project_key ASC")
    ]


def _context_rows(conn: sqlite3.Connection, project_key: str | None) -> dict[str, Mapping[str, Any]]:
    """The stored rows the document needs, keyed by project."""
    if project_key is not None:
        rows = conn.execute(
            "SELECT * FROM runtime_contexts WHERE project_key=?", (project_key,)
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM runtime_contexts ORDER BY project_key ASC").fetchall()
    return {str(row["project_key"]): row for row in rows}


def _repo_root_reader(db_path: Path) -> Callable[[str], Path | None]:
    """A resolver that reads each project's registered repository from the database."""

    def resolve(project_key: str) -> Path | None:
        with connect(db_path) as conn:
            row = conn.execute(
                "SELECT repo_path FROM projects WHERE project_key=?", (project_key,)
            ).fetchone()
        if row is None or not row["repo_path"]:
            return None
        return Path(str(row["repo_path"]))

    return resolve


def _empty_entry(project_key: str) -> dict[str, Any]:
    """A project that declared no runtime context."""
    return {
        "project_key": project_key,
        "state": "none",
        "reasons": [],
        "mode": None,
        "spec": None,
        "compose_path": None,
        "compose_sha256": None,
        "image_ids": {},
        "approved_by": None,
        "approved_at": None,
        "updated_at": None,
    }


def _entry(project_key: str, context: Mapping[str, Any], reasons: list[str]) -> dict[str, Any]:
    """One project's entry: the stored declaration, its pins and its state."""
    return {
        "project_key": project_key,
        "state": "stale" if reasons else "ready",
        "reasons": [stale_reason(project_key, cause) for cause in reasons],
        "mode": context["mode"],
        "spec": context["spec"],
        "compose_path": context["compose_path"],
        "compose_sha256": context["compose_sha256"],
        "image_ids": context["image_ids"],
        "approved_by": context["approved_by"],
        "approved_at": context["approved_at"],
        "updated_at": context["updated_at"],
    }


__all__ = [
    "STALE_PREFIX",
    "STATES",
    "ContextError",
    "check_image_pins",
    "check_pins",
    "context_document",
    "load_context",
    "remove_context",
    "save_context",
    "stale_reason",
]
