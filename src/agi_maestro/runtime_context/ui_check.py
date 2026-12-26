"""``UI-RUNTIME``'s run: the browser container, the crawl, the flows and their evidence (ADR 0017 §2).

:func:`run_ui_check` starts the project's application in the sandbox, runs the program's own browser runner on the
sandbox's network, and answers the scrubbed hits the findings are built from. Nothing here raises for a check
problem: a missing image, a missing or mismatched asset, a stale declaration, a sandbox that cannot start and a
runner that fails are all an ``UNAVAILABLE`` document with the reason the report's scope shows.

**The container.** The exact shape that worked live (Chromium 159, axe found ``button-name`` and ``image-alt`` as
critical, a planted console error and a page error were caught)::

    run --rm --pull never --network <net> --cap-drop=ALL --security-opt=no-new-privileges:true --read-only
    --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 -e HOME=/tmp -e PYTHONPATH=/agimaestro-site --shm-size=256m
    --pids-limit 512 --memory 2g --cpus 2 --user pwuser
    --mount type=volume,src=<site volume>,dst=/agimaestro-site,readonly
    -v <runner dir>:/agimaestro:ro --entrypoint python <image> /agimaestro/ui_runner.py <job json>

Docker's DEFAULT seccomp profile applies: never ``--privileged`` and never ``seccomp=unconfined``. Chromium is
launched with ``--no-sandbox`` because the container is its sandbox. The site volume and the ``/agimaestro``
directory are two separate read-only mounts, because a mount nested inside a read-only mount fails (verified live).

**The job** is one argv JSON string, the runner's last argument. Stdin is not used: ``docker_argv`` already uses it
for the WSL empty-argument trick, and the two must never compete for it.

**Nothing raw is written to disk.** Each hit's ``message`` is scrubbed with
:func:`agi_maestro.runtime_signals.pipeline.scrub_text` and mined with
:func:`agi_maestro.runtime_signals.pipeline.mine_template` in memory as soon as the document is parsed, and only the
template is kept. The application's own logs go through the sandbox's in-memory pipeline into
``sandbox_log_signatures`` for this run, never into ``runtime_signatures``.

**Screenshots** are off by default. With ``[ui] keep_screenshots = true`` the runner returns one per page or flow
that produced a hit, bounded to 512 KB each and 50 in all, and the check writes them under
``reports/<run_id>/screenshots/``. They are never sent to a model and never exported; ``[retention]
screenshot_days`` prunes them.

**The file pointers.** Every hit carries ``at``, the container's clock in UTC epoch milliseconds. After the browser
run, :func:`correlate_hits` gives each ``http_5xx`` and ``page_error`` hit a file location from the application's own
log frames: a signature of level ``ERROR`` or ``CRITICAL`` whose ``[first_seen_at, last_seen_at]`` window overlaps
``[at - 2 s, at + 2 s]``, the one closest in time, and never a guess when two are equally close. The location is
verified before it is used (:func:`verify_location`): a relative path inside the snapshot, a regular file at the
audited commit (never a link), not a secret or database file, and a line within the file's line count. Only then the
hit carries ``file_path``, ``line`` and ``location_source = "sandbox_log_frame"``. Console errors, accessibility
violations and flow hits never get a pointer: there is no reliable correlation for them.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import ci_check, paths, tool_runner
from agi_maestro.db import connect
from agi_maestro.runtime_context import ui_assets
from agi_maestro.runtime_context.declaration import (
    DEFAULT_CONTEXT_CPUS,
    DEFAULT_CONTEXT_MEMORY_MB,
    DeclarationError,
    divide_caps,
    resolve_image_id,
)
from agi_maestro.runtime_context.sandbox import (
    DockerRunner,
    Sandbox,
    SandboxUnavailable,
    TARGET_ALIAS,
    default_runner,
    docker_isolates_networks,
    hardening_args,
    inspect_image,
    label_args,
    split_location,
    store_sandbox_signatures,
)
from agi_maestro.runtime_signals.pipeline import mine_template, scrub_text

# The check, its category and its evidence class (ADR 0017 §2, "Evidence: E1").
CHECK_ID = "UI-RUNTIME"
CATEGORY = "ui"
EVIDENCE_CLASS = "E1"
# The statuses the check's document carries.
STATUS_RAN = "RAN"
STATUS_UNAVAILABLE = "UNAVAILABLE"
# The browser container's own shape (ADR 0017 §2).
BROWSER_USER = "pwuser"
BROWSER_TMPFS = "/tmp:rw,nosuid,nodev,size=512m,mode=1777"
BROWSER_SHM_SIZE = "256m"
BROWSER_PIDS_LIMIT = "512"
BROWSER_PYTHONPATH = ui_assets.SITE_MOUNT
# The crawl's bounds and the run's total cap (ADR 0017 §2).
CRAWL_DEPTH = 2
CRAWL_MAX_PAGES = 30
CRAWL_MAX_QUERY_VARIANTS = 5
PAGE_TIMEOUT_MS = 15000
NETWORK_QUIET_MS = 2000
TOTAL_TIMEOUT_SECONDS = 900
# The runner's output is read through the bounded reader, 4 MB.
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
OUTPUT_TOO_LARGE_REASON = "the browser runner's output is larger than 4 MB"
# The screenshots: 512 KB each, at most 50, and only when the owner asked for them.
MAX_SCREENSHOT_BYTES = 512 * 1024
MAX_SCREENSHOTS = 50
SCREENSHOTS_DIR = "screenshots"
# The `[ui]` settings (ADR 0017 §2).
DEFAULT_KEEP_SCREENSHOTS = False
UI_SETTINGS: tuple[str, ...] = ("keep_screenshots",)
# The reason a missing image or asset gives, with the command that fixes it.
PULL_COMMAND = "agimaestro tools pull --tool playwright"
REASON_IMAGE_MISSING = f"the browser image is not present; run `{PULL_COMMAND}`"
REASON_DOCKER_UNREACHABLE = "Docker is not reachable on this host"
# The verified file pointer (ADR 0017 §2): the hit kinds that may get one, the log levels that may give one, the
# window around a hit's own time, and the value the finding records as the pointer's source.
LOCATION_SOURCE = "sandbox_log_frame"
LOCATION_KINDS: tuple[str, ...] = ("http_5xx", "page_error")
LOCATION_LEVELS: tuple[str, ...] = ("ERROR", "CRITICAL")
LOCATION_WINDOW_SECONDS = 2
# The git tree modes that are a regular file: a link (120000) and a directory (040000) are never a pointer's target.
REGULAR_FILE_MODES: tuple[str, ...] = ("100644", "100755")
# The bound of one `git show` of a file the pointer names.
GIT_TIMEOUT_SECONDS = 60

_SLUG_RE = re.compile(r"[^A-Za-z0-9_.-]+")


class UiCheckError(RuntimeError):
    """The check cannot run; the message is the reason the report's scope records."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = str(reason)


# --- the settings -----------------------------------------------------------------------------------------------------

def ui_settings(config: Mapping[str, Any] | None = None) -> dict[str, bool]:
    """``[ui] keep_screenshots``: off by default, and a value that is not a boolean is refused.

    A section that cannot be read is never a default: a bad setting raises :class:`UiCheckError` naming the key, the
    way ``maintenance.prune`` refuses a bad ``[retention]``.
    """
    if config is None:
        try:
            config = paths.load_config()
        except paths.ConfigError as exc:
            raise UiCheckError(f"the configuration file cannot be read: {exc}") from exc
    node = config.get("ui") if isinstance(config, Mapping) else None
    if node is None:
        return {"keep_screenshots": DEFAULT_KEEP_SCREENSHOTS}
    if not isinstance(node, Mapping):
        raise UiCheckError("[ui] must be a table")
    for key in node:
        if str(key) not in UI_SETTINGS:
            raise UiCheckError(f"[ui] has the unknown key {key!r}; known: {', '.join(UI_SETTINGS)}")
    raw = node.get("keep_screenshots", DEFAULT_KEEP_SCREENSHOTS)
    if not isinstance(raw, bool):
        raise UiCheckError(f"[ui] keep_screenshots must be true or false, not {raw!r}")
    return {"keep_screenshots": bool(raw)}


# --- the declaration --------------------------------------------------------------------------------------------------

def declared_service(context: Mapping[str, Any]) -> str:
    """The service the browser reaches: the declared compose service, or ``app`` in image mode."""
    spec = context.get("spec")
    spec = spec if isinstance(spec, Mapping) else {}
    if str(context.get("mode") or "") == "compose":
        compose = spec.get("compose")
        service = compose.get("service") if isinstance(compose, Mapping) else None
        if isinstance(service, str) and service:
            return service
    return "app"


def declared_port(context: Mapping[str, Any]) -> int:
    """The port the application listens on, as the declaration stores it."""
    spec = context.get("spec")
    port = spec.get("port") if isinstance(spec, Mapping) else None
    if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536:
        return int(port)
    raise UiCheckError("the declaration names no port")


def start_path(context: Mapping[str, Any]) -> str:
    """The crawl's start page: the declaration's readiness path, or ``/``."""
    spec = context.get("spec")
    readiness = spec.get("readiness") if isinstance(spec, Mapping) else None
    path = readiness.get("path") if isinstance(readiness, Mapping) else None
    text = str(path or "/").strip() or "/"
    return text if text.startswith("/") else "/"


def declared_flows(
    db: Path | str, project_key: str, repo_path: Path | str | None, config: Mapping[str, Any] | None
) -> list[dict[str, Any]]:
    """The project's declared ``[[ui_flows]]``, in declaration order, from both sources.

    The repository's entries are used only while the owner's approval matches the file that is there now, exactly as
    the benchmarks' are: the same pin approves both (ADR 0017 §3).
    """
    from agi_maestro.benchmarks import declarations

    approved: str | None = None
    try:
        with connect(Path(db)) as conn:
            row = conn.execute(
                "SELECT repo_rubric_hash FROM projects WHERE project_key=?", (project_key,)
            ).fetchone()
            approved = str(row["repo_rubric_hash"]) if row is not None and row["repo_rubric_hash"] else None
    except Exception:  # noqa: BLE001 - an unreadable approval uses the owner's entries alone
        approved = None
    resolved = declarations.resolve_benchmarks_ordered(
        project_key, config=config, repo_path=repo_path, approved_hash=approved
    )
    return [dict(entry) for entry in resolved.get("ui_flows") or []]


# --- the job ----------------------------------------------------------------------------------------------------------

def job_document(
    context: Mapping[str, Any],
    flows: Sequence[Mapping[str, Any]],
    *,
    screenshots: bool,
    pages: Sequence[str] | None = None,
    crawl: bool | None = None,
) -> dict[str, Any]:
    """The job the runner reads: the base URL, the crawl's bounds, the flows and the axe path.

    ``pages`` bounds the run to exactly those relative paths instead of the crawl: the runner visits them in order and
    follows no link, which is what the recheck of a fix needs (ADR 0017 §2). Without it the crawl starts at the
    declaration's readiness path. ``crawl = False`` turns the crawl off entirely: a recheck of a finding that lists
    only flows runs exactly those flows and visits no page, because an empty page list means "no page", never
    "crawl".
    """
    port = declared_port(context)
    document: dict[str, Any] = {
        # The browser reaches the declared service by the sandbox's target alias, never by the service's own name
        # (a service named like an HSTS-preloaded top-level domain would be forced to HTTPS).
        "base_url": f"http://{TARGET_ALIAS}:{port}",
        "start_path": start_path(context),
        "depth": CRAWL_DEPTH,
        "max_pages": CRAWL_MAX_PAGES,
        "max_query_variants": CRAWL_MAX_QUERY_VARIANTS,
        "page_timeout_ms": PAGE_TIMEOUT_MS,
        "network_quiet_ms": NETWORK_QUIET_MS,
        "flows": [
            {
                "name": str(flow.get("name") or ""),
                "start": str(flow.get("start") or "/"),
                "steps": [dict(step) for step in flow.get("steps") or []],
                "timeout": int(flow.get("timeout") or 60),
            }
            for flow in flows
        ],
        "axe_path": f"{ui_assets.RUNNER_DIR}/{ui_assets.AXE_NAME}",
        "screenshots": bool(screenshots),
    }
    if pages:
        document["pages"] = [str(page) for page in pages]
        document["depth"] = 0
        document["crawl"] = False
    elif crawl is False:
        # A recheck of a flows-only finding: no page is visited and no link is followed, so the run is exactly the
        # listed flows. An empty page list is "no page", never "crawl" (ADR 0017 §2).
        document["pages"] = []
        document["depth"] = 0
        document["crawl"] = False
    return document


def browser_argv(
    *,
    runtime: ci_check.DockerRuntime,
    image_id: str,
    network: str,
    caps: tuple[float, int],
    volume: str,
    runner_dir: Path,
    labels: Sequence[str],
    job: Mapping[str, Any],
) -> list[str]:
    """The browser container's argv: the documented shape, with the divided caps and the two read-only mounts."""
    return [
        "run", "--rm", "--pull", "never",
        "--network", network,
        *hardening_args(caps, tmpfs=(BROWSER_TMPFS,)),
        "-e", f"PYTHONPATH={BROWSER_PYTHONPATH}",
        "--shm-size", BROWSER_SHM_SIZE,
        "--user", BROWSER_USER,
        "--mount", f"type=volume,src={volume},dst={ui_assets.SITE_MOUNT},readonly",
        "-v", f"{runtime.path(Path(runner_dir))}:{ui_assets.RUNNER_DIR}:ro",
        *labels,
        "--entrypoint", "python",
        image_id,
        f"{ui_assets.RUNNER_DIR}/{ui_assets.RUNNER_NAME}",
        json.dumps(dict(job), sort_keys=True),
    ]


# --- the document -----------------------------------------------------------------------------------------------------

def unavailable(reason: str) -> dict[str, Any]:
    """The document of a check that did not run: the reason the report's scope shows.

    It carries every key a run's document carries, so a reader never has to test for one: ``teardown`` is ``None``
    because no sandbox was torn down, and ``flows`` is empty because no flow ran.
    """
    return {
        "check_id": CHECK_ID,
        "status": STATUS_UNAVAILABLE,
        "reason": str(reason),
        "pages": [],
        "page_statuses": {},
        "flows": [],
        "hits": [],
        "screenshots": {},
        "context_id": None,
        "log_signatures": 0,
        "sandbox": None,
        "teardown": None,
        "truncated": False,
        "page_capped": False,
    }


def scrub_hits(hits: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Every hit with its message replaced by the scrubbed template, in memory, before anything is stored.

    The raw text never leaves this function: ``scrub_text`` removes secrets and personal data, ``mine_template``
    replaces the dynamic literals with placeholders, and only the template is kept. A hit without a message is
    returned as it is.
    """
    cleaned: list[dict[str, Any]] = []
    for hit in hits:
        if not isinstance(hit, Mapping):
            continue
        entry = {str(key): value for key, value in hit.items()}
        message = entry.get("message")
        if isinstance(message, str) and message:
            entry["message"] = mine_template(scrub_text(message))
        else:
            entry.pop("message", None)
        cleaned.append(entry)
    return cleaned


def _count(value: Any) -> int:
    """A whole number from a document field, or 0 when it does not hold one."""
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


# --- the file pointers ------------------------------------------------------------------------------------------------

def _epoch_seconds(value: Any) -> float | None:
    """One stored UTC stamp (``YYYY-MM-DD HH:MM:SS``, second resolution) as epoch seconds, or ``None``."""
    text = str(value or "").strip()
    if not text:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def _log_candidate(signature: Any) -> dict[str, Any] | None:
    """One log signature that may give a hit a pointer: an error level, a mapped frame and a readable window."""
    if str(getattr(signature, "level", "") or "").upper() not in LOCATION_LEVELS:
        return None
    location = str(getattr(signature, "mapped_location", "") or "").strip()
    if not location:
        return None
    first = _epoch_seconds(getattr(signature, "first_seen_at", None))
    last = _epoch_seconds(getattr(signature, "last_seen_at", None))
    if first is None or last is None:
        return None
    return {"location": location, "first": first, "last": last}


def _closest_location(at: Any, candidates: Sequence[Mapping[str, Any]]) -> str | None:
    """The mapped location of the log signature closest in time to one hit, or ``None`` (never a guess).

    A candidate is in the window when its ``[first_seen_at, last_seen_at]`` overlaps ``[at - 2 s, at + 2 s]``. The
    distance is 0 while the hit's own time is inside the window, and the gap to the nearer end otherwise. Two
    different locations at the same distance are a tie, and a tie is no pointer at all.
    """
    if isinstance(at, bool) or not isinstance(at, int):
        return None
    moment = at / 1000.0
    low, high = moment - LOCATION_WINDOW_SECONDS, moment + LOCATION_WINDOW_SECONDS
    scored: list[tuple[float, str]] = []
    for candidate in candidates:
        first, last = float(candidate["first"]), float(candidate["last"])
        if first > high or last < low:
            continue
        distance = 0.0 if first <= moment <= last else min(abs(moment - first), abs(moment - last))
        scored.append((distance, str(candidate["location"])))
    if not scored:
        return None
    best = min(distance for distance, _location in scored)
    winners = {location for distance, location in scored if distance == best}
    return winners.pop() if len(winners) == 1 else None


def _relative_path(path: str) -> str:
    """One mapped path as a relative path inside the snapshot, or an empty string when it is not one."""
    text = str(path or "").strip().replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    if not text or text.startswith("/") or re.match(r"^[A-Za-z]:", text):
        return ""
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." for part in parts):
        return ""
    return "/".join(parts)


def _git_text(repo_path: Path | str, *args: str) -> str | None:
    """One git command's stdout in the repository, or ``None`` when it fails (never an exception)."""
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_path), *args],
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return completed.stdout if completed.returncode == 0 else None


def _tree_mode(repo_path: Path | str, commit: str, rel_path: str) -> str:
    """The git tree mode of one path at one commit, or an empty string when the commit does not hold it."""
    listing = _git_text(repo_path, "ls-tree", str(commit), "--", rel_path)
    if not listing:
        return ""
    for line in listing.splitlines():
        fields = line.split("\t", 1)
        if len(fields) != 2 or fields[1].strip() != rel_path:
            continue
        head = fields[0].split()
        if len(head) >= 2 and head[1] == "blob":
            return head[0]
    return ""


def verify_location(
    repo_path: Path | str, commit: str, location: str
) -> tuple[str, int] | None:
    """The verified ``(path, line)`` of one mapped log frame, or ``None`` when it cannot be trusted (ADR 0017 §2).

    The path must be relative and inside the snapshot, a regular file at the audited commit (a link is never a
    pointer's target), not a secret or database file, and the line must be within the file's line count at that
    commit. The file is read from the commit itself (``git show <commit>:<path>``), which is exactly what the
    snapshot exported.
    """
    from agi_maestro.executor import is_forbidden_secret_or_db_file

    path, line = split_location(location)
    if not path or line is None:
        return None
    rel_path = _relative_path(path)
    if not rel_path or is_forbidden_secret_or_db_file(rel_path):
        return None
    if _tree_mode(repo_path, commit, rel_path) not in REGULAR_FILE_MODES:
        return None
    text = _git_text(repo_path, "show", f"{commit}:{rel_path}")
    if text is None:
        return None
    if line < 1 or line > len(text.splitlines()):
        return None
    return rel_path, line


def correlate_hits(
    hits: Sequence[Mapping[str, Any]],
    signatures: Sequence[Any],
    *,
    repo_path: Path | str,
    commit: str,
) -> list[dict[str, Any]]:
    """Every hit, with a verified file pointer where the application's log frames give one (ADR 0017 §2).

    Only an ``http_5xx`` and a ``page_error`` hit may get one: a console error, an accessibility violation and a flow
    hit have no reliable correlation. A hit whose pointer cannot be verified keeps no location at all, so a finding
    built from it stays file-less and is never auto-approved.
    """
    candidates = [entry for entry in (_log_candidate(signature) for signature in signatures) if entry is not None]
    # One verification per location: a run with many hits of one frame must not read the same file again and again.
    verified: dict[str, tuple[str, int] | None] = {}
    out: list[dict[str, Any]] = []
    for hit in hits:
        if not isinstance(hit, Mapping):
            continue
        entry = {str(key): value for key, value in hit.items()}
        if str(entry.get("kind") or "") in LOCATION_KINDS:
            location = _closest_location(entry.get("at"), candidates)
            if location:
                if location not in verified:
                    verified[location] = verify_location(repo_path, commit, location)
                pointer = verified[location]
                if pointer is not None:
                    entry["file_path"], entry["line"] = pointer
                    entry["location_source"] = LOCATION_SOURCE
        out.append(entry)
    return out


def check_summary(document: Mapping[str, Any]) -> dict[str, Any]:
    """The event's summary of one document: the counts per kind, the pages, the flows and the status.

    The hits themselves stay in ``program_check_runs``: the event a reader of the log sees names how many of each
    kind there were, which pages the crawl visited and which flows ran, never a hit's message.
    """
    hits = [hit for hit in document.get("hits") or [] if isinstance(hit, Mapping)]
    kinds: dict[str, int] = {}
    for hit in hits:
        kind = str(hit.get("kind") or "")
        kinds[kind] = kinds.get(kind, 0) + 1
    return {
        "status": str(document.get("status") or ""),
        "reason": str(document.get("reason") or ""),
        "hits": len(hits),
        "kinds": dict(sorted(kinds.items())),
        "pages": [str(page) for page in document.get("pages") or []],
        "flows": [str(flow) for flow in document.get("flows") or []],
        "screenshots": len(document.get("screenshots") or {}),
        "log_signatures": _count(document.get("log_signatures")),
        "truncated": bool(document.get("truncated")),
        "page_capped": bool(document.get("page_capped")),
    }


def _slug(text: str) -> str:
    """A page path or flow name as a file name: only letters, digits, ``_``, ``.`` and ``-``."""
    cleaned = _SLUG_RE.sub("_", str(text or "")).strip("._-")
    return cleaned[:120] or "page"


def screenshots_dir(home: Path, run_id: str) -> Path:
    """``<home>/reports/<run_id>/screenshots``: where the opt-in screenshots are kept."""
    return paths.reports_dir(Path(home)) / str(run_id) / SCREENSHOTS_DIR


def write_screenshots(
    home: Path, run_id: str, screenshots: Sequence[Mapping[str, Any]]
) -> dict[str, str]:
    """Write the runner's screenshots under the run's report directory; returns ``where -> relative path``.

    Each one is bounded to :data:`MAX_SCREENSHOT_BYTES` and at most :data:`MAX_SCREENSHOTS` are written. A screenshot
    that is not valid base64, is over the bound or cannot be written is skipped, never raised: a screenshot is a
    convenience, not evidence.
    """
    written: dict[str, str] = {}
    if not screenshots:
        return written
    target = screenshots_dir(Path(home), run_id)
    for entry in screenshots[:MAX_SCREENSHOTS]:
        if not isinstance(entry, Mapping):
            continue
        where = str(entry.get("where") or "")
        raw = entry.get("png_base64")
        if not where or not isinstance(raw, str) or not raw:
            continue
        try:
            data = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            continue
        if not data or len(data) > MAX_SCREENSHOT_BYTES:
            continue
        try:
            target.mkdir(parents=True, exist_ok=True)
            path = target / f"{_slug(where)}.png"
            path.write_bytes(data)
        except OSError:
            continue
        written[where] = f"{SCREENSHOTS_DIR}/{path.name}"
    return written


# --- the run ----------------------------------------------------------------------------------------------------------

def run_ui_check(
    db: Path | str,
    *,
    project_key: str,
    context: Mapping[str, Any],
    repo_path: Path | str,
    commit: str,
    owner: Mapping[str, Any],
    home: Path | str,
    run_id: str,
    runner: DockerRunner | None = None,
    runtime: ci_check.DockerRuntime | None = None,
    bounded: Callable[[list[str], float], subprocess.CompletedProcess] | None = None,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    config: Mapping[str, Any] | None = None,
    flows: Sequence[Mapping[str, Any]] | None = None,
    pages: Sequence[str] | None = None,
    crawl: bool | None = None,
    keep_screenshots: bool | None = None,
    store_signatures: bool = True,
) -> dict[str, Any]:
    """Run ``UI-RUNTIME`` for one commit and answer the scrubbed document; never raises for a check problem.

    ``context`` is the stored row :func:`agi_maestro.runtime_context.store.load_context` returns, ``owner``
    ``{"job_id": ...}`` or ``{"pid": int, "process_start": int}``, and ``home`` the program's data directory. The
    browser image, the axe asset and the platform's wheels are checked before anything starts; a missing or
    mismatched one is ``UNAVAILABLE`` with the reason and the ``tools pull`` command. The sandbox is started with
    ``extra_containers=1`` (the browser's slot) and torn down in a ``finally``.

    ``pages`` bounds the run to exactly those relative paths instead of the crawl, ``flows`` replaces the project's
    declared flows, and ``crawl = False`` turns the crawl off: the recheck of a fix passes all three, so it runs only
    what its finding listed and never crawls. A recheck also passes ``store_signatures = False``: its log signatures
    are not evidence for an audit run, so they are never written to ``sandbox_log_signatures``.
    """
    home_path = Path(home)
    try:
        settings = ui_settings(config)
    except UiCheckError as exc:
        return unavailable(exc.reason)
    want_screenshots = settings["keep_screenshots"] if keep_screenshots is None else bool(keep_screenshots)
    try:
        return _run(
            db,
            project_key=project_key,
            context=context,
            repo_path=Path(repo_path),
            commit=str(commit),
            owner=owner,
            home=home_path,
            run_id=str(run_id),
            runner=runner,
            runtime=runtime,
            bounded=bounded,
            clock=clock,
            sleep=sleep,
            config=config,
            flows=flows,
            pages=pages,
            crawl=crawl,
            screenshots=want_screenshots,
            store_signatures=bool(store_signatures),
        )
    except SandboxUnavailable as exc:
        return unavailable(exc.reason)
    except (UiCheckError, ui_assets.UiAssetError) as exc:
        return unavailable(getattr(exc, "reason", str(exc)))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return unavailable(f"{type(exc).__name__}: {exc}")


def _run(
    db: Path | str,
    *,
    project_key: str,
    context: Mapping[str, Any],
    repo_path: Path,
    commit: str,
    owner: Mapping[str, Any],
    home: Path,
    run_id: str,
    runner: DockerRunner | None,
    runtime: ci_check.DockerRuntime | None,
    bounded: Callable[[list[str], float], subprocess.CompletedProcess] | None,
    clock: Callable[[], float] | None,
    sleep: Callable[[float], None] | None,
    config: Mapping[str, Any] | None,
    flows: Sequence[Mapping[str, Any]] | None,
    pages: Sequence[str] | None,
    crawl: bool | None,
    screenshots: bool,
    store_signatures: bool,
) -> dict[str, Any]:
    """The check itself: the pins, the sandbox, the browser container, the logs and the teardown."""
    from agi_maestro.benchmarks.runner import bounded_runner

    runtime = runtime if runtime is not None else ci_check.docker_runtime()
    if runtime is None:
        raise UiCheckError(REASON_DOCKER_UNREACHABLE)
    if not docker_isolates_networks(runtime.server_version):
        raise UiCheckError(
            f"Docker {runtime.server_version or 'of an unknown version'} cannot isolate the sandbox's network from "
            f"the host; Docker 28.0 or newer is needed"
        )
    run = runner if runner is not None else default_runner(runtime)
    read = bounded if bounded is not None else bounded_runner(runtime)
    spec = ui_assets.playwright_spec()
    image_id = _image_id(run, runtime, spec)
    platform = ui_assets.docker_platform(run)
    axe = ui_assets.axe_asset(spec)
    axe_reason = tool_runner.verify_asset(home, axe)
    if axe_reason is not None:
        raise UiCheckError(axe_reason)
    wheels = ui_assets.wheel_assets(spec, platform)
    for wheel in wheels:
        reason = tool_runner.verify_asset(home, wheel)
        if reason is not None:
            raise UiCheckError(reason)
    volume = ui_assets.site_volume_name(spec)
    manifest = ui_assets.load_manifest(home, spec)
    if not ui_assets.volume_exists(run, volume):
        raise UiCheckError(
            f"the browser's site volume {volume} is missing; run `{PULL_COMMAND}`"
        )
    ui_assets.verify_volume(run, runtime, image_id, volume, manifest)
    declared = (
        [dict(flow) for flow in flows]
        if flows is not None
        else declared_flows(db, project_key, repo_path, config)
    )
    job = job_document(context, declared, screenshots=screenshots, pages=pages, crawl=crawl)
    sandbox = Sandbox(
        context,
        repo_path,
        commit,
        owner=owner,
        home=home,
        run_id=run_id,
        extra_containers=1,
        runner=run,
        runtime=runtime,
        clock=clock,
        sleep=sleep,
    )
    document: dict[str, Any] = unavailable("the check did not finish")
    try:
        sandbox.start()
        document = _browser_run(
            sandbox,
            runtime=runtime,
            read=read,
            image_id=image_id,
            volume=volume,
            job=job,
            home=home,
            run_id=run_id,
            project_key=project_key,
            owner=owner,
            screenshots=screenshots,
        )
        document["flows"] = [str(flow.get("name") or "") for flow in job["flows"]]
        signatures = sandbox.logs()
        if signatures and store_signatures:
            with connect(Path(db)) as conn:
                store_sandbox_signatures(conn, run_id, signatures)
                conn.commit()
        document["log_signatures"] = len(signatures)
        # The pointers come after the logs: a hit's own time is correlated with the frames the application's log
        # mapped, and only a location that verifies against the audited commit is kept (ADR 0017 §2).
        document["hits"] = correlate_hits(
            [hit for hit in document.get("hits") or [] if isinstance(hit, Mapping)],
            signatures,
            repo_path=repo_path,
            commit=commit,
        )
        document["sandbox"] = sandbox.document()
    finally:
        document["teardown"] = sandbox.teardown()
    return document


def _image_id(run: DockerRunner, runtime: ci_check.DockerRuntime, spec: Any) -> str:
    """The pinned local ID of the browser image; a missing one is the ``tools pull`` reason."""
    try:
        image_id = resolve_image_id(
            spec.image, inspect=lambda argv: inspect_image(run, runtime, argv), runtime=runtime
        )
    except DeclarationError as exc:
        raise UiCheckError(f"the browser image cannot be inspected: {exc}") from exc
    if image_id is None:
        raise UiCheckError(REASON_IMAGE_MISSING)
    return image_id


def _browser_run(
    sandbox: Sandbox,
    *,
    runtime: ci_check.DockerRuntime,
    read: Callable[[list[str], float], subprocess.CompletedProcess],
    image_id: str,
    volume: str,
    job: Mapping[str, Any],
    home: Path,
    run_id: str,
    project_key: str,
    owner: Mapping[str, Any],
    screenshots: bool,
) -> dict[str, Any]:
    """Prepare the per-run directory, run the browser container and parse its one JSON document."""
    from agi_maestro.benchmarks.runner import OutputTooLarge

    if sandbox.context_id is None or sandbox.network is None:
        raise UiCheckError("the sandbox did not start")
    spec = ui_assets.playwright_spec()
    axe = ui_assets.axe_asset(spec)
    runner_dir = ui_assets.prepare_runner_dir(
        home, sandbox.context_id, tool_runner.asset_path(home, axe)
    )
    caps = _browser_caps(sandbox)
    argv = browser_argv(
        runtime=runtime,
        image_id=image_id,
        network=str(sandbox.network),
        caps=caps,
        volume=volume,
        runner_dir=runner_dir,
        labels=label_args(
            context_id=sandbox.context_id, run_id=run_id, project_key=project_key, owner=owner
        ),
        job=job,
    )
    try:
        completed = read(argv, float(TOTAL_TIMEOUT_SECONDS))
    except OutputTooLarge as exc:
        raise UiCheckError(OUTPUT_TOO_LARGE_REASON) from exc
    except subprocess.TimeoutExpired as exc:
        raise UiCheckError(
            f"the browser run did not finish within {TOTAL_TIMEOUT_SECONDS} s"
        ) from exc
    if completed.returncode != 0:
        stderr = str(completed.stderr or "").strip().splitlines()
        detail = f": {stderr[0][:200]}" if stderr else ""
        raise UiCheckError(f"the browser runner exited {completed.returncode}{detail}")
    document = _parse_document(
        str(completed.stdout or ""), home=home, run_id=run_id, screenshots=screenshots
    )
    document["context_id"] = sandbox.context_id
    return document


def _browser_caps(sandbox: Sandbox) -> tuple[float, int]:
    """The browser's share of the context's cap: the first slot the sandbox reserved with ``extra_containers=1``.

    ``Sandbox.start`` divides the cap over the started containers, then the reserved slots, then the readiness probe,
    which takes the last share. The browser is the first reserved slot, so its share is the one at the started
    containers' count, never the probe's.
    """
    spec = sandbox.spec
    caps = spec.get("caps") if isinstance(spec, Mapping) else None
    cpus = caps.get("cpus") if isinstance(caps, Mapping) else None
    memory = caps.get("memory_mb") if isinstance(caps, Mapping) else None
    started = len(sandbox.document().get("containers") or [])
    if sandbox.extra_containers < 1:
        raise UiCheckError("the sandbox reserved no slot for the browser")
    try:
        shares = divide_caps(
            float(cpus) if cpus is not None else DEFAULT_CONTEXT_CPUS,
            int(memory) if memory is not None else DEFAULT_CONTEXT_MEMORY_MB,
            started + 1 + int(sandbox.extra_containers),
        )
    except (DeclarationError, TypeError, ValueError) as exc:
        raise UiCheckError(f"the context's caps cannot be divided: {exc}") from exc
    return shares[started]


def _parse_document(
    text: str, *, home: Path, run_id: str, screenshots: bool
) -> dict[str, Any]:
    """The runner's one JSON document, scrubbed and bounded; anything else is a check error."""
    try:
        data = json.loads(text.strip() or "{}")
    except ValueError as exc:
        raise UiCheckError(f"the browser runner's output is not JSON: {exc}") from exc
    if not isinstance(data, Mapping):
        raise UiCheckError("the browser runner's output is not a JSON object")
    error = data.get("error")
    if isinstance(error, str) and error:
        raise UiCheckError(f"the browser runner refused the job: {error[:500]}")
    pages = [str(page) for page in data.get("pages") or [] if isinstance(page, str)]
    statuses = data.get("page_statuses")
    page_statuses = (
        {
            str(page): (status if isinstance(status, int) and not isinstance(status, bool) else None)
            for page, status in statuses.items()
        }
        if isinstance(statuses, Mapping)
        else {}
    )
    hits = scrub_hits([hit for hit in data.get("hits") or [] if isinstance(hit, Mapping)])
    written = (
        write_screenshots(home, run_id, [entry for entry in data.get("screenshots") or [] if isinstance(entry, Mapping)])
        if screenshots
        else {}
    )
    return {
        "check_id": CHECK_ID,
        "status": STATUS_RAN,
        "reason": "",
        "pages": pages,
        "page_statuses": page_statuses,
        "flows": [],
        "hits": hits,
        "screenshots": written,
        "context_id": None,
        "log_signatures": 0,
        "sandbox": None,
        "truncated": bool(data.get("truncated")),
        # The crawl stopped at its page cap with pages it never visited, so the run saw a part of the application.
        "page_capped": bool(data.get("page_capped")),
    }


__all__ = [
    "BROWSER_PIDS_LIMIT",
    "BROWSER_PYTHONPATH",
    "BROWSER_SHM_SIZE",
    "BROWSER_TMPFS",
    "BROWSER_USER",
    "CATEGORY",
    "CHECK_ID",
    "CRAWL_DEPTH",
    "CRAWL_MAX_PAGES",
    "CRAWL_MAX_QUERY_VARIANTS",
    "DEFAULT_KEEP_SCREENSHOTS",
    "EVIDENCE_CLASS",
    "GIT_TIMEOUT_SECONDS",
    "LOCATION_KINDS",
    "LOCATION_LEVELS",
    "LOCATION_SOURCE",
    "LOCATION_WINDOW_SECONDS",
    "MAX_OUTPUT_BYTES",
    "MAX_SCREENSHOTS",
    "MAX_SCREENSHOT_BYTES",
    "NETWORK_QUIET_MS",
    "OUTPUT_TOO_LARGE_REASON",
    "PAGE_TIMEOUT_MS",
    "PULL_COMMAND",
    "REASON_DOCKER_UNREACHABLE",
    "REASON_IMAGE_MISSING",
    "REGULAR_FILE_MODES",
    "SCREENSHOTS_DIR",
    "STATUS_RAN",
    "STATUS_UNAVAILABLE",
    "TOTAL_TIMEOUT_SECONDS",
    "UI_SETTINGS",
    "UiCheckError",
    "browser_argv",
    "check_summary",
    "correlate_hits",
    "declared_flows",
    "declared_port",
    "declared_service",
    "job_document",
    "run_ui_check",
    "screenshots_dir",
    "scrub_hits",
    "start_path",
    "ui_settings",
    "unavailable",
    "verify_location",
    "write_screenshots",
]
