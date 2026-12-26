"""Publishing a run's report into the audited repository (ADR 0020 §6).

A project setting, off by default: ``report_publish`` (``off`` or ``on``), the folder inside the repository
(``report_publish_path``, ``reports/agi-maestro`` by default) and the branch the reports live on
(``report_publish_branch``, ``agi-maestro-reports`` by default). When it is on, a run whose report became final is
published as ordinary files beside the code it describes:

- ``<path>/<run_id>/review-report.md`` and ``<path>/<run_id>/findings.json``;
- an updated ``<path>/README.md`` listing the runs, newest first; a ``README.md`` the program did not write is kept
  as it is and the index is ``<path>/AGI-MAESTRO-REPORTS.md``.

Both files pass the program's redaction first (:func:`agi_maestro.redaction.redact_for_publish`): secrets, tokens,
the audited repository's own path, the owner's home and data directories, every other absolute machine path and the
owner's user name are masked, and a file whose redaction fails is never published.

**How it is published.** The commit is built with git's plumbing — ``hash-object``, ``mktree`` and ``commit-tree`` —
on top of ``origin/<branch>``, so the owner's working tree, index and current branch are never touched: nothing here
writes a file inside the repository, checks anything out or moves ``HEAD``. The push is
``git push origin <sha>:refs/heads/<branch>`` without force; a rejected push fetches the branch again and rebuilds
the commit, up to :data:`MAX_PUSH_ATTEMPTS` times. The author is the repository's configured ``user.name`` and
``user.email``, and the message names the run.

**What is remembered.** ``report_publications`` (migration 48) holds one row per run that finished while the setting
was on: ``pending`` when the report became final, ``published`` with the commit that carried it, or ``parked`` with
the reason a push failed. A published run is skipped, and a parked one is retried by the next run's job. The folder
and the branch a row records are what the run was queued for; the retry uses the project's settings as they are when
it runs, because the owner's latest wish is the one that counts. A project whose setting is no longer ``on``
publishes nothing and marks nothing, so turning it off stops a parked run from being published after all.

**The two seams.** ``gh`` and ``git`` are the computer's own programs, with the computer's own credentials, so both
run through :data:`RUN` — one injectable runner, as ``sarif`` and ``auto_delivery`` do — and a test fakes every call
without a network.
"""

from __future__ import annotations

import getpass
import json
import re
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import osplatform, paths, redaction
from agi_maestro.db import connect

# The three settings, and the two defaults the migration writes.
MODE_OFF = "off"
MODE_ON = "on"
MODES: tuple[str, ...] = (MODE_OFF, MODE_ON)
DEFAULT_PATH = "reports/agi-maestro"
DEFAULT_BRANCH = "agi-maestro-reports"

# The states of one run's publication.
PENDING = "pending"
PUBLISHED = "published"
PARKED = "parked"
STATUSES: tuple[str, ...] = (PENDING, PUBLISHED, PARKED)

# The two files a run publishes, and the index that lists the runs.
REPORT_FILE = "review-report.md"
FINDINGS_FILE = "findings.json"
README_FILE = "README.md"
# The index's first line is how the program knows its own file; a README without it is the project's and is kept.
README_TITLE = "# AGI Maestro audit reports"
OWN_INDEX_FILE = "AGI-MAESTRO-REPORTS.md"
PUBLISHED_FILES: tuple[str, ...] = (REPORT_FILE, FINDINGS_FILE)

# A rejected push is rebuilt on the branch as it is now; three tries cover a branch another machine also writes.
MAX_PUSH_ATTEMPTS = 3
GH_TIMEOUT_SECONDS = 120
GIT_TIMEOUT_SECONDS = 180
# The modes git's tree listing uses for the two entries this module writes.
TREE_MODE = "040000"
BLOB_MODE = "100644"

# Test seam: the gh/git runner, as in `sarif` and `auto_delivery`. ``input_text`` is what the command reads on its
# standard input (`hash-object --stdin`, `mktree`), which is how the plumbing is fed without a temporary file.
Runner = Callable[..., subprocess.CompletedProcess]


class ReportPublishError(RuntimeError):
    """The report cannot be published: a file is missing, its redaction failed, or git refused the push."""


class ReportDocumentError(ReportPublishError):
    """One run's own files cannot be published: the job parks that run and goes on with the others."""


class ReportPublishDisabled(ReportPublishError):
    """The project no longer publishes its reports: nothing is published and nothing is marked.

    The owner turned ``report_publish`` off after a run parked, so the parked run is not published after all. The job
    reads this as "there is nothing to do" instead of a failure, so no alert is raised and no row is parked again.
    """


def _timeout_for(cmd: list[str]) -> int:
    """The bound one command gets: ``gh`` is a network call with its own, shorter one; git gets the longer one."""
    name = Path(str(cmd[0])).name.lower() if cmd else ""
    return GH_TIMEOUT_SECONDS if name.startswith("gh") else GIT_TIMEOUT_SECONDS


def _default_runner(
    cmd: list[str], cwd: Path, *, input_text: str | None = None
) -> subprocess.CompletedProcess:
    """Run one command and answer its text output.

    The standard input is written as UTF-8 bytes, not through a text wrapper: a text wrapper translates a newline to
    the platform's line ending on Windows, and a tree listing or a report whose bytes changed would be a different
    object than the one the report has. ``gh`` gets :data:`GH_TIMEOUT_SECONDS` and git :data:`GIT_TIMEOUT_SECONDS`,
    so a ``gh`` that hangs cannot hold the job for the whole git bound.
    """
    timeout = _timeout_for(cmd)
    if input_text is None:
        return subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            **osplatform.no_window_kwargs(),
        )
    result = subprocess.run(
        cmd,
        cwd=str(cwd),
        input=input_text.encode("utf-8"),
        capture_output=True,
        timeout=timeout,
        **osplatform.no_window_kwargs(),
    )
    return subprocess.CompletedProcess(
        result.args,
        result.returncode,
        result.stdout.decode("utf-8", "replace"),
        result.stderr.decode("utf-8", "replace"),
    )


RUN: Runner = _default_runner


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(value: Any) -> str:
    return str(value or "").strip()


# --- the settings ----------------------------------------------------------------------------------------------------

def settings_of(conn: sqlite3.Connection, project_key: str) -> dict[str, str]:
    """The three settings of one project, read through ``project_settings.get_settings`` (one reader, no copy)."""
    from agi_maestro import project_settings

    try:
        settings = project_settings.get_settings(conn, project_key)
    except project_settings.ProjectSettingsError as exc:
        raise ReportPublishError(str(exc)) from exc
    return {
        "report_publish": str(settings.get("report_publish") or MODE_OFF),
        "report_publish_path": str(settings.get("report_publish_path") or DEFAULT_PATH),
        "report_publish_branch": str(settings.get("report_publish_branch") or DEFAULT_BRANCH),
    }


def project_repo_path(conn: sqlite3.Connection, project_key: str) -> Path:
    """The repository a project audits, or a ``ReportPublishError`` when the project is not registered."""
    row = conn.execute("SELECT repo_path FROM projects WHERE project_key=?", (project_key,)).fetchone()
    if row is None or not _text(row["repo_path"]):
        raise ReportPublishError(f"Project '{project_key}' is not registered.")
    return Path(str(row["repo_path"]))


# --- the record of what was published --------------------------------------------------------------------------------

def mark_pending(
    db_path: Path | str, project_key: str, run_id: str, *, path: str, branch: str
) -> bool:
    """Queue one run for publication, and answer whether it was queued now.

    A run that already has a row keeps it: a published run is never published twice, and a parked one is retried by
    the next job. The ``path`` and ``branch`` columns are a record of what the run was queued for, not the folder and
    branch it is published to: a retry uses the project's settings as they are when the job runs, because the owner's
    latest wish is the one that counts. The caller only reaches here when the project's setting was ``on`` when the
    run finished (ADR 0020 §6), so a run of a project that was off is never queued.
    """
    with connect(Path(db_path)) as conn:
        cursor = conn.execute(
            """INSERT INTO report_publications(run_id, project_key, status, path, branch, created_at, updated_at)
               VALUES(?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(run_id) DO NOTHING""",
            (str(run_id), str(project_key), PENDING, str(path), str(branch), _now(), _now()),
        )
        conn.commit()
        return int(cursor.rowcount or 0) == 1


def pending_runs(db_path: Path | str, project_key: str) -> list[dict[str, Any]]:
    """Every run of a project that is not published yet, oldest first (the order they finished in)."""
    with connect(Path(db_path)) as conn:
        rows = conn.execute(
            """SELECT * FROM report_publications
                WHERE project_key=? AND status IN (?, ?)
                ORDER BY created_at ASC, rowid ASC""",
            (str(project_key), PENDING, PARKED),
        ).fetchall()
    return [dict(row) for row in rows]


def publication_of(db_path: Path | str, run_id: str) -> dict[str, Any] | None:
    """One run's publication row, or ``None`` when the run was never queued."""
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM report_publications WHERE run_id=?", (str(run_id),)).fetchone()
    return dict(row) if row is not None else None


def mark_published(
    db_path: Path | str, run_id: str, *, commit_sha: str, path: str, branch: str
) -> None:
    """Record that the run's files are on the branch, with the commit that carried them."""
    with connect(Path(db_path)) as conn:
        conn.execute(
            """UPDATE report_publications
                  SET status=?, commit_sha=?, path=?, branch=?, error=NULL, updated_at=?, published_at=?
                WHERE run_id=?""",
            (PUBLISHED, str(commit_sha), str(path), str(branch), _now(), _now(), str(run_id)),
        )
        conn.commit()


def mark_parked(db_path: Path | str, run_id: str, *, job_id: str | None, error: str) -> None:
    """Record that the run waits for the owner, with the reason and the job that owns it."""
    with connect(Path(db_path)) as conn:
        conn.execute(
            """UPDATE report_publications
                  SET status=?, job_id=?, error=?, attempts=attempts + 1, updated_at=?
                WHERE run_id=?""",
            (PARKED, str(job_id) if job_id else None, str(error), _now(), str(run_id)),
        )
        conn.commit()


def published_runs(db_path: Path | str, project_key: str, *, path: str, branch: str) -> list[dict[str, Any]]:
    """The project's runs published to this folder of this branch, newest first: what the index there lists.

    A run published before the owner changed either setting is not in that place, so the index does not link to it.
    """
    with connect(Path(db_path)) as conn:
        rows = conn.execute(
            """SELECT p.run_id, p.commit_sha, p.published_at, r.finished_at, r.started_at
                 FROM report_publications p
                 LEFT JOIN audit_runs r ON r.run_id = p.run_id
                WHERE p.project_key=? AND p.status=? AND p.path=? AND p.branch=?
                ORDER BY COALESCE(r.finished_at, r.started_at, p.published_at) DESC, p.run_id DESC""",
            (str(project_key), PUBLISHED, str(path), str(branch)),
        ).fetchall()
    return [dict(row) for row in rows]


# --- the repository's remote and its visibility ----------------------------------------------------------------------

def _failed(cmd: list[str], exc: BaseException) -> subprocess.CompletedProcess:
    """A command that never ran, as the failure the caller already knows how to read: a non-zero exit and a reason.

    ``gh`` and ``git`` are the computer's own programs: a machine without ``gh`` on ``PATH`` raises
    ``FileNotFoundError``, and one whose ``gh`` hangs raises ``subprocess.TimeoutExpired``. Neither is a crash of the
    program — the caller treats both as "the answer could not be read" (ADR 0020 §6).
    """
    return subprocess.CompletedProcess(cmd, 1, "", f"{type(exc).__name__}: {exc}")


def _run(runner: Runner, cmd: list[str], cwd: Path, *, input_text: str | None = None) -> subprocess.CompletedProcess:
    """One command through the runner, with the timeout and the encoding the seam promises.

    A runner that cannot start the program, or one that runs past its bound, answers the same non-zero result a
    program that failed answers, so every caller reads one shape.
    """
    try:
        try:
            return runner(cmd, cwd, input_text=input_text)
        except TypeError:
            # A fake that takes only the two positional arguments (the shape `sarif` and `auto_delivery` use).
            return runner(cmd, cwd)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _failed(cmd, exc)


def _git(runner: Runner, repo: Path, *args: str, input_text: str | None = None) -> str:
    """One git command in the repository, and its standard output; a failure is a ``ReportPublishError``."""
    result = _run(runner, ["git", "-C", str(repo), *args], repo, input_text=input_text)
    if int(getattr(result, "returncode", 1)) != 0:
        message = _text(getattr(result, "stderr", "")) or _text(getattr(result, "stdout", ""))
        raise ReportPublishError(f"git {args[0]} failed: {message or 'no output'}")
    return str(getattr(result, "stdout", "") or "")


def remote_url(repo: Path, runner: Runner | None = None) -> str:
    """The repository's ``origin`` address, or ``""`` when it has none."""
    gh = runner or RUN
    result = _run(gh, ["git", "-C", str(repo), "remote", "get-url", "origin"], repo)
    if int(getattr(result, "returncode", 1)) != 0:
        return ""
    return _text(getattr(result, "stdout", ""))


_SLUG_PATTERNS: tuple[re.Pattern[str], ...] = (
    # git@github.com:owner/repo.git, ssh://git@host/owner/repo.git, https://host/owner/repo(.git)
    re.compile(r"^(?:[a-z][a-z0-9+.\-]*://)?(?:[^@/]+@)?[^/:]+[:/](?P<slug>[^/]+/[^/]+?)(?:\.git)?/?$", re.I),
)


def repository_slug(remote: str) -> str:
    """``owner/repo`` from a remote address, or ``""`` when the address does not name one."""
    text = _text(remote)
    if not text:
        return ""
    for pattern in _SLUG_PATTERNS:
        match = pattern.match(text)
        if match:
            slug = match.group("slug")
            if slug.count("/") == 1 and all(part and part not in (".", "..") for part in slug.split("/")):
                return slug
    return ""


def repository_visibility(repo: Path, runner: Runner | None = None) -> str:
    """The repository's visibility as the computer's own ``gh`` reads it: ``public``, ``private`` or ``unknown``.

    ``gh repo view <owner/repo> --json visibility`` is the one call (ADR 0020 §6). A repository ``gh`` cannot read —
    no ``gh``, no login, no remote — is ``unknown``, and the caller treats it as public: the warning is shown and the
    second confirmation is asked for, because publishing into a repository whose visibility is unknown is exactly
    the case the warning exists for.
    """
    gh = runner or RUN
    slug = repository_slug(remote_url(repo, gh))
    if not slug:
        return "unknown"
    result = _run(gh, ["gh", "repo", "view", slug, "--json", "visibility"], repo)
    if int(getattr(result, "returncode", 1)) != 0:
        return "unknown"
    try:
        payload = json.loads(str(getattr(result, "stdout", "") or "{}"))
    except ValueError:
        return "unknown"
    visibility = _text(payload.get("visibility") if isinstance(payload, Mapping) else "").lower()
    return visibility if visibility in ("public", "private") else "unknown"


def repository_facts(repo: Path, runner: Runner | None = None) -> dict[str, Any]:
    """What the confirmation names: the remote, the ``owner/repo`` it points at and the visibility.

    ``visibility`` is ``public``, ``private`` or ``unknown``; ``public`` is what the warning and the second
    confirmation are for, and ``unknown`` is treated as public by :func:`requires_public_confirmation`.
    """
    gh = runner or RUN
    remote = remote_url(repo, gh)
    return {
        "remote": remote,
        "repository": repository_slug(remote),
        "visibility": repository_visibility(repo, gh),
    }


# Said instead of the public-repository warning: with no origin there is nothing to publish to (ADR 0020 §6).
NO_REMOTE_REFUSAL = (
    "This repository has no origin remote, so there is nowhere to publish; add one with git remote add origin <url>."
)


def requires_public_confirmation(visibility: Any) -> bool:
    """Whether publishing needs the second, explicit confirmation: a public repository, or one nobody could read."""
    return _text(visibility).lower() != "private"


# --- the documents ---------------------------------------------------------------------------------------------------

def _report_dir(home: Path, run: Mapping[str, Any]) -> Path:
    """The directory a run's two files live in: its ``report_path`` when it names one, else ``reports/<run_id>``."""
    raw = _text(run.get("report_path"))
    if raw:
        candidate = Path(raw)
        return candidate if candidate.is_dir() else candidate.parent
    return paths.reports_dir(Path(home)) / str(run.get("run_id") or "")


def _run_row(db_path: Path | str, run_id: str) -> dict[str, Any]:
    with connect(Path(db_path)) as conn:
        row = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (str(run_id),)).fetchone()
    if row is None:
        raise ReportDocumentError(f"Unknown audit run '{run_id}'.")
    return dict(row)


def _owner_name() -> str:
    """The operating-system user the program runs as, or ``""`` when the platform will not say."""
    try:
        return _text(getpass.getuser())
    except Exception:  # noqa: BLE001 - a name nobody can read is simply not masked
        return ""


def _owner_home() -> Path | None:
    """The owner's home directory, or ``None`` when the platform will not say."""
    try:
        return paths.user_home()
    except Exception:  # noqa: BLE001 - a home nobody can read is simply not masked
        return None


def collect_documents(
    db_path: Path | str,
    home: Path | str,
    run_id: str,
    *,
    project_key: str,
    user: str | None = None,
) -> dict[str, str]:
    """The two files of one run, redacted for publication, keyed by their name on the branch.

    A file that is missing, unreadable or not the JSON it must be is a ``ReportDocumentError``: the job refuses to
    publish a report it cannot read, and a redaction that raises refuses it too (ADR 0020 §6). The masking is
    :func:`agi_maestro.redaction.redact_for_publish` with the audited repository's own path, the owner's home
    directory, the program's data directory (``home``) and the owner's user name, so a report that leaves the machine
    names none of them.

    ``project_key`` is the project the run must belong to: a run of another project is refused, so one project's
    report can never be published into another project's repository.
    """
    run = _run_row(db_path, run_id)
    if str(run.get("project_key") or "") != str(project_key):
        raise ReportPublishError(
            f"The run {run_id} belongs to project '{run.get('project_key')}', not '{project_key}'."
        )
    with connect(Path(db_path)) as conn:
        repo = project_repo_path(conn, project_key)
    directory = _report_dir(Path(home), run)
    data_dir = Path(home)
    owner_home = _owner_home()
    owner = _owner_name() if user is None else _text(user)
    documents: dict[str, str] = {}
    report_path = directory / REPORT_FILE
    try:
        report_text = report_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ReportDocumentError(f"The report of {run_id} cannot be read: {exc}") from exc
    findings_path = directory / FINDINGS_FILE
    try:
        findings_text = findings_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ReportDocumentError(f"The findings of {run_id} cannot be read: {exc}") from exc
    try:
        findings = json.loads(findings_text)
    except ValueError as exc:
        raise ReportDocumentError(f"The findings of {run_id} are not JSON: {exc}") from exc
    try:
        documents[REPORT_FILE] = redaction.redact_for_publish(
            report_text, home=owner_home, data_dir=data_dir, repo=repo, user=owner
        )
        redacted = redaction.redact_for_publish_obj(
            findings, home=owner_home, data_dir=data_dir, repo=repo, user=owner
        )
        documents[FINDINGS_FILE] = json.dumps(redacted, ensure_ascii=False, indent=2) + "\n"
    except Exception as exc:  # noqa: BLE001 - a redaction that fails refuses the publication
        raise ReportDocumentError(f"The redaction of {run_id} failed: {exc}") from exc
    return documents


def build_readme(entries: list[Mapping[str, Any]], *, path: str) -> str:
    """The ``<path>/README.md`` text: the runs, newest first, each linking to its report.

    ``entries`` is :func:`readme_entries`' answer (the runs already on the branch, plus the one this commit
    publishes), so the index and the files it names are written from one record.
    """
    lines = [
        README_TITLE,
        "",
        "The audit reports AGI Maestro published for this repository, newest first.",
        "",
    ]
    if not entries:
        lines.append("No report has been published yet.")
    for entry in entries:
        run_id = _text(entry.get("run_id"))
        if not run_id:
            continue
        finished = _text(entry.get("finished_at")) or _text(entry.get("started_at")) or _text(
            entry.get("published_at")
        )
        suffix = f" — {finished}" if finished else ""
        lines.append(f"- [{run_id}]({run_id}/{REPORT_FILE}){suffix}")
    lines.append("")
    return "\n".join(lines)


def readme_entries(
    db_path: Path | str, project_key: str, run_id: str, *, path: str, branch: str
) -> list[dict[str, Any]]:
    """The runs the index lists: the ones published there plus ``run_id``, newest first.

    The run being published has no ``published`` row yet (the row is written once the push is accepted), so it is
    added here with the moment it finished; the order is the runs' own finish time, and the run id breaks a tie.
    """
    entries = published_runs(db_path, project_key, path=path, branch=branch)
    if not any(_text(entry.get("run_id")) == str(run_id) for entry in entries):
        run = _run_row(db_path, run_id)
        entries.append(
            {
                "run_id": str(run_id),
                "finished_at": run.get("finished_at"),
                "started_at": run.get("started_at"),
                "published_at": _now(),
            }
        )
    entries.sort(
        key=lambda entry: (
            _text(entry.get("finished_at")) or _text(entry.get("started_at")) or _text(entry.get("published_at")),
            _text(entry.get("run_id")),
        ),
        reverse=True,
    )
    return entries


# --- the commit, built with git's plumbing ---------------------------------------------------------------------------

def _blob(runner: Runner, repo: Path, text: str) -> str:
    """Write one blob into the repository's object database and answer its id (``hash-object -w``)."""
    return _text(_git(runner, repo, "hash-object", "-w", "-t", "blob", "--stdin", input_text=text))


def _tree(runner: Runner, repo: Path, entries: Mapping[str, tuple[str, str, str]]) -> str:
    """Write one tree and answer its id (``mktree``); ``entries`` maps a name to ``(mode, type, sha)``."""
    listing = "".join(
        f"{mode} {kind} {sha}\t{name}\n" for name, (mode, kind, sha) in sorted(entries.items())
    )
    return _text(_git(runner, repo, "mktree", input_text=listing))


def _ls_tree(runner: Runner, repo: Path, tree: str) -> dict[str, tuple[str, str, str]]:
    """One tree's entries, as ``mktree`` takes them back: a name to ``(mode, type, sha)``."""
    entries: dict[str, tuple[str, str, str]] = {}
    for line in _git(runner, repo, "ls-tree", tree).splitlines():
        if not line.strip():
            continue
        meta, _, name = line.partition("\t")
        parts = meta.split()
        if len(parts) != 3 or not name:
            continue
        entries[name] = (parts[0], parts[1], parts[2])
    return entries


def _empty_tree(runner: Runner, repo: Path) -> str:
    """The empty tree's id, written into the repository so a first commit has a base."""
    return _tree(runner, repo, {})


def _tree_at(runner: Runner, repo: Path, root: str, segments: list[str]) -> str | None:
    """The tree at ``segments`` under ``root``, or ``None`` when the path does not exist there."""
    current: str | None = root
    for segment in segments:
        if current is None:
            return None
        entry = _ls_tree(runner, repo, current).get(segment)
        current = entry[2] if entry is not None and entry[1] == "tree" else None
    return current


def _merge_tree(
    runner: Runner, repo: Path, root: str, segments: list[str], leaf: str
) -> str:
    """``root`` with ``leaf`` written at ``segments``, every other entry kept as it is."""
    if not segments:
        return leaf
    head, rest = segments[0], segments[1:]
    entries = _ls_tree(runner, repo, root)
    if rest:
        existing = entries.get(head)
        child = existing[2] if existing is not None and existing[1] == "tree" else _empty_tree(runner, repo)
        entries[head] = (TREE_MODE, "tree", _merge_tree(runner, repo, child, rest, leaf))
    else:
        entries[head] = (TREE_MODE, "tree", leaf)
    return _tree(runner, repo, entries)


def _path_segments(path: str) -> list[str]:
    return [part for part in str(path or "").split("/") if part]


def _config_value(runner: Runner, repo: Path, key: str) -> str:
    """One ``git config`` value, or ``""`` when it is unset: git exits 1 with no output for a key nobody set."""
    result = _run(runner, ["git", "-C", str(repo), "config", key], repo)
    if int(getattr(result, "returncode", 1)) != 0:
        return ""
    return _text(getattr(result, "stdout", ""))


def _commit_identity(runner: Runner, repo: Path) -> tuple[str, str]:
    """The repository's configured ``user.name`` and ``user.email``, or a ``ReportPublishError`` naming what is missing.

    ``git config`` exits 1 for a key nobody set, so the value is read through :func:`_config_value` and the refusal
    names the keys that are missing instead of git's own "no output".
    """
    name = _config_value(runner, repo, "user.name")
    email = _config_value(runner, repo, "user.email")
    if not name or not email:
        missing = " and ".join(
            key for key, value in (("user.name", name), ("user.email", email)) if not value
        )
        commands = " and ".join(f'git config {key} "..."' for key in missing.split(" and "))
        raise ReportPublishError(
            f"The repository has no git {missing} configured; the commit needs an author. Set it with {commands} in "
            "the repository, then resume the job."
        )
    return name, email


def _fetch_base(runner: Runner, repo: Path, branch: str) -> tuple[str | None, str]:
    """The branch's tip on ``origin`` and its tree, or ``(None, empty tree)`` when the branch does not exist yet.

    ``git ls-remote --heads origin -- refs/heads/<branch>`` is what tells the two apart, and the answer is matched
    against the exact ``refs/heads/<branch>`` line: a pattern that only names the branch would also match
    ``refs/heads/team/<branch>``, and a first publication would be built on top of somebody else's branch. The fetch
    names the same ref and writes no ``FETCH_HEAD``, so the owner's own fetch or merge in progress is not disturbed,
    and the parent's tree is resolved from the id ``ls-remote`` answered.
    """
    ref = f"refs/heads/{branch}"
    result = _run(runner, ["git", "-C", str(repo), "ls-remote", "--heads", "origin", "--", ref], repo)
    if int(getattr(result, "returncode", 1)) != 0:
        message = _text(getattr(result, "stderr", "")) or _text(getattr(result, "stdout", ""))
        raise ReportPublishError(f"the remote cannot be read: {message or 'git ls-remote failed'}")
    parent = ""
    for line in str(getattr(result, "stdout", "") or "").splitlines():
        sha, _, name = line.partition("\t")
        if name.strip() == ref and sha.strip():
            parent = sha.strip()
            break
    if not parent:
        return None, _empty_tree(runner, repo)
    _git(runner, repo, "fetch", "--no-write-fetch-head", "origin", "--", ref)
    tree = _text(_git(runner, repo, "rev-parse", f"{parent}^{{tree}}"))
    return parent, tree


def _index_name(runner: Runner, repo: Path, entries: Mapping[str, tuple[str, str, str]]) -> str:
    """The index's file name in this folder: ``README.md``, unless that name holds somebody else's file.

    The name is compared without case, because a second README beside ``readme.md`` cannot be checked out on a
    computer whose file system ignores it. An index of ours under another spelling keeps its name.
    """
    own = README_FILE
    for name, (_mode, kind, sha) in entries.items():
        if name.lower() != README_FILE.lower():
            continue
        if kind != "blob" or not _git(runner, repo, "cat-file", "blob", sha).startswith(README_TITLE):
            return OWN_INDEX_FILE
        own = name
    return own


def _build_commit(
    runner: Runner,
    repo: Path,
    *,
    parent: str | None,
    base_tree: str,
    path: str,
    run_id: str,
    documents: Mapping[str, str],
    readme: str,
) -> tuple[str, str]:
    """One commit on top of ``base_tree``: the run's two files and the index, and nothing else.

    The answer is the commit and the name the index was written under.
    """
    segments = _path_segments(path)
    path_tree = _tree_at(runner, repo, base_tree, segments) or _empty_tree(runner, repo)
    entries = _ls_tree(runner, repo, path_tree)
    run_tree = _tree(
        runner,
        repo,
        {name: (BLOB_MODE, "blob", _blob(runner, repo, text)) for name, text in documents.items()},
    )
    entries[run_id] = (TREE_MODE, "tree", run_tree)
    index_name = _index_name(runner, repo, entries)
    entries[index_name] = (BLOB_MODE, "blob", _blob(runner, repo, readme))
    new_path_tree = _tree(runner, repo, entries)
    root = _merge_tree(runner, repo, base_tree, segments, new_path_tree)
    name, email = _commit_identity(runner, repo)
    message = f"Publish the AGI Maestro report of {run_id}"
    args = ["-c", f"user.name={name}", "-c", f"user.email={email}", "commit-tree", root]
    if parent:
        args.extend(["-p", parent])
    args.extend(["-m", message])
    return _text(_git(runner, repo, *args)), index_name


def _push(runner: Runner, repo: Path, commit: str, branch: str) -> tuple[bool, str]:
    """``git push origin <sha>:refs/heads/<branch>``, never forced; the answer is whether it was accepted."""
    result = _run(runner, ["git", "-C", str(repo), "push", "origin", f"{commit}:refs/heads/{branch}"], repo)
    if int(getattr(result, "returncode", 1)) == 0:
        return True, ""
    message = _text(getattr(result, "stderr", "")) or _text(getattr(result, "stdout", ""))
    return False, message or "git push failed"


def publish_run(
    db_path: Path | str,
    home: Path | str,
    project_key: str,
    run_id: str,
    *,
    job_id: str | None = None,
    runner: Runner | None = None,
    user: str | None = None,
) -> dict[str, Any]:
    """Publish one run's two files and the index, and answer what was written and where.

    The commit is built on ``origin/<branch>`` as it is at that moment and pushed without force; a rejected push
    fetches the branch again and rebuilds, up to :data:`MAX_PUSH_ATTEMPTS` times. Nothing here writes inside the
    repository's working tree, its index or its ``HEAD``: the plumbing writes objects, and the push writes the
    remote. A failure is a ``ReportPublishError`` with the reason the job parks with.

    The folder and the branch are the project's settings as they are now, not the ones the run was queued for: the
    owner's latest wish is the one that counts, and the ``report_publications`` columns stay a record of what was
    asked for at the time. A run that does not belong to ``project_key`` is refused, so one project's report can
    never be published into another project's repository.

    A project whose setting is no longer ``on`` publishes nothing: the refusal is a
    :class:`ReportPublishDisabled`, which the job treats as "there is nothing to do" and marks nothing for, so a run
    that parked while the setting was on is not published after the owner turned it off (ADR 0020 §6).
    """
    gh = runner or RUN
    with connect(Path(db_path)) as conn:
        settings = settings_of(conn, project_key)
        repo = project_repo_path(conn, project_key)
    if settings["report_publish"] != MODE_ON:
        raise ReportPublishDisabled(
            f"Project '{project_key}' does not publish its reports: report_publish is "
            f"'{settings['report_publish']}'."
        )
    path = settings["report_publish_path"]
    branch = settings["report_publish_branch"]
    documents = collect_documents(db_path, home, run_id, project_key=project_key, user=user)
    if not repo.is_dir():
        raise ReportPublishError(f"The repository of '{project_key}' is not a directory: {repo}")
    last_error = ""
    for _attempt in range(1, MAX_PUSH_ATTEMPTS + 1):
        parent, base_tree = _fetch_base(gh, repo, branch)
        # The index lists the runs already on the branch plus this one, newest first: the run being published is
        # added to the list it writes, because its own row becomes `published` only once the push is accepted.
        entries = readme_entries(db_path, project_key, run_id, path=path, branch=branch)
        readme = build_readme(entries, path=path)
        commit, index_name = _build_commit(
            gh,
            repo,
            parent=parent,
            base_tree=base_tree,
            path=path,
            run_id=str(run_id),
            documents=documents,
            readme=readme,
        )
        accepted, message = _push(gh, repo, commit, branch)
        if accepted:
            mark_published(db_path, run_id, commit_sha=commit, path=path, branch=branch)
            return {
                "run_id": str(run_id),
                "project_key": str(project_key),
                "path": path,
                "branch": branch,
                "commit_sha": commit,
                "files": [f"{path}/{run_id}/{name}" for name in PUBLISHED_FILES] + [f"{path}/{index_name}"],
                "job_id": job_id,
            }
        last_error = message
    raise ReportPublishError(
        f"the push to origin/{branch} was rejected {MAX_PUSH_ATTEMPTS} times: {last_error}"
    )


def enqueue_after_finalize(
    db_path: Path | str, project_key: str, run_id: str
) -> dict[str, Any] | None:
    """Queue the run for publication when the project's setting is ``on``, and answer the job (or ``None``).

    This is what a run's finalize calls once its report is on disk (ADR 0020 §6): the setting is read at that
    moment, so a run of a project whose setting was off is never queued, and turning the setting on later publishes
    only the runs that finish after it. The job's dedupe key is the project, so two runs that finish together are
    published by one job.

    The run must belong to ``project_key``: a mismatched call is refused instead of queueing one project's report
    for another project's repository.
    """
    from agi_maestro.engine import jobs

    run = _run_row(db_path, run_id)
    if str(run.get("project_key") or "") != str(project_key):
        raise ReportPublishError(
            f"The run {run_id} belongs to project '{run.get('project_key')}', not '{project_key}'."
        )
    with connect(Path(db_path)) as conn:
        settings = settings_of(conn, project_key)
    if settings["report_publish"] != MODE_ON:
        return None
    mark_pending(
        db_path,
        project_key,
        run_id,
        path=settings["report_publish_path"],
        branch=settings["report_publish_branch"],
    )
    job = jobs.enqueue(
        db_path,
        "report_publish",
        project_key=str(project_key),
        payload={"project_key": str(project_key), "run_id": str(run_id)},
        dedupe_key=f"report_publish:{project_key}",
    )
    if job.get("deduplicated") and str(job.get("state")) == jobs.NEEDS_ATTENTION:
        # The project's job is parked with the reason a push failed. A parked job keeps its dedupe key, so this
        # run's finalize is what retries it: the job publishes every unpublished run of the project, this one
        # included (ADR 0020 §6). The owner's alert for the park goes away with the state.
        requeued = jobs.requeue(db_path, str(job["job_id"]))
        if requeued is not None:
            return requeued
    return job
