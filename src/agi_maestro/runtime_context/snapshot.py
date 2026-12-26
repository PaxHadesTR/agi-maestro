"""The snapshot export the sandbox mounts (ADR 0017 §1, "The code").

The repository is mounted read-only into the sandbox, and it is **an export of the audited snapshot, never the live
working tree**: ``git -C <repo> archive --format=tar <commit>`` is streamed into :mod:`tarfile` and extracted into an
empty destination, and the result is sanitized the way ADR 0012 sanitizes a worktree
(:func:`agi_maestro.executor.sanitize_and_verify_worktree_isolation`: links, secret files and database files removed).

**What is refused.** A member that is a link, a device, a fifo, a socket, an absolute path or a path that escapes the
destination is skipped and listed, never extracted: only a regular file and a directory are ever written. The commit
is validated as a 40 or 64 hex id first, so it can never be read as a flag, and ``git`` is called with an argument
list, never a shell.

**The cap and the deadline.** ``git archive`` is read from ``Popen.stdout`` in chunks and every chunk is written to a
temporary file under the context directory, never accumulated in memory: the export is refused as soon as it passes
:data:`MAX_SNAPSHOT_BYTES`, and the child is killed and the destination removed. The whole read is bounded by
:data:`GIT_TIMEOUT_SECONDS` on the wall clock, so a ``git archive`` that hangs is killed and reaped instead of
blocking the start forever.

The destination lives under the program's home: :func:`agi_maestro.paths.runtime_contexts_dir` gives
``<home>/runtime-contexts`` and the sandbox exports into ``<home>/runtime-contexts/<context_id>/snapshot``.
"""

from __future__ import annotations

import io
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO

from agi_maestro import osplatform

# A commit id: the SHA-1 git writes, or the SHA-256 of a repository that uses it.
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
# `git archive` and `git rev-parse` are local and fast; a repository that takes longer is not one to export.
GIT_TIMEOUT_SECONDS = 300
# The export is streamed and refused as soon as it passes this many bytes, instead of exhausting the process.
MAX_SNAPSHOT_BYTES = 512 * 1024 * 1024
# The size of one read from `git archive`'s stdout.
ARCHIVE_CHUNK_BYTES = 1024 * 1024
# How long the reader thread is given to notice that its child was killed, before its buffer is closed under it.
_READER_JOIN_SECONDS = 5.0
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_PATH_SPLIT_RE = re.compile(r"[\\/]+")


class SnapshotError(RuntimeError):
    """The snapshot cannot be exported, or the destination is not usable."""


def head_commit(repo_path: Path) -> str:
    """The commit ``HEAD`` names in ``repo_path``, validated as a 40 or 64 hex id."""
    completed = _git(repo_path, ["rev-parse", "HEAD"])
    if completed.returncode != 0:
        raise SnapshotError(_git_failure("git rev-parse HEAD", completed))
    text = (completed.stdout or b"").decode("utf-8", "replace").strip()
    if not COMMIT_RE.fullmatch(text):
        raise SnapshotError(f"git answered {text[:80]!r} for HEAD, not a commit id")
    return text


def export_snapshot(repo_path: Path, commit: str, dest: Path) -> dict[str, Any]:
    """Export ``commit`` of ``repo_path`` into the empty ``dest`` and sanitize it.

    Returns the counts and the removed lists: ``files`` and ``bytes`` extracted, the ``skipped`` members with the
    reason each was refused, and the ``removed_links`` and ``removed_forbidden_files`` the sanitizer took away. The
    live working tree is never read: ``git archive`` reads the commit's own tree.
    """
    target = Path(dest)
    revision = str(commit or "").strip()
    if not COMMIT_RE.fullmatch(revision):
        raise SnapshotError(f"{revision[:80]!r} is not a commit id (40 or 64 hex digits)")
    created = _prepare_destination(target)
    archive = _archive_bytes(repo_path, revision, target, created)
    try:
        files, total, skipped = _extract(archive, target)
    finally:
        archive.close()
    # Imported here so that reading the runtime context never pulls the executor's whole chain in.
    from agi_maestro import executor

    isolation = executor.sanitize_and_verify_worktree_isolation(target)
    return {
        "commit": revision,
        "dest": str(target),
        "files": files,
        "bytes": total,
        "skipped": skipped,
        "removed_links": list(isolation.get("removed_links") or []),
        "removed_forbidden_files": list(isolation.get("removed_forbidden_files") or []),
    }


def _prepare_destination(dest: Path) -> bool:
    """Create ``dest``, or refuse it when it already holds something: the export needs an empty directory.

    Returns ``True`` when this call created the directory, so a failed export removes only what it made.
    """
    if dest.exists():
        if not dest.is_dir():
            raise SnapshotError(f"the snapshot destination {dest} is not a directory")
        try:
            entries = list(dest.iterdir())
        except OSError as exc:
            raise SnapshotError(f"the snapshot destination {dest} cannot be read: {exc}") from exc
        if entries:
            raise SnapshotError(f"the snapshot destination {dest} is not empty")
        return False
    try:
        dest.mkdir(parents=True)
    except OSError as exc:
        raise SnapshotError(f"the snapshot destination {dest} cannot be created: {exc}") from exc
    return True


class _ArchiveRead:
    """What one reader thread saw: the child's exit code, or the reason it stopped."""

    def __init__(self) -> None:
        self.returncode: int | None = None
        self.error: BaseException | None = None
        self.oversized = False


def _archive_bytes(repo_path: Path, revision: str, dest: Path, created: bool) -> BinaryIO:
    """Stream ``git archive`` into a temporary file under the context directory, within the deadline.

    The export is never held in memory: every chunk is written to a temporary file beside the destination, and the
    export is refused as soon as it passes :data:`MAX_SNAPSHOT_BYTES`. The read runs in its own thread and the caller
    waits for it with a wall-clock deadline of :data:`GIT_TIMEOUT_SECONDS`, so a ``git archive`` that hangs is killed
    and reaped instead of blocking the start forever. A timeout, an ``OSError`` while reading and a cap that is passed
    all kill the child, reap it and remove the destination this call created.

    The child's stderr goes to a temporary file, never to a pipe: a pipe nobody reads while the tar is streamed would
    block the child. The returned stream is positioned at its start and belongs to the caller, which closes it.
    """
    argv = ["git", "-C", str(repo_path), "archive", "--format=tar", revision]
    deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
    try:
        errors = tempfile.TemporaryFile()
    except OSError as exc:
        raise SnapshotError(f"git could not be run: {type(exc).__name__}: {exc}") from exc
    try:
        try:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=errors,
                **osplatform.no_window_kwargs(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SnapshotError(f"git could not be run: {type(exc).__name__}: {exc}") from exc
        try:
            archive = tempfile.TemporaryFile(dir=dest.parent)
        except OSError as exc:
            _abort(process)
            _discard(dest, created)
            raise SnapshotError(
                f"the export of {revision} cannot be buffered: {type(exc).__name__}: {exc}"
            ) from exc
        try:
            outcome = _ArchiveRead()
            reader = threading.Thread(
                target=_read_archive,
                args=(process, archive, outcome),
                name="git-archive",
                daemon=True,
            )
            reader.start()
            reader.join(max(0.0, deadline - time.monotonic()))
            if reader.is_alive():
                # The read did not finish within the deadline: killing the child closes the pipe and ends it.
                _abort(process)
                reader.join(_READER_JOIN_SECONDS)
                archive.close()
                _discard(dest, created)
                raise SnapshotError(f"git archive {revision} timed out after {GIT_TIMEOUT_SECONDS} s")
            if outcome.error is not None:
                raise _refuse(
                    process,
                    archive,
                    dest,
                    created,
                    f"the export of {revision} cannot be read: "
                    f"{type(outcome.error).__name__}: {outcome.error}",
                )
            if outcome.oversized:
                raise _refuse(
                    process,
                    archive,
                    dest,
                    created,
                    f"the export of {revision} is larger than {MAX_SNAPSHOT_BYTES} bytes; it is not extracted",
                )
            if outcome.returncode != 0:
                errors.seek(0)
                stderr = errors.read()
                raise _refuse(
                    process,
                    archive,
                    dest,
                    created,
                    _git_failure(
                        f"git archive {revision}",
                        subprocess.CompletedProcess(argv, outcome.returncode, b"", stderr),
                    ),
                )
            archive.seek(0)
            return archive
        finally:
            if process.stdout is not None:
                process.stdout.close()
    finally:
        errors.close()


def _read_archive(process: subprocess.Popen, archive: BinaryIO, outcome: _ArchiveRead) -> None:
    """Read ``git archive``'s stdout into ``archive`` until EOF or the cap, then reap the child.

    It runs in its own thread so the caller can enforce the wall-clock deadline: a read that blocks forever is ended
    by killing the child, which closes the pipe and makes the read return.
    """
    stream = process.stdout
    total = 0
    try:
        while stream is not None:
            chunk = stream.read(ARCHIVE_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_SNAPSHOT_BYTES:
                outcome.oversized = True
                return
            archive.write(chunk)
        outcome.returncode = process.wait()
    except (OSError, ValueError) as exc:
        outcome.error = exc


def _refuse(
    process: subprocess.Popen, archive: BinaryIO, dest: Path, created: bool, message: str
) -> SnapshotError:
    """Kill and reap a ``git archive``, close its buffer and remove the destination this call created."""
    _abort(process)
    archive.close()
    _discard(dest, created)
    return SnapshotError(message)


def _abort(process: subprocess.Popen) -> None:
    """Kill a ``git archive`` that is still writing and reap it, so no child is left behind."""
    try:
        process.kill()
    except OSError:
        pass
    try:
        process.wait(timeout=GIT_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError):
        pass


def _discard(dest: Path, created: bool) -> None:
    """Remove the destination of an export that failed, when this call created it."""
    if created:
        shutil.rmtree(dest, ignore_errors=True)


def _git(repo_path: Path, args: list[str]) -> subprocess.CompletedProcess:
    """One ``git -C <repo> ...`` call, never a shell, with the output captured as bytes."""
    try:
        return subprocess.run(
            ["git", "-C", str(repo_path), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=GIT_TIMEOUT_SECONDS,
            **osplatform.no_window_kwargs(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SnapshotError(f"git could not be run: {type(exc).__name__}: {exc}") from exc


def _git_failure(action: str, completed: subprocess.CompletedProcess) -> str:
    """A short reason for a failed ``git`` call: the action, its exit code and the first stderr line."""
    stderr = (completed.stderr or b"").decode("utf-8", "replace").strip()
    first = stderr.splitlines()[0] if stderr else ""
    detail = f": {first[:200]}" if first else ""
    return f"{action} exited {completed.returncode}{detail}"


def _extract(source: bytes | BinaryIO, dest: Path) -> tuple[int, int, list[dict[str, str]]]:
    """Extract the tar stream into ``dest``, skipping and listing every member the rules refuse.

    ``source`` is the stream itself — the temporary file the export wrote — or its bytes.
    """
    files = 0
    total = 0
    skipped: list[dict[str, str]] = []
    root = dest.resolve()
    try:
        archive = tarfile.open(fileobj=_stream_of(source), mode="r|")
    except tarfile.TarError as exc:
        raise SnapshotError(f"the export is not a readable tar stream: {exc}") from exc
    with archive:
        for member in archive:
            reason = _member_reason(member, root)
            if reason is not None:
                skipped.append({"name": member.name, "reason": reason})
                continue
            try:
                _extract_member(archive, member, dest)
            except (tarfile.TarError, OSError) as exc:
                raise SnapshotError(f"the export member {member.name!r} cannot be extracted: {exc}") from exc
            if member.isfile():
                files += 1
                total += int(member.size or 0)
    return files, total, skipped


def _stream_of(source: bytes | BinaryIO) -> BinaryIO:
    """The tar stream itself: the bytes wrapped in a buffer, or the file the export wrote."""
    if isinstance(source, (bytes, bytearray)):
        return io.BytesIO(bytes(source))
    return source


def _extract_member(archive: tarfile.TarFile, member: tarfile.TarInfo, dest: Path) -> None:
    """Extract one validated member, with ``filter="data"`` where the interpreter has it (Python 3.12+)."""
    if hasattr(tarfile, "data_filter"):
        archive.extract(member, path=dest, filter="data")
    else:  # pragma: no cover - Python 3.11 has no extraction filter; the member is validated above
        archive.extract(member, path=dest)


def _member_reason(member: tarfile.TarInfo, root: Path) -> str | None:
    """Why one member is refused, or ``None`` when it may be extracted.

    Only a regular file and a directory are ever written, on every Python version: the check does not depend on
    ``tarfile.data_filter``, which Python 3.11 does not have.
    """
    name = str(member.name or "")
    if member.issym() or member.islnk():
        return "a link"
    if member.ischr() or member.isblk() or member.isfifo() or member.isdev():
        return "a device"
    if not (member.isfile() or member.isdir()):
        return "not a regular file or a directory"
    if name.startswith(("/", "\\")) or _DRIVE_RE.match(name):
        return "an absolute path"
    parts = [part for part in _PATH_SPLIT_RE.split(name) if part]
    if any(part == ".." for part in parts):
        return "a path that leaves the destination"
    if not parts:
        return "an empty name"
    try:
        resolved = (root / Path(*parts)).resolve()
    except (OSError, ValueError):
        return "a path that cannot be resolved"
    try:
        resolved.relative_to(root)
    except ValueError:
        return "a path that leaves the destination"
    return None


__all__ = [
    "ARCHIVE_CHUNK_BYTES",
    "COMMIT_RE",
    "GIT_TIMEOUT_SECONDS",
    "MAX_SNAPSHOT_BYTES",
    "SnapshotError",
    "export_snapshot",
    "head_commit",
]
