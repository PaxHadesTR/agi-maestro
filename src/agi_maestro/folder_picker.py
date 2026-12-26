"""The operating system's own folder window, in a child process.

``POST /ui/api/folders/pick`` shows the real folder chooser of the machine the Engine runs on and answers with the
folder the owner picked. Nothing of it runs inside the Engine: a child process owns the window, prints one JSON line,
and is killed when the request gives up or the Engine stops, so a window that is still open never holds the listener
and ``engine stop`` never waits for one.

**The child.** ``python -m agi_maestro.folder_picker`` — ``pythonw.exe`` on Windows, so no console window flashes —
takes ``--start`` and ``--title`` and prefers what its platform calls its own dialog: macOS ``osascript``'s
``choose folder`` first (the title and the start folder travel as argv, never inside the script, so a quote or a
non-ASCII letter cannot change what the script does), Linux ``zenity --file-selection --directory`` then
``kdialog --getexistingdirectory``, and tkinter's ``askdirectory`` everywhere those are missing. The answer is one
JSON line, written as UTF-8, so a path keeps every letter it has.

**UNAVAILABLE.** A machine with no display (no ``DISPLAY`` and no ``WAYLAND_DISPLAY`` on Linux), without tkinter and
without any of the tools answers ``NO_DISPLAY`` or ``NO_DIALOG`` at once, and the GUI shows its own picker instead
(``GET /ui/api/folders``, :func:`list_folders`). A window that is still open after five minutes is closed and the
answer is ``TIMEOUT``.

**What the GUI asks while the owner types.** :func:`describe_folder` says what the program sees at a path — is it a
folder, is it a Git repository, what would the project key be — so the form can help before anything is registered.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import osplatform, paths

PICKED = "PICKED"
CANCELLED = "CANCELLED"
UNAVAILABLE = "UNAVAILABLE"
# The four reasons UNAVAILABLE carries, and nothing else: the GUI falls back on any of them.
NO_DISPLAY = "NO_DISPLAY"
NO_DIALOG = "NO_DIALOG"
TIMEOUT = "TIMEOUT"
FAILED = "FAILED"
# How long a window may stay open before the Engine closes it: five minutes.
PICK_TIMEOUT_SECONDS = 300.0
# The environment variable the test suite sets. A child that sees it opens no window at all: a test that reached the
# real picker fails instead of showing one on the machine that runs the tests.
NO_WINDOW_ENV = "AGI_MAESTRO_NO_FOLDER_WINDOW"
# One folder listing: the most folders it answers, and the entry that makes a folder a repository.
MAX_FOLDERS = 500
GIT_ENTRY = ".git"
# The module the child runs, and the two arguments it reads.
MODULE = "agi_maestro.folder_picker"
# A folder Windows marks hidden or system is left out of a listing, as a leading dot is everywhere else.
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4


class FolderError(ValueError):
    """A folder this machine cannot read: the route answers 400 with the sentence."""


class PickerBusy(RuntimeError):
    """A folder window is already open on the Engine's machine: the answer is 409 ``busy``."""


# --- the child's command line ----------------------------------------------------------------------------------------

def picker_command(start: str = "", title: str = "") -> list[str]:
    """The command line that shows the folder window on this machine.

    Always this program's own module, so every platform answers the same one JSON line. Windows' ``python.exe`` is
    replaced by its sibling ``pythonw.exe`` when the program runs under it: the folder window must be the only window
    that appears.
    """
    return [
        osplatform.windowless_python(),
        "-P",
        "-m",
        MODULE,
        "--start", str(start or ""),
        "--title", str(title or ""),
    ]


def start_child(command: Sequence[str]) -> Any:
    """Start the child with its output piped, in its own session and without a console of its own.

    This is the seam a test replaces: ``tests/conftest.py`` fails a test that reaches it, so no test ever opens a
    window on the machine that runs the suite.
    """
    return subprocess.Popen(
        list(command),
        env=paths.child_environment(),  # the package has to be found from a source checkout too (ADR 0026 §1)
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **osplatform.no_window_kwargs(),
        **osplatform.own_session_kwargs(),
    )


def stop_child(child: Any) -> None:
    """Stop the child and everything it started, so the window does not outlive the request."""
    osplatform.kill_tree(child)
    try:
        child.wait(timeout=5)
    except Exception:  # noqa: BLE001 - a child that is already gone is the outcome the caller wants
        pass


class FolderPicker:
    """The one folder window this Engine may have open, in a child process."""

    def __init__(
        self,
        *,
        start: Callable[[Sequence[str]], Any] | None = None,
        timeout: float = PICK_TIMEOUT_SECONDS,
    ) -> None:
        self._start = start
        self._timeout = float(timeout)
        self._lock = threading.Lock()
        self._child: Any = None

    def busy(self) -> bool:
        """Whether a window is open now."""
        with self._lock:
            return self._child is not None

    def pick(self, start: str = "", title: str = "") -> dict[str, Any]:
        """Open the window and wait for it: ``PICKED``, ``CANCELLED`` or ``UNAVAILABLE``.

        The caller's thread waits here, not the Engine: the listener serves every request in a thread of its own. A
        second call while the window is open raises :class:`PickerBusy`, and a child that outlives the timeout is
        killed before the answer.
        """
        with self._lock:
            if self._child is not None:
                raise PickerBusy("A folder window is already open.")
            child = (self._start or start_child)(picker_command(start, title))
            self._child = child
        try:
            output, _error = child.communicate(timeout=self._timeout)
        except subprocess.TimeoutExpired:
            stop_child(child)
            try:
                child.communicate(timeout=5)  # reap it and drop what it wrote
            except (subprocess.TimeoutExpired, OSError, ValueError):
                pass
            return {"status": UNAVAILABLE, "reason": TIMEOUT}
        finally:
            with self._lock:
                self._child = None
        return answer_of(child.returncode, output)

    def close(self) -> None:
        """Kill the open child, if any: `engine stop` must not wait for a window."""
        with self._lock:
            child = self._child
        if child is not None:
            stop_child(child)


# The one picker of this process. The Engine's API calls it, and its shutdown closes it.
PICKER = FolderPicker()


def answer_of(returncode: int, output: bytes) -> dict[str, Any]:
    """The child's one JSON line as the route's answer, or ``FAILED`` when it printed none."""
    for line in reversed(_lines(output)):
        try:
            parsed = json.loads(line)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            cleaned = _clean(parsed)
            if cleaned is not None:
                return cleaned
    return {"status": UNAVAILABLE, "reason": FAILED}


def _lines(output: bytes) -> list[str]:
    """The child's output as lines: UTF-8, so a path arrives with every letter it was written with."""
    if not output:
        return []
    text = output.decode("utf-8", "replace") if isinstance(output, (bytes, bytearray)) else str(output)
    return [line.strip() for line in text.splitlines() if line.strip()]


def _clean(parsed: Mapping[str, Any]) -> dict[str, Any] | None:
    """One answer as this module promises it, or ``None`` when it is not one of ours."""
    status = str(parsed.get("status") or "").strip()
    if status == PICKED:
        path = str(parsed.get("path") or "").strip()
        return {"status": PICKED, "path": path} if path else None
    if status == CANCELLED:
        return {"status": CANCELLED}
    if status == UNAVAILABLE:
        reason = str(parsed.get("reason") or FAILED).strip()
        return {"status": UNAVAILABLE, "reason": reason if reason in _REASONS else FAILED}
    return None


_REASONS: frozenset[str] = frozenset({NO_DISPLAY, NO_DIALOG, TIMEOUT, FAILED})


# --- the folder list, when the window is unavailable ------------------------------------------------------------------

def list_folders(path: str | None = None) -> dict[str, Any]:
    """``GET /ui/api/folders``: the folders of one directory, for the GUI's own picker.

    Only folders, sorted by name ignoring case, at most :data:`MAX_FOLDERS` of them, hidden ones left out (a leading
    dot, and on Windows the hidden or system attribute too). ``repo`` marks a folder with a ``.git`` entry, so the form
    can point at the repositories. ``path=None`` is the user's home. A folder that cannot be read raises
    :class:`FolderError`, which the route answers as a 400 with the sentence.
    """
    target = _resolved(path) if str(path or "").strip() else paths.user_home()
    try:
        entries = list(os.scandir(target))
    except OSError as exc:
        raise FolderError(f"'{target}' is not a folder this machine can read.") from exc
    folders: list[dict[str, Any]] = []
    for entry in entries:
        try:
            if not entry.is_dir() or _hidden(entry):
                continue
        except OSError:  # a folder that vanished or that this user may not look at
            continue
        folders.append(
            {
                "name": entry.name,
                "path": str(target / entry.name),
                "repo": (target / entry.name / GIT_ENTRY).exists(),
            }
        )
    folders.sort(key=lambda item: (item["name"].lower(), item["name"]))
    return {
        "path": str(target),
        "parent": _parent_of(target),
        "roots": osplatform.drive_roots(),
        "home": str(paths.user_home()),
        "folders": folders[:MAX_FOLDERS],
        "truncated": len(folders) > MAX_FOLDERS,
    }


def _parent_of(target: Path) -> str | None:
    """The folder above one folder, or ``None`` at a drive's root."""
    parent = target.parent
    return None if parent == target else str(parent)


def _hidden(entry: Any) -> bool:
    """Whether a folder is hidden: a leading dot, or the hidden or system attribute on Windows."""
    if str(entry.name).startswith("."):
        return True
    if not osplatform.IS_WINDOWS:
        return False
    try:
        attributes = int(entry.stat(follow_symlinks=False).st_file_attributes)
    except (OSError, AttributeError):
        return False
    return bool(attributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM))


def _resolved(text: str) -> Path:
    """One path as this machine writes it, or :class:`FolderError` when it cannot be read as one."""
    try:
        return Path(text).expanduser().resolve()
    except (OSError, ValueError) as exc:
        raise FolderError(f"'{text}' is not a path this machine can read.") from exc


# --- what the program sees at a path ----------------------------------------------------------------------------------

def describe_folder(path: str | None = None, db_path: Path | str | None = None) -> dict[str, Any]:
    """``GET /ui/api/folders/describe``: what the program sees at a path, while the user types it.

    ``repo``, ``repo_root`` and ``branch`` are what `register` would store, ``suggested_key`` is the key `register`
    would give the folder — ``cli.slug`` of the root's name, made unique against the registered projects — and
    ``registered_as`` names the project that repository is registered as, if any. A path that does not exist is not an
    error: ``exists: false``, and the suggestion is still usable while the user types.
    """
    from agi_maestro import cli

    text = str(path or "").strip()
    try:
        target = Path(text).expanduser() if text else paths.user_home()
    except (OSError, ValueError):
        target = paths.user_home()
    resolved = target
    try:
        resolved = target.resolve()
    except (OSError, ValueError):
        pass
    exists = False
    folder = False
    try:
        exists = resolved.exists()
        folder = resolved.is_dir()
    except OSError:
        exists = folder = False
    repo_root = ""
    branch = ""
    if folder:
        try:
            top_level = cli.git_value(resolved, "rev-parse", "--show-toplevel")
        except (OSError, ValueError):
            top_level = ""
        if top_level:
            try:
                root_path = Path(top_level).resolve()
            except (OSError, ValueError):
                root_path = Path(top_level)
            repo_root = str(root_path)
            try:
                branch = cli.git_value(root_path, "branch", "--show-current")
            except (OSError, ValueError):
                branch = ""
    # A path that names a file is not registrable, so the suggestion is about the folder that holds it.
    hint = resolved
    try:
        if resolved.is_file():
            hint = resolved.parent
    except OSError:
        hint = resolved
    root = Path(repo_root) if repo_root else hint
    return {
        "path": str(resolved),
        "exists": exists,
        "folder": folder,
        "repo": bool(repo_root),
        "repo_root": repo_root,
        "branch": branch,
        "suggested_key": cli.suggested_project_key(db_path, root),
        "suggested_name": root.name,
        "registered_as": cli.registered_as(root, db_path),
    }


# --- the child --------------------------------------------------------------------------------------------------------

def main(argv: Sequence[str] | None = None) -> int:
    """The child: show one window, print one JSON line, exit."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    start, title = _arguments(arguments)
    _write_answer(_ask(start, title))
    return 0


def _arguments(argv: Sequence[str]) -> tuple[str, str]:
    """``--start`` and ``--title`` from the child's command line."""
    values = {"--start": "", "--title": ""}
    index = 0
    while index < len(argv):
        name = str(argv[index])
        if name not in values:
            raise SystemExit(f"unknown argument: {name}")
        values[name] = str(argv[index + 1]) if index + 1 < len(argv) else ""
        index += 2
    return values["--start"], values["--title"]


def _write_answer(answer: Mapping[str, Any]) -> None:
    """One JSON line on stdout, UTF-8, so a path keeps every letter it has."""
    line = json.dumps(dict(answer), ensure_ascii=False, sort_keys=True) + "\n"
    stream = getattr(sys.stdout, "buffer", None)
    if stream is None:
        sys.stdout.write(line)
        sys.stdout.flush()
        return
    stream.write(line.encode("utf-8"))
    stream.flush()


def _ask(start: str, title: str) -> dict[str, Any]:
    """The window this machine shows, or why it cannot show one."""
    if os.environ.get(NO_WINDOW_ENV):
        # The test suite's guard: a child that was started anyway opens no window on the machine running the tests.
        return {"status": UNAVAILABLE, "reason": FAILED}
    if osplatform.IS_WINDOWS:
        return _ask_tk(start, title)
    if osplatform.IS_MACOS:
        return _ask_macos(start, title)
    return _ask_linux(start, title)


def _ask_linux(start: str, title: str) -> dict[str, Any]:
    """zenity, then kdialog, then tkinter; no display at all is ``NO_DISPLAY``."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return {"status": UNAVAILABLE, "reason": NO_DISPLAY}
    for tool in (_zenity, _kdialog):
        answer = tool(start, title)
        if answer is not None:
            return answer
    return _ask_tk(start, title)


def _zenity(start: str, title: str) -> dict[str, Any] | None:
    """``zenity --file-selection --directory``, or ``None`` when zenity is not installed."""
    executable = shutil.which("zenity")
    if not executable:
        return None
    command = [executable, "--file-selection", "--directory"]
    if title:
        command += ["--title", title]
    folder = _existing(start)
    if folder is not None:
        command += ["--filename", folder.rstrip("/\\") + os.sep]
    return _run_tool(command)


def _kdialog(start: str, title: str) -> dict[str, Any] | None:
    """``kdialog --getexistingdirectory``, or ``None`` when kdialog is not installed."""
    executable = shutil.which("kdialog")
    if not executable:
        return None
    command = [executable, "--getexistingdirectory", _existing(start) or str(paths.user_home())]
    if title:
        command += ["--title", title]
    return _run_tool(command)


def _run_tool(command: Sequence[str]) -> dict[str, Any]:
    """One dialog tool's answer: the folder it printed, a cancellation, or ``FAILED``."""
    try:
        completed = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return {"status": UNAVAILABLE, "reason": FAILED}
    if completed.returncode == 0:
        chosen = completed.stdout.decode("utf-8", "replace").strip()
        return {"status": PICKED, "path": chosen} if chosen else {"status": CANCELLED}
    if completed.returncode == 1:  # both tools answer 1 when the user cancels
        return {"status": CANCELLED}
    return {"status": UNAVAILABLE, "reason": FAILED}


# The script macOS runs. The title and the start folder arrive as argv items, never inside the script: a path with a
# quote or a backslash cannot change what the script does.
MACOS_SCRIPT = """on run argv
    set thePrompt to item 1 of argv
    set theStart to item 2 of argv
    if theStart is "" then
        set chosen to choose folder with prompt thePrompt
    else
        set chosen to choose folder with prompt thePrompt default location (POSIX file theStart)
    end if
    return POSIX path of chosen
end run"""


def _ask_macos(start: str, title: str) -> dict[str, Any]:
    """``osascript``'s ``choose folder`` first, then tkinter."""
    executable = shutil.which("osascript")
    if executable:
        answer = _osascript(executable, start, title)
        if answer is not None:
            return answer
    return _ask_tk(start, title)


def _osascript(executable: str, start: str, title: str) -> dict[str, Any] | None:
    """The system's own folder chooser, or ``None`` when osascript itself failed and tkinter may still work."""
    command = [executable, "-e", MACOS_SCRIPT, title or "Choose a folder", _existing(start) or ""]
    try:
        completed = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    message = completed.stderr.decode("utf-8", "replace").lower()
    if completed.returncode == 0:
        chosen = completed.stdout.decode("utf-8", "replace").strip()
        if not chosen:
            return {"status": CANCELLED}
        return {"status": PICKED, "path": chosen.rstrip("/") or "/"}
    if "cancel" in message or "-128" in message:
        return {"status": CANCELLED}
    return None


def _ask_tk(start: str, title: str) -> dict[str, Any]:
    """tkinter's ``askdirectory``: the last resort everywhere, and the one Windows always uses."""
    try:
        import tkinter
        from tkinter import filedialog
    except ImportError:
        return {"status": UNAVAILABLE, "reason": NO_DIALOG}
    osplatform.enable_dpi_awareness()
    try:
        root = tkinter.Tk()
    except Exception:  # noqa: BLE001 - no display, no Tk, or a broken Tk installation
        return {"status": UNAVAILABLE, "reason": NO_DIALOG}
    try:
        root.withdraw()
        try:
            # A hidden topmost root that is lifted and focused puts the window in front of the browser.
            root.attributes("-topmost", True)
            root.lift()
            root.focus_force()
            root.update()
        except Exception:  # noqa: BLE001 - a window manager that refuses these still shows the dialog
            pass
        options: dict[str, Any] = {"parent": root, "title": title or "Choose a folder", "mustexist": True}
        folder = _existing(start)
        if folder is not None:
            options["initialdir"] = folder
        chosen = filedialog.askdirectory(**options)
    except Exception:  # noqa: BLE001 - a dialog that cannot open is UNAVAILABLE, never a crash
        return {"status": UNAVAILABLE, "reason": FAILED}
    finally:
        try:
            root.destroy()
        except Exception:  # noqa: BLE001 - a window that is already gone needs nothing
            pass
    if not chosen:
        return {"status": CANCELLED}
    return {"status": PICKED, "path": str(chosen)}


def _existing(start: str) -> str | None:
    """The start folder when it exists, else its nearest existing parent, else ``None``."""
    text = str(start or "").strip()
    if not text:
        return None
    try:
        candidate = Path(text).expanduser()
    except (OSError, ValueError):
        return None
    for folder in (candidate, *candidate.parents):
        try:
            if folder.is_dir():
                return str(folder)
        except OSError:
            continue
    return None


if __name__ == "__main__":
    raise SystemExit(main())
