"""Pytest configuration for Windows Python 3.15 symlink cleanup compatibility."""
from pathlib import Path
from typing import Any

import pytest

try:
    import _pytest.pathlib

    _ORIG_CLEANUP = _pytest.pathlib.cleanup_dead_symlinks

    def _safe_cleanup(root: Path) -> None:
        try:
            _ORIG_CLEANUP(root)
        except PermissionError:
            pass

    _pytest.pathlib.cleanup_dead_symlinks = _safe_cleanup
except Exception:
    pass


import os as _os
import tempfile as _tempfile

# Tests must never touch a real installation: a throw-away data directory, a config file that does not exist and a
# throw-away Antigravity directory (~/.gemini) for every run (ADR 0004).
_tmp_root = _tempfile.mkdtemp(prefix="agi-maestro-test-")
_os.environ["AGI_MAESTRO_HOME"] = _os.path.join(_tmp_root, "home")
_os.environ["AGI_MAESTRO_CONFIG"] = _os.path.join(_tmp_root, "config", "config.toml")
_os.environ["AGI_MAESTRO_GEMINI_HOME"] = _os.path.join(_tmp_root, "gemini")
_os.environ["AGI_MAESTRO_VIBE_HOME"] = _os.path.join(_tmp_root, "vibe")
_os.environ["AGI_MAESTRO_CODEX_HOME"] = _os.path.join(_tmp_root, "codex")
for _name in ("AGI_MAESTRO_DB", "AGI_MAESTRO_APPLY", "AGI_MAESTRO_HOST_APP", "AGI_MAESTRO_TEST_ENV_PASSTHROUGH",
              "AGI_MAESTRO_ROLE", "AGI_MAESTRO_MCP_TOKEN"):
    _os.environ.pop(_name, None)  # nothing from the developer's shell leaks into the tests
_os.environ["AGI_MAESTRO_SKIP_CATALOG_SYNC"] = "1"  # never run the real `agy models`
_os.environ["AGI_MAESTRO_SKIP_QUOTA"] = "1"  # never run the real `agy /usage`
_os.environ["AGI_MAESTRO_SKIP_BACKENDS"] = "1"  # the backend registry yields no real agent CLI; tests inject fakes
_os.environ["AGI_MAESTRO_SKIP_DOCKER"] = "1"  # no real container ever runs; the container runner's tests inject a fake CLI
_os.environ["AGI_MAESTRO_SKIP_TOOLS"] = "1"  # no real tool binary ever runs; the tool runner's tests inject a fake
_os.environ["AGI_MAESTRO_PRIMARY_PASSES"] = "1"  # legacy single-pass tests; multi-pass has its own

# Every test builds throw-away SQLite databases, and SQLite syncs each commit to disk by default: thousands of tiny
# synchronous writes per run keep the disk 100% busy and slow the whole machine. Nothing a test writes has to survive a
# power cut, so every connection the tests open (the program's own included) skips the sync. The program itself is
# unchanged: this only wraps `sqlite3.connect` inside the test process.
import sqlite3 as _sqlite3

_ORIG_SQLITE_CONNECT = _sqlite3.connect


def _connect_without_sync(*args: Any, **kwargs: Any) -> Any:
    connection = _ORIG_SQLITE_CONNECT(*args, **kwargs)
    try:
        connection.execute("PRAGMA synchronous=OFF")
    except _sqlite3.Error:
        pass
    return connection


_sqlite3.connect = _connect_without_sync



@pytest.fixture(autouse=True)
def _no_real_local_model_install(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """No test outside the local model tests may install Ollama, download an asset or pull a model (ADR 0016 §4).

    `tests/test_local_embeddings.py` drives those functions through their own fake seams; anywhere else a "yes" to
    the embedding question must never reach the machine, so the real functions fail loudly here.
    """
    if request.module.__name__.endswith("test_local_embeddings"):
        return
    from agi_maestro import local_models

    def refuse(name: str) -> Any:
        def _refused(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError(f"a test reached the real local_models.{name}")

        return _refused

    for name in ("install_runtime", "download_asset", "pull_model", "ensure_runtime"):
        if hasattr(local_models, name):
            monkeypatch.setattr(local_models, name, refuse(name))


@pytest.fixture(autouse=True)
def _no_real_detached_spawn(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Any:
    """No test may start a real detached process: the Engine's spawn seams fail loudly here (ADR 0015 §1).

    A detached Engine outlives the test that started it. Its data directory is the test's temporary directory, which
    the test then deletes, so the loop never finds its stop file and never exits: it ticks every 2 s forever. Every
    test that needs an Engine injects its own ``spawn``/``spawn_engine`` seam; anywhere else the real one must never
    be reached. `tests/test_osplatform.py` drives ``spawn_detached`` itself, with commands that exit by themselves and
    are waited for, so that module opts out of that one seam the way the local-models guard opts its module out.

    A caller that catches ``Exception`` around the start (the CLI's "the job is queued, but the Engine did not start"
    hint) would swallow the refusal, so the seam also records it and the fixture fails the test at its end.
    """
    from agi_maestro import osplatform
    from agi_maestro.engine import runner
    from agi_maestro.tray import launch as tray_launch

    reached: list[str] = []

    def refuse(name: str) -> Any:
        def _refused(*args: Any, **kwargs: Any) -> Any:
            reached.append(name)
            raise AssertionError(f"a test reached the real {name}")

        return _refused

    seams: list[tuple[str, Any, str]] = [
        ("osplatform.spawn_detached", osplatform, "spawn_detached"),
        ("engine.runner._spawn_engine", runner, "_spawn_engine"),
        ("tray.launch._spawn_tray", tray_launch, "_spawn_tray"),
    ]
    if request.module.__name__.endswith("test_osplatform"):
        seams = seams[1:]  # that module tests `spawn_detached` itself
    for name, module, attribute in seams:
        monkeypatch.setattr(module, attribute, refuse(name))

    # `restart_helper` runs `engine start` through `subprocess.run` unless a test injects `run`, and that command
    # starts the Engine detached: only an injected launcher gets through.
    original_restart_helper = runner.restart_helper

    def guarded_restart_helper(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("run") is None:
            reached.append("engine.runner.restart_helper")
            raise AssertionError("a test reached the real engine.runner.restart_helper")
        return original_restart_helper(*args, **kwargs)

    monkeypatch.setattr(runner, "restart_helper", guarded_restart_helper)
    yield
    assert reached == [], f"a test reached the real {', '.join(reached)}"


@pytest.fixture(autouse=True)
def _no_real_agy_account(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may ask the agy of this machine which plan its owner has (``agy_account``): it answers "unknown"."""
    from agi_maestro import agy_account

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a test reached the real agy_account.start_server")

    monkeypatch.setattr(agy_account, "start_server", refuse)


@pytest.fixture(autouse=True)
def _no_real_autostart_entry(monkeypatch: pytest.MonkeyPatch) -> Any:
    """No test may change what starts at login on the machine it runs on (ADR 0015 §9).

    The logon task, the systemd unit and the launchd agent belong to the user's own installation: a test that
    registered one pointed the user's real entry at the test's temporary directory, which is gone a moment later. A
    test that needs the platform's command passes its own ``runner`` or replaces ``osplatform.AUTOSTART_RUNNER``;
    anywhere else installing, removing or starting the entry fails here, before a file is written, and once more at
    the test's end for a caller that swallowed the refusal. Reading the entry's state stays allowed.
    """
    from agi_maestro import osplatform

    real_runner = osplatform.AUTOSTART_RUNNER
    reached: list[str] = []

    def guarded(name: str, original: Any) -> Any:
        def _guarded(*args: Any, **kwargs: Any) -> Any:
            if kwargs.get("runner") is None and osplatform.AUTOSTART_RUNNER is real_runner:
                reached.append(name)
                raise AssertionError(f"a test reached the real {name}")
            return original(*args, **kwargs)

        return _guarded

    for name in ("autostart_install", "autostart_uninstall", "autostart_start"):
        original = getattr(osplatform, name, None)
        if original is not None:
            monkeypatch.setattr(osplatform, name, guarded(f"osplatform.{name}", original))
    yield
    assert reached == [], f"a test reached the real {', '.join(reached)}"


@pytest.fixture(autouse=True)
def _adopted_environment_ends_with_its_test(monkeypatch: pytest.MonkeyPatch) -> None:
    """``cli.run`` takes the program's own variables out of ``os.environ`` (``paths.adopt_environment``).

    That is process state: a test that drives ``run`` in process would hand its data directory to the next test, and
    the suite's own throw-away directories (set above) would be gone from the environment.
    """
    from agi_maestro import paths

    monkeypatch.setattr(paths, "_ADOPTED", {})
    for name in (*paths.PROGRAM_ENV_NAMES, paths.PYTHONPATH):
        value = _os.environ.get(name)
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)  # the same value: what `run` removes comes back at the end


@pytest.fixture(autouse=True)
def _no_real_folder_window(monkeypatch: pytest.MonkeyPatch) -> Any:
    """No test may open the operating system's own folder window.

    The window belongs to the machine that runs the suite, and a test that opened one would sit there until somebody
    closed it. `agi_maestro.folder_picker` reaches a window only through ``start_child`` (its child process) and,
    inside that child, only after the environment allows it: both are refused here, so a test that forgets to inject
    its own fake child fails loudly instead of showing a dialog. A test that drives the picker passes its own
    ``start=`` to ``FolderPicker``, and ``tests/test_folder_picker.py`` replaces the module's ``PICKER`` with one.
    """
    from agi_maestro import folder_picker

    reached: list[str] = []

    def refuse(name: str) -> Any:
        def _refused(*args: Any, **kwargs: Any) -> Any:
            reached.append(name)
            raise AssertionError(f"a test reached the real {name}")

        return _refused

    monkeypatch.setattr(folder_picker, "start_child", refuse("folder_picker.start_child"))
    # The child process is a separate interpreter, so the guard travels as an environment variable: the module's
    # `main` answers UNAVAILABLE without opening anything when it sees it.
    monkeypatch.setenv(folder_picker.NO_WINDOW_ENV, "1")
    yield
    assert reached == [], f"a test reached the real {', '.join(reached)}"


@pytest.fixture(autouse=True)
def _no_real_tray_icon(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may spawn a real notification-area icon (ADR 0026 §8)."""
    from agi_maestro.tray import launch as tray_launch

    monkeypatch.setenv(tray_launch.NO_TRAY_ENV, "1")


@pytest.fixture(autouse=True)
def _json_mode_ends_with_its_test() -> Any:
    """``cli.JSON_MODE`` and ``cli._DOCUMENT_PRINTED`` are process state that ``cli.main`` sets from its arguments.

    A test that ran a command with ``--json`` left the mode on for the next one in the same worker process, whose
    prose then went to stderr: such a test failed or passed by the order it happened to run in.
    """
    import sys

    def reset() -> None:
        cli = sys.modules.get("agi_maestro.cli")
        if cli is not None:
            cli.JSON_MODE = False
            cli._DOCUMENT_PRINTED = False

    reset()
    yield
    reset()
