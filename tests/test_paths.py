"""ADR 0004: one module (agi_maestro/paths.py) computes every default location; the configuration file and the precedence
of settings; and a guard that no other module finds a path through the environment, __file__ or the home folder."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest


from agi_maestro import paths  # noqa: E402

CORE = paths.package_root()


def test_defaults_follow_the_platform(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(paths, "_is_windows", lambda: True)
    win = {"LOCALAPPDATA": str(tmp_path / "L"), "APPDATA": str(tmp_path / "R"), "USERPROFILE": str(tmp_path / "U")}
    assert paths.app_home(win) == (tmp_path / "L" / "agi-maestro").resolve()
    assert paths.config_path(win) == (tmp_path / "R" / "agi-maestro" / "config.toml").resolve()
    assert paths.gemini_home(win) == (tmp_path / "U" / ".gemini").resolve()

    monkeypatch.setattr(paths, "_is_windows", lambda: False)
    posix = {"HOME": str(tmp_path / "h")}
    assert paths.app_home(posix) == (tmp_path / "h" / ".local" / "share" / "agi-maestro").resolve()
    assert paths.config_path(posix) == (tmp_path / "h" / ".config" / "agi-maestro" / "config.toml").resolve()
    xdg = {**posix, "XDG_DATA_HOME": str(tmp_path / "d"), "XDG_CONFIG_HOME": str(tmp_path / "c")}
    assert paths.app_home(xdg) == (tmp_path / "d" / "agi-maestro").resolve()
    assert paths.config_path(xdg) == (tmp_path / "c" / "agi-maestro" / "config.toml").resolve()


def test_overrides_and_layout(tmp_path: Path) -> None:
    env = {"AGI_MAESTRO_HOME": str(tmp_path / "home"), "AGI_MAESTRO_CONFIG": str(tmp_path / "x.toml"),
           "AGI_MAESTRO_GEMINI_HOME": str(tmp_path / "g")}
    home = paths.app_home(env)
    assert home == (tmp_path / "home").resolve()
    assert paths.database_path(home, env={}) == home / "database" / "agi-maestro.db"
    assert paths.database_path(home, env={"AGI_MAESTRO_DB": str(tmp_path / "o.db")}) == (tmp_path / "o.db").resolve()
    assert paths.config_path(env) == (tmp_path / "x.toml").resolve()
    assert paths.gemini_home(env) == (tmp_path / "g").resolve()
    assert paths.events_log(home) == home / "logs" / "audit-events.jsonl"
    assert {p.name for p in (paths.reports_dir(home), paths.worktrees_dir(home), paths.locks_dir(home),
                             paths.backups_dir(home), paths.cache_dir(home), paths.checkpoints_dir(home),
                             paths.quarantine_dir(home), paths.advisor_turns_dir(home))} == {
        "reports", "worktrees", "locks", "backups", "cache", "checkpoints", "quarantine", "turns"}
    # Never a source file path, and never the current folder on the import path (`-P`).
    assert paths.cli_command("status")[1:] == ["-P", "-m", "agi_maestro", "status"]
    child = paths.child_environment({"PYTHONPATH": "x"}, home=home, db=home / "d.db")
    assert child["AGI_MAESTRO_HOME"] == str(home) and child["AGI_MAESTRO_DB"] == str(home / "d.db")
    # The database inside the data directory follows from the directory: no variable names it, not even an old one.
    own = paths.child_environment({"AGI_MAESTRO_DB": "old"}, home=home, db=home / "database" / "agi-maestro.db")
    assert "AGI_MAESTRO_DB" not in own
    assert child["PYTHONPATH"].split(__import__("os").pathsep) == [str(paths.import_root()), "x"]


def test_tests_never_use_a_real_installation() -> None:
    import os

    tmp = Path(os.environ["AGI_MAESTRO_HOME"]).resolve().parent
    assert paths.app_home().is_relative_to(tmp) and paths.config_path().is_relative_to(tmp)
    assert paths.gemini_home().is_relative_to(tmp)


def test_config_file_and_setting_precedence(tmp_path: Path) -> None:
    cfg = tmp_path / "config.toml"
    assert paths.load_config(cfg) == {}  # missing file
    cfg.write_text("[mcp]\napply = true\n", encoding="utf-8")
    loaded = paths.load_config(cfg)
    assert loaded == {"mcp": {"apply": True}}

    def get(cli: bool | None = None, env: dict[str, str] | None = None) -> bool:
        return paths.setting_bool("AGI_MAESTRO_APPLY", ("mcp", "apply"), False, cli_value=cli, env=env or {},
                                  config=loaded)

    assert get() is True  # config.toml
    assert get(env={"AGI_MAESTRO_APPLY": "0"}) is False  # environment beats the file
    assert get(cli=True, env={"AGI_MAESTRO_APPLY": "0"}) is True  # command line beats everything
    assert get(env={"AGI_MAESTRO_APPLY": "disable"}) is False  # a typo means the default, never the file's "on"
    assert paths.setting_bool("X", ("mcp", "missing"), False, env={}, config=loaded) is False  # default
    # Without an explicit config, the file is found through the same environment mapping.
    assert paths.setting_bool("AGI_MAESTRO_APPLY", ("mcp", "apply"), False,
                              env={"AGI_MAESTRO_CONFIG": str(cfg)}) is True
    cfg.write_text("[mcp\n", encoding="utf-8")
    with pytest.raises(paths.ConfigError, match="config.toml"):
        paths.load_config(cfg)
    with pytest.raises(paths.ConfigError):  # a directory is not a config file
        paths.load_config(tmp_path)


def test_a_bad_config_file_keeps_mcp_execution_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    from agi_maestro.mcp_server import apply_enabled

    bad = tmp_path / "config.toml"
    bad.write_text("[mcp\napply = true\n", encoding="utf-8")
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(bad))
    monkeypatch.delenv("AGI_MAESTRO_APPLY", raising=False)
    assert apply_enabled() is False
    assert "ignoring the configuration file" in capsys.readouterr().err


# Functions allowed to look up a location themselves, and why. Shrink this list; never grow it without an ADR.
ALLOWED = {
    ("agy_adapter.py", "discover_executable"): "finds the agy executable; moves to backend discovery in phase 2",
    ("model_registry.py", "_agy_executable"): "finds the agy executable; moves to backend discovery in phase 2",
    ("ci_check.py", "container_test_environment"): "sets HOME inside the test container (/tmp), not a host location",
}
PATH_ENV_VARS = {"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_DATA_HOME", "XDG_CONFIG_HOME",
                 "AGI_MAESTRO_HOME", "AGI_MAESTRO_DB", "AGI_MAESTRO_CONFIG", "AGI_MAESTRO_GEMINI_HOME",
                 "AGI_MAESTRO_VIBE_HOME", "VIBE_HOME",
                 "AGI_MAESTRO_CODEX_HOME", "CODEX_HOME"}
ENV_METHODS = {"get", "getenv", "setdefault", "pop", "putenv"}


def _violations(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[str] = []

    def visit(node: ast.AST, func: str | None) -> None:
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else func
            if (path.name, name) not in ALLOWED:
                found.extend(f"{path.name}:{child.lineno} {what}" for what in _check(child))
            visit(child, name)

    visit(tree, None)
    return found


def _check(node: ast.AST) -> list[str]:
    out: list[str] = []
    if isinstance(node, ast.Name) and node.id == "__file__":
        out.append("__file__")
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("ANTIGRAVITY_AUDITOR"):
        out.append(f"old setting name {node.value}")  # silently ignored at runtime since ADR 0004
    if isinstance(node, ast.Call):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "home":  # Path.home() / pathlib.Path.home()
            out.append("Path.home()")
        if isinstance(func, ast.Attribute) and func.attr == "expanduser" and node.args \
                and isinstance(node.args[0], ast.Constant) and str(node.args[0].value).startswith("~"):
            out.append("expanduser('~')")
        if getattr(func, "id", "") == "Path" and node.args and isinstance(node.args[0], ast.Constant) \
                and str(node.args[0].value).startswith("~"):
            out.append("Path('~...')")
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in ENV_METHODS and node.args and isinstance(node.args[0], ast.Constant) \
                and node.args[0].value in PATH_ENV_VARS:
            out.append(f"env {node.args[0].value}")
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value in PATH_ENV_VARS:
        out.append(f"env {node.slice.value}")
    return out


def test_only_the_paths_module_computes_locations() -> None:
    offenders = [v for f in sorted(CORE.rglob("*.py")) if f.name != "paths.py" for v in _violations(f)]
    assert offenders == [], "use agi_maestro/paths.py instead:\n" + "\n".join(offenders)


def test_the_guard_catches_the_usual_ways(tmp_path: Path) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text(
        "import os, pathlib\n"
        "a = pathlib.Path.home()\n"
        "b = os.path.expanduser('~/x')\n"
        "c = os.environ.setdefault('AGI_MAESTRO_HOME', 'x')\n"
        "d = os.environ['LOCALAPPDATA']\n"
        "e = os.environ.get('ANTIGRAVITY_AUDITOR_DB')\n"
        "f = __file__\n", encoding="utf-8")
    kinds = " ".join(_violations(sample))
    for expected in ("Path.home()", "expanduser('~')", "env AGI_MAESTRO_HOME", "env LOCALAPPDATA",
                     "old setting name ANTIGRAVITY_AUDITOR_DB", "__file__"):
        assert expected in kinds, (expected, kinds)
