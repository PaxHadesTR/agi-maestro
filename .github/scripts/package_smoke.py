"""Check that an installed AGI Maestro (not the source tree) is complete and starts.

CI installs the package with ``pip install .`` into a fresh virtual environment and runs this script with that
environment's interpreter, in isolated mode (``-I``) and from outside the checkout, so every import below resolves to
the installed copy. It fails when a module cannot be imported, when a data file the program reads at runtime was left
out of the wheel, or when the ``agimaestro`` command does not start.
"""

from __future__ import annotations

import importlib
import os
import pkgutil
import shutil
import subprocess
import sys
import tempfile
from importlib import resources
from pathlib import Path

# Modules that run in another interpreter (the UI runner runs inside its own container with Playwright) or are
# fixtures for the probes, not code of the program.
SKIPPED_PREFIXES = ("agi_maestro.probe_fixtures", "agi_maestro.runtime_context.ui_runner")

# Data files the program reads at runtime: each must be in the installed package.
REQUIRED_FILES = (
    "ui/index.html",
    "ui/app.js",
    "ui/i18n/en.json",
    "ui/i18n/tr.json",
    "ui_common_passwords.txt",
    "audit_catalog/checks.json",
    "audit_catalog/tools.json",
)
# Data folders that must not be empty.
REQUIRED_FOLDERS = ("prompts", "probe_fixtures", "audit_catalog/profiles", "ui/screens", "ui/components")


def main() -> int:
    failures: list[str] = []
    import agi_maestro

    location = Path(agi_maestro.__file__).resolve()
    print(f"agi_maestro {getattr(agi_maestro, '__version__', '?')} from {location}")
    if "site-packages" not in location.parts:
        failures.append(f"agi_maestro was imported from {location}, not from an installed copy")

    modules = 0
    for info in pkgutil.walk_packages(agi_maestro.__path__, prefix="agi_maestro."):
        if info.name.startswith(SKIPPED_PREFIXES):
            continue
        try:
            importlib.import_module(info.name)
        except Exception as exc:  # noqa: BLE001 - every failure is reported, not only the first
            failures.append(f"import {info.name}: {type(exc).__name__}: {exc}")
        modules += 1
    print(f"imported {modules} modules")

    package = resources.files("agi_maestro")
    for name in REQUIRED_FILES:
        if not package.joinpath(name).is_file():
            failures.append(f"missing data file: {name}")
    for name in REQUIRED_FOLDERS:
        folder = package.joinpath(name)
        if not folder.is_dir() or not any(folder.iterdir()):
            failures.append(f"missing or empty data folder: {name}")

    with tempfile.TemporaryDirectory() as scratch:
        env = dict(os.environ)
        env["AGI_MAESTRO_HOME"] = str(Path(scratch, "home"))
        env["AGI_MAESTRO_CONFIG"] = str(Path(scratch, "config.toml"))
        command = shutil.which("agimaestro", path=str(Path(sys.executable).parent))
        if command is None:
            failures.append("the agimaestro command was not installed next to the interpreter")
        runs = [[sys.executable, "-I", "-m", "agi_maestro", "--help"]]
        if command is not None:
            runs.append([command, "--help"])
        for argv in runs:
            done = subprocess.run(argv, cwd=scratch, env=env, capture_output=True, text=True, timeout=120)
            if done.returncode != 0 or "usage" not in done.stdout.lower():
                failures.append(f"{' '.join(argv)} exited {done.returncode}: {(done.stderr or done.stdout)[-400:]}")

    for failure in failures:
        print(f"FAIL {failure}")
    print("package smoke: " + ("FAILED" if failures else "OK"))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
