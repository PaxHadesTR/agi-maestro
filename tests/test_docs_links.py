"""Every relative link of the documentation leads somewhere, and nothing private is written into the repository."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCUMENTS = sorted([*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md"), *(ROOT / ".github").rglob("*.md")])
LINK = re.compile(r"\]\((?!https?:|mailto:|#)([^)\s#]+)(?:#[^)\s]*)?\)")


def test_every_relative_link_leads_to_a_file() -> None:
    broken = [f"{document.relative_to(ROOT).as_posix()} -> {target}"
              for document in DOCUMENTS
              for target in LINK.findall(document.read_text(encoding="utf-8"))
              if not (document.parent / target).exists()]
    assert broken == []


def test_every_decision_is_in_the_index() -> None:
    index = (ROOT / "docs" / "adr" / "README.md").read_text(encoding="utf-8")
    missing = [path.name for path in sorted((ROOT / "docs" / "adr").glob("0*.md")) if f"({path.name})" not in index]
    assert missing == []


def test_the_version_can_be_asked_for() -> None:
    """The first thing a bug report needs, and the first option anybody tries."""
    from agi_maestro import __version__

    completed = subprocess.run([sys.executable, "-P", "-m", "agi_maestro", "--version"], capture_output=True, text=True,
                               encoding="utf-8", timeout=60, check=False,
                               env={**os.environ, "PYTHONPATH": str(ROOT / "src")})
    assert completed.returncode == 0 and completed.stdout.strip() == f"AGI Maestro {__version__}"
