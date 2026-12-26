"""The one-time setup token the GUI's first visit needs (ADR 0018 §1).

Every test that sets the GUI password through ``POST /ui/api/password`` must present the token ``agimaestro gui`` puts
in the URL's fragment, so the body is built here once instead of in each test file. The token is created the way the
command creates it, in the test's own data directory, and it is ``None`` when a password is already set.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from agi_maestro import gui_auth


def setup_token(home: Path | str) -> str | None:
    """The token the home's ``gui-setup-token`` holds, created when it is missing and no password is set."""
    return gui_auth.ensure_setup_token(home)


def password_payload(home: Path | str, password: str) -> dict[str, Any]:
    """The body of a first visit: the password, and the token the owner's own terminal printed."""
    return {"password": password, "setup_token": setup_token(home)}
