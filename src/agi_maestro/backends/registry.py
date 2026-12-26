"""The agent CLIs this program knows, one instance each (ADR 0011 §1).

Discovery, the dispatcher and the CLI ask here instead of importing a backend module directly, so adding a CLI is one
entry in ``_BACKEND_TYPES``.
"""

from __future__ import annotations

import os
from typing import Any, Mapping

from agi_maestro import paths
from agi_maestro.backends.agy import AgyBackend
from agi_maestro.backends.base import Backend
from agi_maestro.backends.claude import ClaudeBackend
from agi_maestro.backends.codex import CodexBackend
from agi_maestro.backends.ollama import OllamaBackend
from agi_maestro.backends.settings import backend_settings
from agi_maestro.backends.vibe import VibeBackend

# The order discovery reports them in: the backends this installation uses first, the advisor last.
_BACKEND_TYPES: tuple[type[Backend], ...] = (AgyBackend, VibeBackend, CodexBackend, OllamaBackend, ClaudeBackend)

# The names a user may write in config.toml (``[advisor] backend``, ``[policy] never_worker``): no instance is built.
KNOWN_BACKEND_NAMES: tuple[str, ...] = tuple(backend_type.name for backend_type in _BACKEND_TYPES)

# Tests set this so that nothing in the suite can reach a real agent CLI (quota, money, the user's logins); a test that
# needs backends injects fakes. Like AGI_MAESTRO_SKIP_QUOTA, it only ever removes capability.
SKIP_ENV = "AGI_MAESTRO_SKIP_BACKENDS"


def _skipped() -> bool:
    return os.environ.get(SKIP_ENV) == "1"


def default_backends(config: Mapping[str, Any] | None = None) -> list[Backend]:
    """One backend per known agent CLI, built with its ``[backends.<name>]`` settings (none while the tests run)."""
    if _skipped():
        return []
    settings = backend_settings(config if config is not None else paths.load_config())
    return [backend_type(**settings.get(backend_type.name, {})) for backend_type in _BACKEND_TYPES]


def backend_by_name(name: str, config: Mapping[str, Any] | None = None) -> Backend | None:
    """The backend with this name, or ``None`` when no known CLI has it (or while the tests run)."""
    if _skipped():
        return None
    wanted = (name or "").strip().lower()
    for backend_type in _BACKEND_TYPES:
        if backend_type.name == wanted:
            return backend_type(**_settings_for(wanted, config))
    return None


def _settings_for(name: str, config: Mapping[str, Any] | None) -> dict[str, Any]:
    """The settings of one backend; config.toml is read only when the caller passes no config."""
    return backend_settings(config if config is not None else paths.load_config()).get(name, {})
