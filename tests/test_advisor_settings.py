"""The ``[advisor]`` table of config.toml: which backend is the advisor (ADR 0012 §7).

Until phase 4 builds the advisor, the user names its backend. Without the table the advisor is unknown and nothing is
an escalation. A malformed table is a configuration error, like ``[policy]`` and ``[repair]``: a typo must not silently
turn escalation off, or turn it on for a backend the user did not mean.
"""

from __future__ import annotations

from typing import Any

import pytest

from agi_maestro.advisor_settings import AdvisorConfigError, AdvisorSettings, advisor_settings
from agi_maestro.backends.registry import KNOWN_BACKEND_NAMES


def test_without_the_table_the_advisor_is_unknown() -> None:
    assert AdvisorSettings.from_config(None) == AdvisorSettings()
    assert AdvisorSettings.from_config({}) == AdvisorSettings()
    assert AdvisorSettings.from_config({"advisor": {}}) == AdvisorSettings()
    assert AdvisorSettings.from_config({}).backend is None


def test_the_backend_is_read_and_normalized() -> None:
    assert AdvisorSettings.from_config({"advisor": {"backend": "Claude"}}).backend == "claude"
    assert AdvisorSettings.from_config({"advisor": {"backend": " claude "}}).backend == "claude"


def test_every_known_backend_name_is_accepted() -> None:
    assert KNOWN_BACKEND_NAMES == ("agy", "vibe", "codex", "ollama", "claude")
    for name in KNOWN_BACKEND_NAMES:
        assert AdvisorSettings.from_config({"advisor": {"backend": name}}).backend == name


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"advisor": {"backend": "nobody"}}, "must be one of"),
        ({"advisor": {"backend": ""}}, "must be a backend name"),
        ({"advisor": {"backend": 3}}, "must be a backend name"),
        ({"advisor": {"backends": "claude"}}, r"Unknown \[advisor\] keys"),
        ({"advisor": "claude"}, "must be a table"),
    ],
)
def test_a_malformed_advisor_table_is_an_error(config: dict[str, Any], message: str) -> None:
    with pytest.raises(AdvisorConfigError, match=message):
        AdvisorSettings.from_config(config)


def test_advisor_settings_reads_the_file_only_when_no_config_is_passed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agi_maestro import paths

    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude"}})
    assert advisor_settings().backend == "claude"
    assert advisor_settings({"advisor": {"backend": "codex"}}).backend == "codex"
