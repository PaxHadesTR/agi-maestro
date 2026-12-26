"""The ``[advisor]`` table: reading ``model``, and the writer that replaces only that table (ADR 0013 §2).

The writer must keep every other line, comments included, write atomically, and never write a table that
``paths.load_config()`` cannot read back.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agi_maestro import paths
from agi_maestro.advisor_settings import (
    AdvisorConfigError,
    AdvisorSettings,
    advisor_table_text,
    write_advisor_table,
)

CONFIG = """# my configuration
# the policy keeps the Claude subscription out of regular work
[policy]
never_worker = ["claude"]

# the routing table
[routing]
tier = "STANDARD"

[advisor]
backend = "codex"
model = "gpt-6-luna"
"""


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.toml"
    path.write_text(text, encoding="utf-8")
    return path


# --- reading -------------------------------------------------------------------------------------------------------

def test_the_model_is_read_and_normalized() -> None:
    assert AdvisorSettings.from_config({"advisor": {"backend": "claude", "model": "opus"}}) == \
        AdvisorSettings(backend="claude", model="opus")
    assert AdvisorSettings.from_config({"advisor": {"backend": "Claude", "model": " opus "}}).model == "opus"


def test_a_model_ref_of_the_same_backend_is_kept_as_the_alias() -> None:
    settings = AdvisorSettings.from_config({"advisor": {"backend": "claude", "model": "claude:opus"}})

    assert settings == AdvisorSettings(backend="claude", model="opus")


def test_the_table_without_a_model_still_reads() -> None:
    assert AdvisorSettings.from_config({"advisor": {"backend": "codex"}}) == AdvisorSettings(backend="codex")


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"advisor": {"backend": "claude", "model": "codex:gpt-6-luna"}}, "belongs to backend"),
        ({"advisor": {"backend": "claude", "model": "claude:"}}, "names no model"),
        ({"advisor": {"backend": "claude", "model": ""}}, "must be a model alias or ref"),
        ({"advisor": {"backend": "claude", "model": 3}}, "must be a model alias or ref"),
        ({"advisor": {"model": "opus"}}, "needs advisor.backend"),
        ({"advisor": {"backend": "claude", "models": "opus"}}, r"Unknown \[advisor\] keys"),
    ],
)
def test_a_malformed_model_is_an_error(config: dict[str, Any], message: str) -> None:
    with pytest.raises(AdvisorConfigError, match=message):
        AdvisorSettings.from_config(config)


# --- writing -------------------------------------------------------------------------------------------------------

def test_the_writer_replaces_only_the_advisor_table(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)

    write_advisor_table(AdvisorSettings(backend="claude", model="opus"), path)

    text = path.read_text(encoding="utf-8")
    assert "# my configuration" in text
    assert "# the policy keeps the Claude subscription out of regular work" in text
    assert "# the routing table" in text
    assert '[policy]\nnever_worker = ["claude"]' in text
    assert '[routing]\ntier = "STANDARD"' in text
    assert text.count("[advisor]") == 1
    assert 'backend = "claude"' in text and 'model = "opus"' in text
    assert "gpt-6-luna" not in text
    assert paths.load_config(path)["advisor"] == {"backend": "claude", "model": "opus"}


def test_the_writer_keeps_the_comments_that_introduce_the_next_table(tmp_path: Path) -> None:
    # A comment directly above the next header describes that table: replacing [advisor] must not delete it.
    text = (
        '[advisor]\n'
        'backend = "codex"\n'
        '\n'
        '# the routing table\n'
        '[routing]\n'
        'tier = "STANDARD"\n'
    )
    path = _write(tmp_path, text)

    write_advisor_table(AdvisorSettings(backend="claude"), path)

    updated = path.read_text(encoding="utf-8")
    assert "# the routing table\n[routing]" in updated
    assert paths.load_config(path)["routing"] == {"tier": "STANDARD"}
    assert paths.load_config(path)["advisor"] == {"backend": "claude"}


def test_the_writer_keeps_a_comment_with_no_blank_line_before_the_next_table(tmp_path: Path) -> None:
    text = (
        '[advisor]\n'
        'backend = "codex"\n'
        '# the routing table\n'
        '[routing]\n'
        'tier = "STANDARD"\n'
    )
    path = _write(tmp_path, text)

    write_advisor_table(AdvisorSettings(backend="claude"), path)

    updated = path.read_text(encoding="utf-8")
    assert "# the routing table\n[routing]" in updated
    assert paths.load_config(path)["routing"] == {"tier": "STANDARD"}


def test_the_writer_round_trips_through_the_reader(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)
    settings = AdvisorSettings(backend="vibe", model="zai-glm-5-3-flash")

    write_advisor_table(settings, path)

    assert AdvisorSettings.from_config(paths.load_config(path)) == settings


def test_the_writer_inserts_the_table_when_there_is_none(tmp_path: Path) -> None:
    path = _write(tmp_path, '[policy]\nnever_worker = ["claude"]\n')

    write_advisor_table(AdvisorSettings(backend="claude"), path)

    text = path.read_text(encoding="utf-8")
    assert text.startswith('[policy]\nnever_worker = ["claude"]\n')
    assert text.rstrip().endswith('[advisor]\nbackend = "claude"')
    assert paths.load_config(path)["advisor"] == {"backend": "claude"}


def test_the_writer_creates_the_file_and_its_directory(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "config.toml"

    write_advisor_table(AdvisorSettings(backend="codex", model="gpt-6-luna"), path)

    assert paths.load_config(path)["advisor"] == {"backend": "codex", "model": "gpt-6-luna"}


def test_the_writer_clears_the_table_when_nothing_is_set(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)

    write_advisor_table(AdvisorSettings(), path)

    assert paths.load_config(path)["advisor"] == {}
    assert "[advisor]" in path.read_text(encoding="utf-8")


def test_the_writer_keeps_a_multiline_string_that_looks_like_a_table(tmp_path: Path) -> None:
    # A prompt in another table holds a line that starts with `[advisor]`: it is not a table header, and the writer
    # must not cut the file there.
    text = (
        '[repair]\n'
        'prompt = """\n'
        '[advisor]\n'
        'backend = "codex"\n'
        '"""\n'
        '\n'
        '[advisor]\n'
        'backend = "codex"\n'
    )
    path = _write(tmp_path, text)

    write_advisor_table(AdvisorSettings(backend="claude"), path)

    config = paths.load_config(path)
    assert config["repair"]["prompt"].strip() == '[advisor]\nbackend = "codex"'
    assert config["advisor"] == {"backend": "claude"}


def test_the_writer_refuses_a_file_it_cannot_read(tmp_path: Path) -> None:
    path = _write(tmp_path, "[policy\nnever_worker = [\n")

    with pytest.raises(paths.ConfigError):
        write_advisor_table(AdvisorSettings(backend="claude"), path)

    assert path.read_text(encoding="utf-8") == "[policy\nnever_worker = [\n"


def test_the_writer_leaves_no_temporary_file_behind(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)

    write_advisor_table(AdvisorSettings(backend="claude"), path)

    assert sorted(entry.name for entry in tmp_path.iterdir()) == ["config.toml"]


def test_the_writer_keeps_the_line_endings_of_the_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_bytes(b'[policy]\r\nnever_worker = ["claude"]\r\n\r\n[advisor]\r\nbackend = "codex"\r\n')

    write_advisor_table(AdvisorSettings(backend="claude"), path)

    raw = path.read_bytes()
    assert b"\r\n" in raw
    assert b'backend = "claude"\r\n' in raw
    assert paths.load_config(path)["advisor"] == {"backend": "claude"}


def test_the_table_text_holds_only_the_keys_that_are_set() -> None:
    assert advisor_table_text(AdvisorSettings(backend="claude")) == '[advisor]\nbackend = "claude"\n'
    assert advisor_table_text(AdvisorSettings()) == "[advisor]\n"
