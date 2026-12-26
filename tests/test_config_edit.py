"""One key of one table of config.toml, changed without touching anything else (ADR 0018 §2).

Every test writes a throw-away file under `tmp_path`; the one test that goes through the program's own path sets
`AGI_MAESTRO_CONFIG`, so no test reads or writes the developer's configuration. Nothing here starts an Engine, a
container or a download: the writer only reads and writes one text file.

What is pinned: the writer keeps every other line and comment, keeps the file's line endings and its permissions,
creates the table when the file has none, replaces a dotted key in place, refuses a file the program cannot read,
refuses a value the program's own loader for that table refuses, and leaves no temporary file behind.
"""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import maintenance, paths
from agi_maestro.config_edit import ConfigEditError, reset_key, set_key

CONFIG = """# my configuration
# the engine's slots
[engine]
max_jobs = 2

# the retention limits
[retention]
record_days = 30
log_days = 14
"""


def _write(tmp_path: Path, text: str, *, name: str = "config.toml") -> Path:
    """A throw-away configuration file with exactly ``text``, its line endings untouched."""
    path = tmp_path / name
    path.write_bytes(text.encode("utf-8"))
    return path


# --- setting one key -------------------------------------------------------------------------------------------------

def test_set_key_replaces_only_the_one_key(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)

    set_key("engine", "max_jobs", 4, path=path)

    text = path.read_text(encoding="utf-8")
    assert "# my configuration" in text
    assert "# the engine's slots" in text
    assert "# the retention limits" in text
    assert "max_jobs = 4" in text
    assert "record_days = 30" in text and "log_days = 14" in text
    assert paths.load_config(path) == {
        "engine": {"max_jobs": 4},
        "retention": {"record_days": 30, "log_days": 14},
    }


def test_set_key_keeps_the_comments_that_introduce_the_next_table(tmp_path: Path) -> None:
    # A comment directly above the next header describes that table: changing this one must not delete it.
    path = _write(tmp_path, '[engine]\nmax_jobs = 2\n\n# the retention limits\n[retention]\nrecord_days = 30\n')

    set_key("engine", "max_jobs", 3, path=path)

    updated = path.read_text(encoding="utf-8")
    assert "# the retention limits\n[retention]" in updated
    assert paths.load_config(path)["retention"] == {"record_days": 30}


def test_set_key_inserts_the_key_in_an_existing_table(tmp_path: Path) -> None:
    path = _write(tmp_path, "[engine]\napi = false\n")

    set_key("engine", "max_jobs", 3, path=path)

    assert paths.load_config(path) == {"engine": {"api": False, "max_jobs": 3}}
    assert path.read_text(encoding="utf-8").count("[engine]") == 1


def test_set_key_creates_the_table_when_missing(tmp_path: Path) -> None:
    path = _write(tmp_path, "[engine]\nmax_jobs = 2\n")

    set_key("retention", "record_days", 60, path=path)

    text = path.read_text(encoding="utf-8")
    assert text.startswith("[engine]\nmax_jobs = 2\n")
    assert text.rstrip().endswith("[retention]\nrecord_days = 60")
    assert paths.load_config(path)["retention"] == {"record_days": 60}


def test_set_key_creates_the_file_and_its_directory(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "config.toml"

    set_key("engine", "max_jobs", 3, path=path)

    assert paths.load_config(path) == {"engine": {"max_jobs": 3}}


def test_set_key_replaces_a_dotted_key_in_place(tmp_path: Path) -> None:
    path = _write(tmp_path, "engine.max_jobs = 2\n\n[retention]\nrecord_days = 30\n")

    set_key("engine", "max_jobs", 4, path=path)

    text = path.read_text(encoding="utf-8")
    assert "engine.max_jobs = 4" in text
    assert "[engine]" not in text
    assert paths.load_config(path) == {"engine": {"max_jobs": 4}, "retention": {"record_days": 30}}


def test_set_key_keeps_the_line_endings_of_the_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_bytes(b'[engine]\r\nmax_jobs = 2\r\n\r\n[retention]\r\nrecord_days = 30\r\n')

    set_key("engine", "max_jobs", 5, path=path)

    raw = path.read_bytes()
    assert b"max_jobs = 5\r\n" in raw
    assert raw.count(b"\r\n") == raw.count(b"\n")
    assert paths.load_config(path)["engine"] == {"max_jobs": 5}


@pytest.mark.skipif(sys.platform == "win32", reason="a Windows file mode is only the read-only bit")
def test_set_key_keeps_the_permissions_of_the_file(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)
    os.chmod(path, 0o640)

    set_key("engine", "max_jobs", 3, path=path)

    assert stat.S_IMODE(path.stat().st_mode) == 0o640


def test_set_key_leaves_no_temporary_file_behind(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)

    set_key("engine", "max_jobs", 3, path=path)

    assert sorted(entry.name for entry in tmp_path.iterdir()) == ["config.toml"]


def test_set_key_writes_the_program_config_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "config" / "config.toml"
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(target))

    set_key("engine", "max_jobs", 3)

    assert target.is_file()
    assert paths.load_config()["engine"] == {"max_jobs": 3}


@pytest.mark.parametrize("value", [True, False, 0, 7, "standard", 'a "quoted" name'])
def test_the_written_value_reads_back_as_written(tmp_path: Path, value: Any) -> None:
    path = _write(tmp_path, "")

    set_key("ui", "keep_screenshots", value, path=path)

    assert paths.load_config(path)["ui"]["keep_screenshots"] == value


# --- refusing --------------------------------------------------------------------------------------------------------

def test_set_key_refuses_a_file_the_loader_cannot_read(tmp_path: Path) -> None:
    path = _write(tmp_path, "[engine\nmax_jobs = [\n")

    with pytest.raises(ConfigEditError):
        set_key("engine", "max_jobs", 3, path=path)

    assert path.read_text(encoding="utf-8") == "[engine\nmax_jobs = [\n"


def test_set_key_refuses_a_value_the_table_loader_refuses(tmp_path: Path) -> None:
    path = _write(tmp_path, "[retention]\nrecord_days = 30\n")

    with pytest.raises(ConfigEditError, match="would refuse"):
        set_key("retention", "record_days", 0, path=path, validate=maintenance.retention_settings)

    assert paths.load_config(path)["retention"] == {"record_days": 30}


def test_set_key_accepts_a_value_the_table_loader_accepts(tmp_path: Path) -> None:
    path = _write(tmp_path, "[retention]\nrecord_days = 30\n")

    set_key("retention", "record_days", 60, path=path, validate=maintenance.retention_settings)

    assert maintenance.retention_settings(paths.load_config(path))["record_days"] == 60


def test_set_key_refuses_a_section_that_is_not_a_table(tmp_path: Path) -> None:
    path = _write(tmp_path, "engine = 3\n")

    with pytest.raises(ConfigEditError, match="not a table"):
        set_key("engine", "max_jobs", 3, path=path)

    assert path.read_text(encoding="utf-8") == "engine = 3\n"


def test_set_key_refuses_a_value_it_cannot_write(tmp_path: Path) -> None:
    # A table is written on purpose (an inline table, `{a = 1}`), so the refusal is for a value TOML has no form of:
    # `None` is not a TOML value, and the writer says so instead of writing `null` or dropping the key.
    path = _write(tmp_path, "")

    with pytest.raises(ConfigEditError, match="cannot be written"):
        set_key("ui", "keep_screenshots", None, path=path)

    assert path.read_bytes() == b""


def test_a_key_line_inside_a_multiline_string_is_not_the_key(tmp_path: Path) -> None:
    # The line that looks like the key is inside a multi-line string: it belongs to `prompt`, so the writer adds the
    # key after the string instead of rewriting the text of `prompt` (and the read-back check would refuse that).
    text = '[repair]\nprompt = """\nmax_jobs = 3\n"""\n'
    path = _write(tmp_path, text)

    set_key("repair", "max_jobs", 5, path=path)

    assert paths.load_config(path)["repair"] == {"prompt": "max_jobs = 3\n", "max_jobs": 5}
    assert 'prompt = """\nmax_jobs = 3\n"""\n' in path.read_text(encoding="utf-8")


# --- resetting one key -----------------------------------------------------------------------------------------------

def test_reset_key_removes_the_key_and_the_default_applies(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)

    reset_key("retention", "log_days", path=path)

    assert paths.load_config(path)["retention"] == {"record_days": 30}
    assert "# the retention limits" in path.read_text(encoding="utf-8")


def test_reset_key_removes_a_dotted_key(tmp_path: Path) -> None:
    path = _write(tmp_path, "engine.max_jobs = 2\n")

    reset_key("engine", "max_jobs", path=path)

    assert paths.load_config(path) == {}


def test_reset_key_on_a_key_that_is_not_set_changes_nothing(tmp_path: Path) -> None:
    path = _write(tmp_path, CONFIG)
    before = path.read_bytes()

    reset_key("engine", "max_quota_parks", path=path)

    assert path.read_bytes() == before


def test_reset_key_does_not_create_the_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"

    reset_key("engine", "max_jobs", path=path)

    assert not path.exists()


def test_reset_key_refuses_a_file_the_loader_cannot_read(tmp_path: Path) -> None:
    path = _write(tmp_path, "[engine\nmax_jobs = [\n")

    with pytest.raises(ConfigEditError):
        reset_key("engine", "max_jobs", path=path)

    assert path.read_text(encoding="utf-8") == "[engine\nmax_jobs = [\n"


def test_reset_key_keeps_the_line_endings_of_the_file(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_bytes(b"[retention]\r\nrecord_days = 30\r\nlog_days = 14\r\n")

    reset_key("retention", "log_days", path=path)

    raw = path.read_bytes()
    assert raw == b"[retention]\r\nrecord_days = 30\r\n"


def test_set_key_inserts_after_a_last_line_without_a_newline(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_bytes(b"[engine]\nmax_jobs = 2")

    set_key("engine", "max_quota_parks", 7, path=path)

    assert paths.load_config(path)["engine"] == {"max_jobs": 2, "max_quota_parks": 7}


def test_set_and_reset_key_handle_multiline_values_and_preserve_comments(tmp_path: Path) -> None:
    original = (
        "# top comment\n"
        "[notifications]\n"
        "# before events\n"
        "events = [\n"
        '  "AUDIT_COMPLETE", # trailing ] inside comment\n'
        '  "RUN_FAILED",\n'
        "]\n"
        "# after events\n"
        'note = """\n'
        "[not_a_header]\n"
        "events = []\n"
        '"""\n'
        "# tail comment\n"
        "[engine]\n"
        "max_jobs = 3\n"
    )
    path = _write(tmp_path, original)

    set_key("notifications", "events", ["AUDIT_COMPLETE"], path=path)
    after_set = path.read_text(encoding="utf-8")
    assert "# top comment\n" in after_set
    assert "# before events\n" in after_set
    assert "# after events\n" in after_set
    assert "# tail comment\n" in after_set
    assert paths.load_config(path)["notifications"]["events"] == ["AUDIT_COMPLETE"]
    assert "[not_a_header]" in paths.load_config(path)["notifications"]["note"]
    assert paths.load_config(path)["engine"] == {"max_jobs": 3}

    reset_key("notifications", "note", path=path)
    after_reset = path.read_text(encoding="utf-8")
    assert "# after events\n" in after_reset
    assert "# tail comment\n" in after_reset
    assert "note" not in paths.load_config(path)["notifications"]
    assert paths.load_config(path)["engine"] == {"max_jobs": 3}


def test_set_and_reset_key_handle_policy_deny_families_subtable(tmp_path: Path) -> None:
    original = (
        "# policy header comment\n"
        "[policy]\n"
        'free_plan = "reserve"\n'
        "\n"
        "# deny families comment\n"
        "[policy.deny_families]\n"
        'agy = ["gpt"]\n'
        "\n"
        "# engine comment\n"
        "[engine]\n"
        "max_jobs = 2\n"
    )
    path = _write(tmp_path, original)

    set_key("policy", "deny_families", {"agy": ["gpt"], "vibe": ["glm"]}, path=path)
    after_set = path.read_text(encoding="utf-8")
    assert "# policy header comment\n" in after_set
    assert "# deny families comment\n" in after_set
    assert "# engine comment\n" in after_set
    assert paths.load_config(path)["policy"] == {
        "free_plan": "reserve",
        "deny_families": {"agy": ["gpt"], "vibe": ["glm"]},
    }

    reset_key("policy", "deny_families", path=path)
    after_reset = path.read_text(encoding="utf-8")
    assert "# policy header comment\n" in after_reset
    assert "# engine comment\n" in after_reset
    assert paths.load_config(path)["policy"] == {"free_plan": "reserve"}
    assert paths.load_config(path)["engine"] == {"max_jobs": 2}


@pytest.mark.parametrize("value", [{"agy": ["gpt"]}, ["gpt"]], ids=["mapping", "list"])
def test_set_and_reset_key_handle_a_dotted_key_inside_its_table(tmp_path: Path, value: Any) -> None:
    """`deny_families.claude = [...]` under `[policy]` is `policy.deny_families`: every such line is that one key.

    TOML reads the dotted line as a key under `deny_families`, so a set has to replace all of them together and a
    reset has to remove all of them: writing a second `deny_families` beside them is not TOML, and removing one line
    leaves the key still set.
    """
    original = (
        "# the policy table\n"
        "[policy]\n"
        'free_plan = "reserve"\n'
        'deny_families.claude = ["audit"]\n'
        'deny_families.vibe = ["glm"]\n'
        "\n"
        "# the engine's slots\n"
        "[engine]\n"
        "max_jobs = 2\n"
    )
    path = _write(tmp_path, original)

    set_key("policy", "deny_families", value, path=path)

    after_set = path.read_text(encoding="utf-8")
    assert "deny_families.claude" not in after_set and "deny_families.vibe" not in after_set
    assert after_set.count("deny_families") == 1
    assert "# the policy table\n" in after_set and "# the engine's slots\n" in after_set
    assert paths.load_config(path) == {
        "policy": {"free_plan": "reserve", "deny_families": value},
        "engine": {"max_jobs": 2},
    }

    reset_key("policy", "deny_families", path=path)

    after_reset = path.read_text(encoding="utf-8")
    assert "deny_families" not in after_reset, "a reset removes every line of the key"
    assert "# the policy table\n" in after_reset and "# the engine's slots\n" in after_reset
    assert paths.load_config(path) == {"policy": {"free_plan": "reserve"}, "engine": {"max_jobs": 2}}


def test_property_style_set_and_reset_preserve_untouched_lines_and_match_tomllib(tmp_path: Path) -> None:
    """For a set of sample TOML files, set/reset each kind of key and verify tomllib output + byte-identical lines."""
    import copy
    import tomllib

    # Each sample is the label, the section and key it sets, the new value, the file, and the lines the value does not
    # own: those must survive byte-identical. A line that only looks like a table header because it sits inside a
    # multi-line string is *not* in the list; it is part of the value being replaced.
    samples: list[tuple[str, str, str, Any, list[str], list[str]]] = [
        (
            "multiline_array",
            "notifications",
            "events",
            ["AUDIT_COMPLETE", "EXECUTION_COMPLETE"],
            [
                "# file header\n",
                "[notifications]\n",
                "# keep me before\n",
                "events = [\n",
                '  "AUDIT_COMPLETE",\n',
                '  "RUN_FAILED",\n',
                "]\n",
                "# keep me after\n",
                "[engine]\n",
                "max_jobs = 4\n",
            ],
            [
                "# file header\n",
                "[notifications]\n",
                "# keep me before\n",
                "# keep me after\n",
                "[engine]\n",
                "max_jobs = 4\n",
            ],
        ),
        (
            "multiline_basic_string",
            "advisor",
            "note",
            "short",
            [
                "# header\n",
                "[advisor]\n",
                'backend = "agy"\n',
                'note = """\n',
                "line one\n",
                "[engine]\n",
                '"""\n',
                "# footer\n",
            ],
            ["# header\n", "[advisor]\n", 'backend = "agy"\n', "# footer\n"],
        ),
        (
            "multiline_literal_string",
            "advisor",
            "note",
            "updated",
            [
                "[advisor]\n",
                "note = '''\n",
                'raw "quoted" [section]\n',
                "'''\n",
                "# keep literal footer\n",
                "[engine]\n",
                "max_jobs = 2\n",
            ],
            ["[advisor]\n", "# keep literal footer\n", "[engine]\n", "max_jobs = 2\n"],
        ),
        (
            "inline_table",
            "policy",
            "deny_families",
            {"agy": ["gpt", "sonnet"]},
            [
                "[policy]\n",
                "# before inline\n",
                'deny_families = { agy = ["gpt"] }\n',
                "# after inline\n",
                'free_plan = "reserve"\n',
            ],
            ["[policy]\n", "# before inline\n", "# after inline\n", 'free_plan = "reserve"\n'],
        ),
        (
            "subtable",
            "policy",
            "deny_families",
            {"vibe": ["glm"]},
            [
                "[policy]\n",
                'free_plan = "reserve"\n',
                "\n",
                "# before subtable\n",
                "[policy.deny_families]\n",
                'agy = ["gpt"]\n',
                "\n",
                "# before next table\n",
                "[engine]\n",
                "max_jobs = 5\n",
            ],
            [
                "[policy]\n",
                'free_plan = "reserve"\n',
                "# before subtable\n",
                "# before next table\n",
                "[engine]\n",
                "max_jobs = 5\n",
            ],
        ),
        (
            "nested_array_in_multiline_array",
            "notifications",
            "matrix",
            [["x"]],
            [
                "[notifications]\n",
                "matrix = [\n",
                '  ["a", "b"],\n',
                '  ["c", "d"],\n',
                "]\n",
                "# after matrix\n",
                "[engine]\n",
                "max_jobs = 1\n",
            ],
            ["[notifications]\n", "# after matrix\n", "[engine]\n", "max_jobs = 1\n"],
        ),
    ]

    for label, section, name, new_value, lines, kept in samples:
        original_text = "".join(lines)
        baseline = tomllib.loads(original_text)

        # 1. set_key
        set_path = tmp_path / f"{label}_set.toml"
        set_path.write_bytes(original_text.encode("utf-8"))
        set_key(section, name, new_value, path=set_path)
        set_text = set_path.read_text(encoding="utf-8")
        expected_set = copy.deepcopy(baseline)
        expected_set.setdefault(section, {})[name] = new_value
        assert tomllib.loads(set_text) == expected_set, label
        for sentinel in kept:
            assert sentinel in set_text, (label, sentinel)

        # 2. reset_key
        reset_path = tmp_path / f"{label}_reset.toml"
        reset_path.write_bytes(original_text.encode("utf-8"))
        reset_key(section, name, path=reset_path)
        reset_text = reset_path.read_text(encoding="utf-8")
        expected_reset = copy.deepcopy(baseline)
        expected_reset.get(section, {}).pop(name, None)
        # Compare without empty tables, matching config_edit._comparable.
        parsed_reset = {k: v for k, v in tomllib.loads(reset_text).items() if not (isinstance(v, dict) and not v)}
        expected_clean = {k: v for k, v in expected_reset.items() if not (isinstance(v, dict) and not v)}
        assert parsed_reset == expected_clean, label
        for sentinel in kept:
            assert sentinel in reset_text, (label, sentinel)
