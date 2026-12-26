"""ADR 0017 §1: the strict YAML subset reader.

Every test is hermetic: the reader takes bytes and returns plain Python values, so nothing here touches the file
system, Docker or the network. Each refused construct is asserted with the 1-based line it was found on.
"""

from __future__ import annotations

import pytest

from agi_maestro.runtime_context.yaml_subset import (
    MAX_COMPOSE_BYTES,
    MAX_DEPTH,
    MAX_NODES,
    YamlSubsetError,
    parse_yaml,
)

# A realistic compose file: block mappings, block sequences, a mapping item in a sequence, a nested sequence, quoted
# and plain scalars, a flow sequence, an empty flow mapping and a comment.
COMPOSE = b"""\
# the fixture application
services:
  web:
    image: "python:3.12-slim"
    command: ["python", "app.py"]
    working_dir: /app
    environment:
      DEBUG: "false"
      PORT: 8000
    ports:
      - "8080:80"
    volumes:
      - data:/data:ro
    depends_on:
      db:
        condition: service_healthy
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost/"]
      interval: 10s
      timeout: 5s
      retries: 3
  db:
    image: postgres:16
    environment:
      - POSTGRES_DB=app
    expose:
      - 5432
volumes:
  data: {}
"""


# --- the realistic file ----------------------------------------------------------------------------------------------

def test_a_realistic_compose_file_parses_to_the_expected_structure() -> None:
    document = parse_yaml(COMPOSE)

    assert set(document) == {"services", "volumes"}
    web = document["services"]["web"]
    assert web["image"] == "python:3.12-slim"
    assert web["command"] == ["python", "app.py"]
    assert web["working_dir"] == "/app"
    assert web["environment"] == {"DEBUG": "false", "PORT": 8000}
    assert web["ports"] == ["8080:80"]
    assert web["volumes"] == ["data:/data:ro"]
    assert web["depends_on"] == {"db": {"condition": "service_healthy"}}
    assert web["healthcheck"] == {
        "test": ["CMD", "curl", "-f", "http://localhost/"],
        "interval": "10s",
        "timeout": "5s",
        "retries": 3,
    }
    db = document["services"]["db"]
    assert db["image"] == "postgres:16"
    assert db["environment"] == ["POSTGRES_DB=app"]
    assert db["expose"] == [5432]
    assert document["volumes"] == {"data": {}}


def test_a_leading_document_marker_is_allowed_once() -> None:
    assert parse_yaml(b"---\na: 1\n") == {"a": 1}


def test_a_leading_bom_is_dropped() -> None:
    assert parse_yaml(b"\xef\xbb\xbfa: 1\n") == {"a": 1}


def test_crlf_line_endings_are_read() -> None:
    assert parse_yaml(b"a: 1\r\nb:\r\n  - x\r\n") == {"a": 1, "b": ["x"]}


def test_an_empty_document_is_none() -> None:
    assert parse_yaml(b"") is None
    assert parse_yaml(b"# only a comment\n") is None


# --- the refused constructs ------------------------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("document", "line", "needle"),
    [
        (b"a: &anchor 1\n", 1, "anchor"),
        (b"a: *alias\n", 1, "alias"),
        (b"a: !!str 1\n", 1, "tag"),
        (b"<<: {a: 1}\n", 1, "merge key"),
        (b"? a\n: b\n", 1, "complex key"),
        (b"a: 1\n---\nb: 2\n", 2, "one document"),
        (b"%YAML 1.2\n---\na: 1\n", 1, "directive"),
        (b"a: 1\n...\n", 2, "document end"),
        (b"a:\n\tb: 1\n", 2, "tab"),
        (b"a: [[1]]\n", 1, "nested flow"),
        (b"a: {b: [1]}\n", 1, "nested flow"),
        (b"a: |2\n  x\n", 1, "indentation indicator"),
        (b'a: "unclosed\n', 1, "not closed"),
        (b'a: "bad \\q escape"\n', 1, "escape"),
        (b"a: 1\na: 2\n", 2, "duplicate key"),
        (b"a: 1\n  b: 2\n", 2, "ambiguous"),
        (b"a: @reserved\n", 1, "plain scalar"),
    ],
)
def test_a_construct_outside_the_subset_is_refused_with_its_line(
    document: bytes, line: int, needle: str
) -> None:
    with pytest.raises(YamlSubsetError) as raised:
        parse_yaml(document)

    assert raised.value.line == line
    assert needle in str(raised.value)
    assert f"line {line}" in str(raised.value)


def test_a_document_larger_than_the_cap_is_refused() -> None:
    with pytest.raises(YamlSubsetError, match="larger than"):
        parse_yaml(b"a: " + b"x" * (MAX_COMPOSE_BYTES + 1))


def test_a_nul_byte_is_refused_with_its_line() -> None:
    with pytest.raises(YamlSubsetError) as raised:
        parse_yaml(b"a: 1\nb: \x00\n")

    assert raised.value.line == 2
    assert "U+0000" in str(raised.value)


def test_a_control_character_is_refused() -> None:
    with pytest.raises(YamlSubsetError, match=r"U\+0007"):
        parse_yaml(b"a: \x07\n")


def test_invalid_utf8_is_refused() -> None:
    with pytest.raises(YamlSubsetError, match="UTF-8"):
        parse_yaml(b"a: \xff\n")


@pytest.mark.parametrize(
    ("document", "needle"),
    [
        (b'a: "\\u0000"\n', "U+0000"),
        (b'a: "\\u000d"\n', "U+000D"),
        (b'a: "\\u001b[2J"\n', "U+001B"),
        (b'a: "\\u007f"\n', "U+007F"),
        (b'a: "\\u0085"\n', "U+0085"),
        (b'a: "\\u2028"\n', "U+2028"),
        (b'a: "\\u2029"\n', "U+2029"),
        (b'a: "\\u202a"\n', "U+202A"),
        (b'a: "\\u2066"\n', "U+2066"),
    ],
)
def test_a_control_character_smuggled_through_an_escape_is_refused(
    document: bytes, needle: str
) -> None:
    with pytest.raises(YamlSubsetError) as raised:
        parse_yaml(document)

    assert needle in str(raised.value)
    assert raised.value.line == 1


def test_a_newline_and_a_tab_escape_are_still_allowed() -> None:
    assert parse_yaml(b'a: "one\\ntwo\\tthree"\n') == {"a": "one\ntwo\tthree"}


def test_a_line_separator_in_the_raw_text_is_refused() -> None:
    with pytest.raises(YamlSubsetError, match=r"U\+2028"):
        parse_yaml("a: x\u2028y\n".encode("utf-8"))


def test_a_bidi_control_in_the_raw_text_is_refused() -> None:
    with pytest.raises(YamlSubsetError, match=r"U\+202E"):
        parse_yaml("a: x\u202ey\n".encode("utf-8"))


def test_a_carriage_return_that_is_not_part_of_a_crlf_is_refused() -> None:
    with pytest.raises(YamlSubsetError, match=r"U\+000D"):
        parse_yaml(b"a: x\ry\n")


def test_nesting_deeper_than_the_cap_is_refused() -> None:
    lines = "".join(" " * (index * 2) + f"k{index}:\n" for index in range(MAX_DEPTH + 8))

    with pytest.raises(YamlSubsetError, match="deeper than"):
        parse_yaml(lines.encode("utf-8"))


def test_more_nodes_than_the_cap_is_refused() -> None:
    document = "a:\n" + "".join("  - 1\n" for _ in range(MAX_NODES + 1))

    with pytest.raises(YamlSubsetError, match="nodes"):
        parse_yaml(document.encode("utf-8"))


def test_a_second_document_marker_after_content_is_refused() -> None:
    with pytest.raises(YamlSubsetError, match="one document"):
        parse_yaml(b"---\na: 1\n---\nb: 2\n")


# --- the scalars -----------------------------------------------------------------------------------------------------

def test_plain_scalars_take_their_yaml_1_2_core_type() -> None:
    document = parse_yaml(
        b"plain_null: null\n"
        b"plain_tilde: ~\n"
        b"plain_empty:\n"
        b"plain_true: true\n"
        b"plain_false: FALSE\n"
        b"plain_int: 42\n"
        b"plain_negative: -7\n"
        b"plain_float: 1.5\n"
        b"plain_exponent: 1e3\n"
        b"plain_string: hello\n"
        b"plain_version: 3.12.0\n"
    )

    assert document["plain_null"] is None
    assert document["plain_tilde"] is None
    assert document["plain_empty"] is None
    assert document["plain_true"] is True
    assert document["plain_false"] is False
    assert document["plain_int"] == 42
    assert document["plain_negative"] == -7
    assert document["plain_float"] == 1.5
    assert document["plain_exponent"] == 1000.0
    assert document["plain_string"] == "hello"
    assert document["plain_version"] == "3.12.0"


def test_a_quoted_scalar_is_always_a_string() -> None:
    document = parse_yaml(b'a: "42"\nb: \'true\'\nc: "null"\nd: "1.5"\n')

    assert document == {"a": "42", "b": "true", "c": "null", "d": "1.5"}


def test_a_single_quoted_scalar_escapes_a_quote_by_doubling_it() -> None:
    assert parse_yaml(b"a: 'it''s'\n") == {"a": "it's"}


def test_a_double_quoted_scalar_reads_the_documented_escapes() -> None:
    document = parse_yaml(b'a: "back\\\\slash \\"quote\\" \\n \\t \\u00e9"\n')

    assert document["a"] == 'back\\slash "quote" \n \t \u00e9'


def test_a_quoted_key_is_read() -> None:
    assert parse_yaml(b'"a b": 1\n') == {"a b": 1}


def test_a_plain_key_stays_a_string() -> None:
    assert parse_yaml(b"true: 1\n80: 2\n") == {"true": 1, "80": 2}


# --- the block scalars -----------------------------------------------------------------------------------------------

def test_a_literal_block_keeps_its_line_breaks() -> None:
    assert parse_yaml(b"a: |\n  line1\n  line2\n") == {"a": "line1\nline2\n"}


def test_a_literal_block_with_strip_chomping_drops_the_last_break() -> None:
    assert parse_yaml(b"a: |-\n  line1\n  line2\n") == {"a": "line1\nline2"}


def test_a_literal_block_with_keep_chomping_keeps_the_trailing_breaks() -> None:
    assert parse_yaml(b"a: |+\n  line1\n\nb: 1\n") == {"a": "line1\n\n", "b": 1}


def test_a_keep_chomped_block_at_the_end_of_the_file_keeps_exactly_its_breaks() -> None:
    assert parse_yaml(b"a: |+\n  line1\n") == {"a": "line1\n"}
    assert parse_yaml(b"a: |+\n  line1\n\n") == {"a": "line1\n\n"}


def test_a_folded_block_folds_a_single_break_into_a_space() -> None:
    assert parse_yaml(b"a: >\n  one\n  two\n") == {"a": "one two\n"}


def test_a_folded_block_keeps_a_blank_line_as_a_break() -> None:
    assert parse_yaml(b"a: >\n  one\n\n  two\n") == {"a": "one\ntwo\n"}


def test_a_folded_block_with_strip_chomping_drops_the_last_break() -> None:
    assert parse_yaml(b"a: >-\n  one\n  two\n") == {"a": "one two"}


def test_a_block_scalar_keeps_a_comment_as_content() -> None:
    assert parse_yaml(b"a: |\n  # not a comment\n") == {"a": "# not a comment\n"}


def test_a_document_marker_inside_a_block_scalar_is_content() -> None:
    assert parse_yaml(b"a: |\n  ---\n  ...\n") == {"a": "---\n...\n"}


# --- the comments ----------------------------------------------------------------------------------------------------

def test_a_comment_is_dropped_outside_quotes_and_kept_inside_them() -> None:
    document = parse_yaml(
        b"a: value # a comment\n"
        b'b: "value # not a comment"\n'
        b"c: 'it''s # here'\n"
        b"# a whole line\n"
        b"d: 1\n"
    )

    assert document == {"a": "value", "b": "value # not a comment", "c": "it's # here", "d": 1}


def test_a_hash_without_whitespace_before_it_is_not_a_comment() -> None:
    assert parse_yaml(b"a: a#b\n") == {"a": "a#b"}


def test_an_apostrophe_inside_a_plain_word_does_not_open_a_quote() -> None:
    assert parse_yaml(b"msg: don't # a comment\n") == {"msg": "don't"}
    assert parse_yaml(b"a: [don't, ok]\n") == {"a": ["don't", "ok"]}


# --- the flow collections --------------------------------------------------------------------------------------------

def test_a_flow_sequence_of_scalars_is_read() -> None:
    assert parse_yaml(b'a: ["python", "app.py"]\nb: [80, 443]\nc: []\n') == {
        "a": ["python", "app.py"],
        "b": [80, 443],
        "c": [],
    }


def test_an_empty_flow_mapping_is_read() -> None:
    assert parse_yaml(b"a: {}\n") == {"a": {}}


def test_a_flat_flow_mapping_of_scalars_is_read() -> None:
    assert parse_yaml(b'a: {a: 1, b: "x"}\n') == {"a": {"a": 1, "b": "x"}}


def test_a_flow_collection_with_a_trailing_comma_is_read() -> None:
    assert parse_yaml(b"a: [1, 2,]\n") == {"a": [1, 2]}


@pytest.mark.parametrize(
    ("document", "needle"),
    [
        (b"a: [&anchor 1]\n", "anchor"),
        (b"a: [*alias]\n", "alias"),
        (b"a: [!!str 1]\n", "tag"),
        (b"a: {<<: *base}\n", "merge key"),
        (b"a: [? key]\n", "complex key"),
        (b"a: {b: &anchor 1}\n", "anchor"),
    ],
)
def test_a_flow_collection_refuses_the_constructs_a_block_scalar_refuses(
    document: bytes, needle: str
) -> None:
    with pytest.raises(YamlSubsetError) as raised:
        parse_yaml(document)

    assert needle in str(raised.value)
    assert raised.value.line == 1


def test_a_flow_sequence_counts_every_item_toward_the_node_cap() -> None:
    document = "a: [" + ", ".join("1" for _ in range(MAX_NODES + 1)) + "]\n"

    with pytest.raises(YamlSubsetError, match="nodes"):
        parse_yaml(document.encode("utf-8"))


def test_a_flow_mapping_counts_every_entry_toward_the_node_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agi_maestro.runtime_context import yaml_subset

    monkeypatch.setattr(yaml_subset, "MAX_NODES", 4)

    # The root mapping, the flow mapping and its two entries are four nodes: exactly the cap.
    assert yaml_subset.parse_yaml(b"a: {b: 1, c: 2}\n") == {"a": {"b": 1, "c": 2}}
    with pytest.raises(YamlSubsetError, match="nodes"):
        yaml_subset.parse_yaml(b"a: {b: 1, c: 2, d: 3}\n")


def test_a_quoted_flow_mapping_key_may_hold_a_colon_and_a_space() -> None:
    assert parse_yaml(b'a: {"a: b": 1}\n') == {"a": {"a: b": 1}}


# --- the sequences ---------------------------------------------------------------------------------------------------

def test_a_mapping_item_in_a_sequence_is_read() -> None:
    document = parse_yaml(b"- name: x\n  value: y\n- name: z\n")

    assert document == [{"name": "x", "value": "y"}, {"name": "z"}]


def test_a_sequence_mapping_item_with_a_quoted_first_key_is_read() -> None:
    document = parse_yaml(b'- "type": volume\n  source: data\n')

    assert document == [{"type": "volume", "source": "data"}]


@pytest.mark.parametrize("document", [b"a: b: c\n", b"a: - 1\n"])
def test_a_mapping_value_cannot_be_another_node_on_the_same_line(document: bytes) -> None:
    with pytest.raises(YamlSubsetError):
        parse_yaml(document)


def test_a_nested_sequence_is_read() -> None:
    assert parse_yaml(b"a:\n  - - 1\n    - 2\n  - 3\n") == {"a": [[1, 2], 3]}


def test_a_sequence_at_the_same_indent_as_its_key_is_read() -> None:
    assert parse_yaml(b"a:\n- 1\n- 2\nb: 3\n") == {"a": [1, 2], "b": 3}


def test_an_empty_sequence_item_is_none() -> None:
    assert parse_yaml(b"a:\n  -\n  - 1\n") == {"a": [None, 1]}


def test_a_sequence_of_quoted_ports_stays_strings() -> None:
    assert parse_yaml(b'a:\n  - "80"\n  - "8080:80"\n') == {"a": ["80", "8080:80"]}
