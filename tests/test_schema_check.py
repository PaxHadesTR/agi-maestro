"""Unit tests for agi_maestro.schema_check."""

from __future__ import annotations

import pytest

from agi_maestro.schema_check import errors


def test_primitive_types_valid_and_invalid() -> None:
    assert errors({"type": "object"}, {"a": 1}) == []
    assert errors({"type": "object"}, [1]) == ["$: expected object"]

    assert errors({"type": "array"}, [1, 2]) == []
    assert errors({"type": "array"}, {"a": 1}) == ["$: expected array"]

    assert errors({"type": "string"}, "hello") == []
    assert errors({"type": "string"}, 42) == ["$: expected string"]

    assert errors({"type": "boolean"}, True) == []
    assert errors({"type": "boolean"}, False) == []
    assert errors({"type": "boolean"}, 1) == ["$: expected boolean"]

    assert errors({"type": "null"}, None) == []
    assert errors({"type": "null"}, "") == ["$: expected null"]


def test_integer_rejects_bool_and_float() -> None:
    schema = {"type": "integer"}
    assert errors(schema, 0) == []
    assert errors(schema, -7) == []
    assert errors(schema, 42) == []

    assert errors(schema, True) == ["$: expected integer"]
    assert errors(schema, False) == ["$: expected integer"]
    assert errors(schema, 1.0) == ["$: expected integer"]
    assert errors(schema, 3.14) == ["$: expected integer"]
    assert errors(schema, "5") == ["$: expected integer"]


def test_number_rejects_bool_accepts_int_and_float() -> None:
    schema = {"type": "number"}
    assert errors(schema, 0) == []
    assert errors(schema, 3.14) == []
    assert errors(schema, -2.5) == []

    assert errors(schema, True) == ["$: expected number"]
    assert errors(schema, False) == ["$: expected number"]
    assert errors(schema, "3.14") == ["$: expected number"]


def test_list_of_types() -> None:
    schema = {"type": ["string", "null"]}
    assert errors(schema, "ok") == []
    assert errors(schema, None) == []
    assert errors(schema, 123) == ["$: expected one of string, null"]


def test_nested_path_formatting_for_array_items_and_properties() -> None:
    schema = {
        "type": "object",
        "required": ["findings"],
        "additionalProperties": False,
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["title", "line_start"],
                    "additionalProperties": False,
                    "properties": {
                        "title": {"type": "string", "minLength": 3},
                        "line_start": {"type": "integer"},
                    },
                },
            }
        },
    }
    payload = {
        "findings": [
            {"title": "Valid one", "line_start": 10},
            {"title": "Valid two", "line_start": 20},
            {"title": "Bad line", "line_start": "not-an-int"},
        ]
    }
    assert errors(schema, payload) == ["$.findings[2].line_start: expected integer"]


def test_required_and_additional_properties() -> None:
    schema = {
        "type": "object",
        "required": ["id", "severity"],
        "additionalProperties": False,
        "properties": {
            "id": {"type": "string"},
            "severity": {"type": "string"},
        },
    }
    errs = errors(schema, {"id": "f1", "extra": 123})
    assert "$: missing required property 'severity'" in errs
    assert "$.extra: additional property not allowed" in errs

    permissive = {**schema, "additionalProperties": True}
    assert errors(permissive, {"id": "f1", "severity": "HIGH", "extra": 123}) == []


def test_enum_and_bool_int_distinction() -> None:
    schema = {"enum": ["LOW", "MEDIUM", "HIGH"]}
    assert errors(schema, "HIGH") == []
    errs = errors(schema, "CRITICAL")
    assert len(errs) == 1
    assert errs[0].startswith("$: value 'CRITICAL' not in enum")

    numeric_enum = {"enum": [0, 1]}
    assert errors(numeric_enum, 1) == []
    assert errors(numeric_enum, True) != []
    assert errors(numeric_enum, False) != []


def test_array_min_and_max_items() -> None:
    schema = {"type": "array", "minItems": 1, "maxItems": 2, "items": {"type": "string"}}
    assert errors(schema, ["a"]) == []
    assert errors(schema, ["a", "b"]) == []

    errs_low = errors(schema, [])
    assert errs_low == ["$: expected at least 1 items, got 0"]

    errs_high = errors(schema, ["a", "b", "c"])
    assert errs_high == ["$: expected at most 2 items, got 3"]


def test_string_min_length() -> None:
    schema = {"type": "string", "minLength": 4}
    assert errors(schema, "abcd") == []
    assert errors(schema, "abc") == ["$: expected string length >= 4, got 3"]


def test_unknown_keywords_are_ignored() -> None:
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Finding",
        "description": "An audit finding",
        "type": "object",
        "x-custom": {"ignored": True},
        "properties": {
            "score": {"type": "number", "minimum": 0, "maximum": 100},
        },
    }
    assert errors(schema, {"score": 150}) == []
    assert errors(schema, {"score": "bad"}) == ["$.score: expected number"]


def test_deep_nesting_succeeds() -> None:
    depth = 25
    schema: dict[str, object] = {"type": "integer"}
    value: object = 7
    for _ in range(depth):
        schema = {"type": "object", "required": ["child"], "properties": {"child": schema}}
        value = {"child": value}
    assert errors(schema, value) == []

    bad_value: object = "oops"
    for _ in range(depth):
        bad_value = {"child": bad_value}
    errs = errors(schema, bad_value)
    assert errs == [f"${'.child' * depth}: expected integer"]


@pytest.mark.parametrize("bad_value", [None, 123, True, "text", []])
def test_type_mismatch_short_circuits_object_keywords(bad_value: object) -> None:
    schema = {
        "type": "object",
        "required": ["a"],
        "properties": {"a": {"type": "string"}},
    }
    assert errors(schema, bad_value) == ["$: expected object"]


def test_nullable_allows_null_and_still_checks_other_values() -> None:
    schema = {"type": "object", "properties": {"note": {"type": "string", "maxLength": 10, "nullable": True}}}
    assert errors(schema, {"note": None}) == []
    assert errors(schema, {"note": "ok"}) == []
    assert errors(schema, {"note": 5}) == ["$.note: expected string"]
    # Without nullable, null is still a type error.
    assert errors({"type": "string"}, None) == ["$: expected string"]
    assert errors({"type": "string", "nullable": False}, None) == ["$: expected string"]


def test_nullable_enum_accepts_null_like_the_agent_schema() -> None:
    # structured_delivery.to_agent_json_schema adds None to the enum of a nullable field; the checker agrees.
    schema = {"type": "string", "enum": ["A", "B"], "nullable": True}
    assert errors(schema, None) == []
    assert errors(schema, "C") == ["$: value 'C' not in enum ['A', 'B']"]


def test_verification_results_with_null_optional_fields_pass() -> None:
    # The phase 2 gate run: a verifier without native schema output wrote null for corrected_claim and duplicate_of,
    # which the schema declares nullable, and the dispatcher rejected the answer.
    from agi_maestro.structured_delivery import VERIFICATION_RESULT_SCHEMA

    item = {
        "candidate_finding_id": "C1",
        "verdict": "CONFIRMED",
        "verified_severity": "HIGH",
        "verified_confidence": "CONFIRMED",
        "technical_rationale": "The handler never closes the file.",
        "corrected_claim": None,
        "source_evidence": {"file_path": "app.py", "line_start": 3, "line_end": 4, "symbol": None, "excerpt": None},
        "remediation_review": "Close the file in a finally block.",
        "remediation_safe": None,
        "acceptance_criteria": "The file is closed on every path.",
        "reviewed_file_hashes": None,
        "duplicate_of": None,
    }
    assert errors(VERIFICATION_RESULT_SCHEMA, {"verification_results": [item]}) == []
