"""The audit check catalog and the built-in ``standard`` profile (ADR 0014 §2 and §5).

The catalog is package data, validated on load and failing closed. These tests patch the catalog's JSON reader (never
the files on disk) and drop the module cache between tests that change the data.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from agi_maestro import audit_catalog
from agi_maestro.audit_catalog import (
    CatalogError,
    agent_checks,
    load_catalog,
    load_profile,
    resolve_profile,
)
from agi_maestro.primary_lenses import active_lenses, coverage_checklist, lens_prompt

# The 29 checks of the catalog and the category each one belongs to.
EXPECTED_CHECKS: dict[str, str] = {
    "SEC-SECRETS": "security",
    "SEC-DEPS": "security",
    "SEC-INJECTION": "security",
    "SEC-AUTHZ": "security",
    "SEC-EXPOSURE": "security",
    "BUG-LOGIC": "bugs",
    "BUG-ERRORS": "bugs",
    "BUG-CONCURRENCY": "bugs",
    "BUG-RESOURCE": "bugs",
    "BUG-DATA": "bugs",
    "BUG-STATIC": "bugs",
    "ARCH-CONTRACTS": "architecture",
    "ARCH-STRUCTURE": "architecture",
    "ARCH-RUBRIC": "architecture",
    "PERF-HOTPATH": "performance",
    "PERF-BENCH": "performance",
    "TEST-CI": "tests",
    "TEST-VACUOUS": "tests",
    "TEST-REAL-SERVICES": "tests",
    "TEST-GAP": "tests",
    "TEST-FLAKY": "tests",
    "INFRA-CI-SECURITY": "infrastructure",
    "INFRA-CONTAINER": "infrastructure",
    "INFRA-CONFIG": "infrastructure",
    "INFRA-IAC": "infrastructure",
    "INFRA-RUNTIME": "infrastructure",
    "UI-STATES": "ui",
    "UI-A11Y-STATIC": "ui",
    "UI-RUNTIME": "ui",
}

# Every keyword the three passes of ``standard`` used to cover before the passes came from the catalog.
COVERAGE_KEYWORDS: tuple[str, ...] = (
    "sql",
    "shell",
    "template",
    "path traversal",
    "deserialization",
    "server-side request forgery",
    "authentication",
    "authorization",
    "tenant",
    "secret",
    "sensitive",
    "dependenc",
    "race",
    "await",
    "cancellation",
    "leak",
    "unbounded",
    "blocking",
    "swallowed",
    "retr",
    "timeout",
    "rollback",
    "startup",
    "shutdown",
    "off-by-one",
    "edge case",
    "state transition",
    "atomic",
    "precision",
    "time zone",
    "encoding",
    "contract",
    "schema",
    "loading",
    "empty",
    "cannot fail",
    "real service",
)

SECURITY_CHECKS = ["SEC-INJECTION", "SEC-AUTHZ", "SEC-SECRETS", "SEC-EXPOSURE", "SEC-DEPS"]
RELIABILITY_CHECKS = ["BUG-CONCURRENCY", "BUG-RESOURCE", "BUG-ERRORS"]
CORRECTNESS_CHECKS = ["BUG-LOGIC", "BUG-DATA", "ARCH-CONTRACTS", "UI-STATES", "TEST-GAP", "TEST-VACUOUS",
                      "TEST-REAL-SERVICES"]


@pytest.fixture(autouse=True)
def _fresh_catalog() -> Any:
    """The catalog is cached in the module: every test starts and ends with an empty cache."""
    audit_catalog.clear_cache()
    yield
    audit_catalog.clear_cache()


def _patched_catalog(monkeypatch: pytest.MonkeyPatch, mutate: Callable[[str, Any], Any]) -> None:
    """Patch the catalog's JSON reader (never the files on disk) and drop the cache."""
    real = audit_catalog._read_json

    def fake(relative: str) -> Any:
        return mutate(relative, json.loads(json.dumps(real(relative))))

    monkeypatch.setattr(audit_catalog, "_read_json", fake)
    audit_catalog.clear_cache()


def _with_checks(mutate: Callable[[list[dict[str, Any]]], None]) -> Callable[[str, Any], Any]:
    """A mutation of ``checks.json`` only; the profiles are left as they are."""

    def apply(relative: str, data: Any) -> Any:
        if relative == audit_catalog._CHECKS_FILE:
            mutate(data["checks"])
        return data

    return apply


def _with_standard_profile(mutate: Callable[[dict[str, Any]], None]) -> Callable[[str, Any], Any]:
    """A mutation of ``profiles/standard.json`` only; the checks are left as they are."""

    def apply(relative: str, data: Any) -> Any:
        if relative == f"{audit_catalog._PROFILES_DIR}/{audit_catalog.DEFAULT_PROFILE}.json":
            mutate(data)
        return data

    return apply


# --- the catalog ------------------------------------------------------------------------------------------------


def test_the_catalog_has_the_29_checks_with_their_categories() -> None:
    catalog = load_catalog()
    assert catalog["version"] == 1
    assert len(catalog["checks"]) == 29
    assert {check["id"]: check["category"] for check in catalog["checks"]} == EXPECTED_CHECKS


def test_a_duplicate_id_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def duplicate(checks: list[dict[str, Any]]) -> None:
        checks.append(dict(checks[0]))

    _patched_catalog(monkeypatch, _with_checks(duplicate))
    with pytest.raises(CatalogError, match="two checks with the id"):
        load_catalog()


def test_an_unknown_category_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def unknown(checks: list[dict[str, Any]]) -> None:
        checks[0]["category"] = "nonsense"

    _patched_catalog(monkeypatch, _with_checks(unknown))
    with pytest.raises(CatalogError, match="unknown category"):
        load_catalog()


def test_an_unknown_source_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def unknown(checks: list[dict[str, Any]]) -> None:
        checks[0]["sources"] = ["nonsense"]

    _patched_catalog(monkeypatch, _with_checks(unknown))
    with pytest.raises(CatalogError, match="unknown source"):
        load_catalog()


def test_an_unknown_evidence_class_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def unknown(checks: list[dict[str, Any]]) -> None:
        checks[0]["evidence"] = ["E9"]

    _patched_catalog(monkeypatch, _with_checks(unknown))
    with pytest.raises(CatalogError, match="unknown evidence class"):
        load_catalog()


def test_a_profile_that_names_a_missing_check_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(profile: dict[str, Any]) -> None:
        profile["passes"][0]["checks"].append("SEC-NOPE")

    _patched_catalog(monkeypatch, _with_standard_profile(missing))
    with pytest.raises(CatalogError, match="unknown check 'SEC-NOPE'"):
        load_catalog()


def test_a_missing_standard_profile_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    def rename(profile: dict[str, Any]) -> None:
        profile["name"] = "custom"

    _patched_catalog(monkeypatch, _with_standard_profile(rename))
    with pytest.raises(CatalogError, match="no 'standard' profile"):
        load_catalog()


def test_the_profile_hash_is_stable_and_tracks_a_check_focus(monkeypatch: pytest.MonkeyPatch) -> None:
    first = resolve_profile()["profile_hash"]
    assert len(first) == 64
    assert resolve_profile()["profile_hash"] == first

    def new_focus(checks: list[dict[str, Any]]) -> None:
        checks[0]["focus"] = str(checks[0]["focus"]) + " Also: a focus nobody had before."

    _patched_catalog(monkeypatch, _with_checks(new_focus))
    assert resolve_profile()["profile_hash"] != first


# --- the standard profile ---------------------------------------------------------------------------------------


def test_the_standard_profile_has_the_three_passes_and_their_checks() -> None:
    profile = load_profile("standard")
    assert [one_pass["key"] for one_pass in profile["passes"]] == ["security", "reliability", "correctness"]
    assert [one_pass["checks"] for one_pass in profile["passes"]] == [
        SECURITY_CHECKS,
        RELIABILITY_CHECKS,
        CORRECTNESS_CHECKS,
    ]
    assert profile["program_checks"] == ["TEST-CI"]


def test_the_standard_profile_loses_no_coverage() -> None:
    resolved = resolve_profile()
    focus = " ".join(
        " ".join(str(check["focus"]) for check in one_pass["checks"])
        for one_pass in resolved["passes"]
    ).lower()
    assert [keyword for keyword in COVERAGE_KEYWORDS if keyword not in focus] == []


def test_the_pass_count_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "1")
    assert active_lenses() == []
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "2")
    assert [lens["key"] for lens in active_lenses()] == ["security", "reliability"]


def test_the_coverage_checklist_has_one_line_per_agent_check() -> None:
    checks = agent_checks(resolve_profile())
    lines = coverage_checklist().splitlines()
    assert len(checks) == 15
    assert len(lines) == len(checks)
    for line, check in zip(lines, checks):
        assert line.startswith(f"- {check['id']} (")


def test_the_lens_prompt_lists_the_pass_checks_and_the_check_id_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGI_MAESTRO_PRIMARY_PASSES", "3")
    lenses = active_lenses()
    text = lens_prompt("BASE PROMPT", lenses[0], 1, len(lenses))
    assert text.startswith("BASE PROMPT")
    assert "MULTI-PASS AUDIT - PASS 1/3" in text
    for check_id in SECURITY_CHECKS:
        assert f"- {check_id} (" in text
    assert "Every finding must carry `check_id`, one of the ids above." in text
