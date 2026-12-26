"""The advisor candidates from a discovery snapshot (ADR 0013 §2): a capability, never a name check.

A candidate is a backend that declares advisor support, is installed, is not known to be logged out, and offers at
least one model. The tests build the snapshot by hand, so nothing here starts a CLI or reads a real installation.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agi_maestro import advisor, discovery, first_start
from agi_maestro.advisor_settings import AdvisorSettings
from agi_maestro.backends.base import (
    AdvisorSupport,
    AdvisorTurnResult,
    Discovery,
    InstructionsMode,
    McpAttach,
    ModelInfo,
    QuotaReading,
)


def _support(mcp_attach: McpAttach = McpAttach.FLAG) -> AdvisorSupport:
    def build(**kwargs: Any) -> list[str]:
        return ["cli"]

    def parse(stdout: str, stderr: str, returncode: int) -> AdvisorTurnResult:
        return AdvisorTurnResult()

    return AdvisorSupport(
        mcp_attach=mcp_attach,
        instructions=InstructionsMode.INITIAL_PROMPT,
        interactive_command=build,
        one_shot_command=build,
        parse_one_shot=parse,
    )


def _model(backend: str, slug: str) -> ModelInfo:
    return ModelInfo(ref=f"{backend}:{slug}", provider_model_id=slug, family="unknown", line=slug)


def _snapshot(
    *,
    discoveries: list[Discovery],
    models: list[ModelInfo] | None = None,
    quota: list[tuple[str, QuotaReading]] | None = None,
) -> discovery.Snapshot:
    host = discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=16 * 1024 ** 3, gpus=[], data_dir="C:/data")
    return discovery.Snapshot(
        taken_at="2026-11-29T10:00:00.000000Z",
        host=host,
        discoveries=list(discoveries),
        models=list(models or []),
        quota=list(quota or []),
        eligibility=[],
        capabilities={},
    )


def _installed(backend: str, *, logged_in: bool | None = None) -> Discovery:
    return Discovery(backend=backend, installed=True, executable=Path(f"/opt/bin/{backend}"), version="1.0",
                     logged_in=logged_in)


# --- the candidate list --------------------------------------------------------------------------------------------

def test_a_candidate_is_installed_not_logged_out_and_offers_a_model() -> None:
    snapshot = _snapshot(
        discoveries=[
            _installed("claude", logged_in=None),   # the CLI reports no login state: still a candidate
            _installed("codex", logged_in=False),   # known to be logged out: never a candidate
            Discovery(backend="vibe", installed=False, notes=("vibe executable not found",)),
            _installed("agy", logged_in=True),      # installed and logged in, but it offers no model
        ],
        models=[_model("claude", "opus"), _model("claude", "sonnet"), _model("codex", "gpt-6-luna")],
    )
    supports = {
        "claude": _support(McpAttach.FLAG),
        "codex": _support(McpAttach.FLAG),
        "vibe": _support(McpAttach.REGISTRATION),
        "agy": _support(McpAttach.REGISTRATION),
    }

    candidates = advisor.advisor_candidates(snapshot, supports=supports)

    assert [candidate.backend for candidate in candidates] == ["claude"]
    assert candidates[0].models == ("claude:opus", "claude:sonnet")
    assert candidates[0].logged_in is None
    assert candidates[0].mcp_attach is McpAttach.FLAG


def test_a_backend_without_advisor_support_is_never_a_candidate() -> None:
    # ollama is installed and offers models, but its CLI cannot attach the program's MCP server: no support, no
    # candidate. The rule is the capability, not the name.
    snapshot = _snapshot(discoveries=[_installed("ollama", logged_in=True)],
                         models=[_model("ollama", "qwen3-coder")])

    assert advisor.advisor_candidates(snapshot, supports={}) == []
    assert advisor.advisor_candidates(snapshot, supports={"ollama": _support()}) != []


def test_the_candidate_carries_its_quota_and_its_attach_mode() -> None:
    snapshot = _snapshot(
        discoveries=[_installed("vibe", logged_in=True)],
        models=[_model("vibe", "zai-glm-5-3-flash")],
        quota=[("vibe", QuotaReading(pool="Mistral API", percent_left=72.5, source="vibe"))],
    )

    candidates = advisor.advisor_candidates(snapshot, supports={"vibe": _support(McpAttach.REGISTRATION)})

    assert len(candidates) == 1
    assert candidates[0].quota == (QuotaReading(pool="Mistral API", percent_left=72.5, source="vibe"),)
    assert candidates[0].mcp_attach is McpAttach.REGISTRATION
    assert candidates[0].to_dict()["quota"][0]["percent_left"] == 72.5


def test_a_backend_missing_from_the_snapshot_is_not_a_candidate() -> None:
    snapshot = _snapshot(discoveries=[_installed("claude")], models=[_model("claude", "opus")])

    assert advisor.advisor_candidates(snapshot, supports={"codex": _support()}) == []


def test_the_candidate_rows_are_numbered_with_backend_models_login_and_quota() -> None:
    snapshot = _snapshot(
        discoveries=[Discovery(backend="claude", installed=True, executable=Path("/opt/bin/claude"),
                               version="1.0", logged_in=True, plan="pro")],
        models=[_model("claude", "opus"), _model("claude", "sonnet"), _model("claude", "haiku")],
        quota=[("claude", QuotaReading.unknown("claude", source="claude"))],
    )
    candidates = advisor.advisor_candidates(snapshot, supports={"claude": _support()})

    lines = advisor.candidate_lines(candidates)
    assert len(lines) == 1
    assert "1  claude" in lines[0]
    assert "signed in, Pro plan" in lines[0]
    assert "quota unknown" in lines[0]
    assert "?" not in lines[0]
    assert "models: haiku, opus, sonnet" in lines[0]


def test_candidate_lines_shows_tightest_window_per_pool_and_model_count_over_three() -> None:
    snapshot = _snapshot(
        discoveries=[_installed("agy", logged_in=None)],
        models=[_model("agy", f"m{i}") for i in range(1, 29)],
        quota=[
            ("agy", QuotaReading(pool="Gemini Models", percent_left=80.0, window="5h", source="agy")),
            ("agy", QuotaReading(pool="Gemini Models", percent_left=20.0, window="7d", source="agy")),
        ],
    )
    candidates = advisor.advisor_candidates(snapshot, supports={"agy": _support(McpAttach.REGISTRATION)})

    lines = advisor.candidate_lines(candidates)
    assert len(lines) == 1
    assert "1  agy" in lines[0]
    assert "Gemini 20 % of the week left" in lines[0]
    assert "28 models" in lines[0]
    assert "m1" not in lines[0]


# --- why a backend cannot be the advisor ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("backend", "snapshot", "supports", "message"),
    [
        ("ollama", _snapshot(discoveries=[_installed("ollama")]), {}, "no advisor support"),
        ("claude", None, {"claude": _support()}, "no discovery snapshot"),
        ("claude", _snapshot(discoveries=[]), {"claude": _support()}, "not in the discovery snapshot"),
        ("claude", _snapshot(discoveries=[Discovery(backend="claude", installed=False)]),
         {"claude": _support()}, "not installed"),
        ("claude", _snapshot(discoveries=[_installed("claude", logged_in=False)]),
         {"claude": _support()}, "not logged in"),
        ("claude", _snapshot(discoveries=[_installed("claude")]), {"claude": _support()}, "offers no model"),
    ],
)
def test_a_rejection_names_the_reason(backend: str, snapshot: Any, supports: dict[str, AdvisorSupport],
                                      message: str) -> None:
    reason = advisor.advisor_rejection(backend, snapshot, supports=supports)

    assert reason is not None and message in reason


def test_a_candidate_has_no_rejection() -> None:
    snapshot = _snapshot(discoveries=[_installed("claude")], models=[_model("claude", "opus")])

    assert advisor.advisor_rejection("claude", snapshot, supports={"claude": _support()}) is None


# --- the configured advisor ----------------------------------------------------------------------------------------

def test_status_of_an_unset_advisor() -> None:
    status = advisor.advisor_status(AdvisorSettings(), None, supports={})

    assert status.backend is None
    assert status.candidate is False
    assert status.reason == "no advisor is set"
    assert status.to_dict()["backend"] is None


def test_status_of_a_configured_candidate_carries_its_quota() -> None:
    snapshot = _snapshot(
        discoveries=[_installed("claude", logged_in=True)],
        models=[_model("claude", "opus")],
        quota=[("claude", QuotaReading(pool="claude", percent_left=90.0, source="claude"))],
    )

    status = advisor.advisor_status(AdvisorSettings(backend="claude", model="opus"), snapshot,
                                    supports={"claude": _support()})

    assert status.candidate is True and status.reason is None
    assert status.model == "opus"
    assert status.quota[0].percent_left == 90.0
    assert status.snapshot_taken_at == snapshot.taken_at


def test_status_of_a_configured_backend_that_is_no_longer_a_candidate() -> None:
    snapshot = _snapshot(discoveries=[Discovery(backend="claude", installed=False)])

    status = advisor.advisor_status(AdvisorSettings(backend="claude"), snapshot, supports={"claude": _support()})

    assert status.candidate is False
    assert status.reason is not None and "not installed" in status.reason


@pytest.mark.parametrize(("window", "phrase"), [
    ("Weekly Limit Remaining", "of the week left"),
    ("Weekly Limit", "of the week left"),
    ("7d", "of the week left"),
    ("Daily", "of the day left"),
    ("Monthly allowance", "of the month left"),
    ("Five Hour Limit Remaining", "of the five hours left"),
    ("5h", "of the five hours left"),
    ("session", "of the session window left"),
    (None, "left"),
])
def test_a_window_is_named_in_words_whatever_the_cli_calls_it(window: str | None, phrase: str) -> None:
    """agy renamed its windows in an update, and setup printed "10 % of the Weekly Limit Remaining window left"."""
    assert advisor._window_phrase(window) == phrase


@pytest.mark.parametrize(("plan", "free"), [
    ("free", True), ("Free (Antigravity)", True), ("Google AI Free", True), ("Pro", False), ("Google AI Pro", False),
    ("Freedom", False), (None, False),
])
def test_a_free_plan_is_recognized_wherever_the_word_stands(plan: str | None, free: bool) -> None:
    assert first_start._is_free_plan(plan) is free
