"""ADR 0011 §4-§5 and ADR 0012 §7: the eligibility rules, their order, and the user policy that can only narrow them.

``eligibility.evaluate`` is a pure function over facts, so these tests need no database and no CLI.
"""

from __future__ import annotations

import pytest

from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    Discovery,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    WriteMode,
    canonical_line,
)
from agi_maestro.eligibility import (
    PolicyError,
    UserPolicy,
    evaluate,
    hard_policy_allows,
    is_advisor_escalation,
)


def _discovery(backend: str, *, installed: bool = True, logged_in: bool | None = None,
               plan: str | None = None) -> Discovery:
    return Discovery(backend=backend, installed=installed, logged_in=logged_in, plan=plan)


def _model(ref: str, family: str) -> ModelInfo:
    _, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=canonical_line(slug))


def _row(rows: list[EligibilityRow], ref: str) -> EligibilityRow:
    return next(row for row in rows if row.ref == ref)


# --- rule 1: the backend is not installed ---------------------------------------------------------------------------

def test_a_backend_that_is_not_installed_gets_one_row_and_no_model_rows() -> None:
    rows = evaluate([_discovery("codex", installed=False)], [_model("codex:gpt-6-luna", "gpt")])
    assert rows == [EligibilityRow(ref="codex:*", state=Eligibility.EXCLUDED,
                                   reason=EligibilityReason.NOT_INSTALLED, detail="CLI not found")]


def test_a_model_without_a_discovery_is_ignored() -> None:
    assert evaluate([], [_model("agy:gemini-4-neon-high", "gemini")]) == []


# --- rule 2: the hard policy ----------------------------------------------------------------------------------------

def test_the_hard_policy_denies_a_family_the_backend_may_not_run() -> None:
    rows = evaluate([_discovery("agy")], [_model("agy:deepseek-v4-high", "deepseek")])
    assert _row(rows, "agy:deepseek-v4-high").state is Eligibility.EXCLUDED
    assert _row(rows, "agy:deepseek-v4-high").reason is EligibilityReason.HARD_POLICY


def test_an_unknown_family_is_denied_by_the_hard_policy() -> None:
    rows = evaluate([_discovery("agy")], [_model("agy:mystery-1", UNKNOWN_FAMILY)])
    assert _row(rows, "agy:mystery-1").reason is EligibilityReason.HARD_POLICY


def test_ollama_may_run_any_known_family() -> None:
    rows = evaluate([_discovery("ollama")], [_model("ollama:qwen3-6-35b", "qwen")])
    assert _row(rows, "ollama:qwen3-6-35b").state is Eligibility.ACTIVE
    assert hard_policy_allows("ollama", "qwen") is True
    assert hard_policy_allows("ollama", UNKNOWN_FAMILY) is False  # "any known family" excludes unknown
    assert hard_policy_allows("nobody", "gemini") is False  # a backend missing from the table runs nothing


# --- rule 3: user policy --------------------------------------------------------------------------------------------

def test_a_never_worker_backend_beats_a_free_plan() -> None:
    rows = evaluate([_discovery("claude", plan="free")], [_model("claude:claude-opus-5-5", "claude")],
                    policy=UserPolicy(never_worker=frozenset({"claude"})))
    assert _row(rows, "claude:claude-opus-5-5").reason is EligibilityReason.ADVISOR_ONLY


def test_user_policy_denies_a_family_or_a_model() -> None:
    models = [_model("vibe:glm-5-3", "glm"), _model("vibe:deepseek-v4", "deepseek")]
    by_family = evaluate([_discovery("vibe")], models,
                         policy=UserPolicy(deny_families={"vibe": frozenset({"glm"})}))
    assert _row(by_family, "vibe:glm-5-3").reason is EligibilityReason.USER_POLICY
    assert _row(by_family, "vibe:deepseek-v4").state is Eligibility.ACTIVE
    by_model = evaluate([_discovery("vibe")], models,
                        policy=UserPolicy(deny_models=frozenset({"vibe:glm-5-3"})))
    assert _row(by_model, "vibe:glm-5-3").reason is EligibilityReason.USER_POLICY
    assert _row(by_model, "vibe:deepseek-v4").state is Eligibility.ACTIVE


def test_the_hard_policy_is_checked_before_the_user_policy() -> None:
    rows = evaluate([_discovery("agy")], [_model("agy:deepseek-v4-high", "deepseek")],
                    policy=UserPolicy(never_worker=frozenset({"agy"})))
    assert _row(rows, "agy:deepseek-v4-high").reason is EligibilityReason.HARD_POLICY


# --- rule 4: the CLI says it is logged out --------------------------------------------------------------------------

def test_a_logged_out_cli_is_excluded_before_the_plan_is_considered() -> None:
    rows = evaluate([_discovery("codex", logged_in=False, plan="free")], [_model("codex:gpt-6-luna", "gpt")])
    assert _row(rows, "codex:gpt-6-luna").reason is EligibilityReason.NOT_LOGGED_IN


# --- rule 5: a subscription on a free plan --------------------------------------------------------------------------

def test_a_free_plan_is_a_reserve_even_when_the_model_is_unmeasured() -> None:
    rows = evaluate([_discovery("codex", plan="free")], [_model("codex:gpt-6-luna", "gpt")])
    row = _row(rows, "codex:gpt-6-luna")
    assert row.state is Eligibility.RESERVE
    assert row.reason is EligibilityReason.QUOTA_TOO_SMALL


def test_the_free_plan_policy_can_exclude_or_allow() -> None:
    models = [_model("codex:gpt-6-luna", "gpt")]
    excluded = evaluate([_discovery("codex", plan="free")], models, policy=UserPolicy(free_plan="exclude"))
    assert _row(excluded, "codex:gpt-6-luna").state is Eligibility.EXCLUDED
    assert _row(excluded, "codex:gpt-6-luna").reason is EligibilityReason.QUOTA_TOO_SMALL
    allowed = evaluate([_discovery("codex", plan="free")], models, policy=UserPolicy(free_plan="allow"))
    assert _row(allowed, "codex:gpt-6-luna").state is Eligibility.ACTIVE
    assert _row(allowed, "codex:gpt-6-luna").reason is None


# --- rule 7: no exam (ADR 0024 §4) -----------------------------------------------------------------------------------

def test_a_model_with_no_measurement_at_all_is_active() -> None:
    """No probe and no gate run decide a row any more: the first real work is the model's trial (ADR 0024 §4)."""
    models = [_model("agy:gemini-4-neon-high", "gemini")]
    rows = evaluate([_discovery("agy")], models)
    row = _row(rows, "agy:gemini-4-neon-high")
    assert row.state is Eligibility.ACTIVE and row.reason is None and row.detail == ""


def test_rows_are_sorted_by_backend_and_ref() -> None:
    rows = evaluate([_discovery("vibe"), _discovery("agy")],
                    [_model("vibe:glm-5-3", "glm"), _model("agy:gemini-4-neon-high", "gemini")])
    assert [row.ref for row in rows] == ["agy:gemini-4-neon-high", "vibe:glm-5-3"]


# --- the [policy] table ---------------------------------------------------------------------------------------------

def test_user_policy_reads_and_normalizes_the_policy_table() -> None:
    policy = UserPolicy.from_config({"policy": {
        "never_worker": ["Claude"],
        "free_plan": "EXCLUDE",
        "deny_families": {"Vibe": ["GLM"]},
        "deny_models": ["vibe:glm-5-3"],
    }})
    assert policy.never_worker == frozenset({"claude"})
    assert policy.free_plan == "exclude"
    assert policy.deny_families == {"vibe": frozenset({"glm"})}
    assert policy.deny_models == frozenset({"vibe:glm-5-3"})
    assert UserPolicy.from_config(None) == UserPolicy()
    assert UserPolicy.from_config({}) == UserPolicy()


@pytest.mark.parametrize(("config", "message"), [
    ({"policy": {"unknown_key": True}}, r"Unknown \[policy\] keys"),
    ({"policy": {"free_plan": "sometimes"}}, "free_plan"),
    ({"policy": {"never_worker": "claude"}}, "must be a list"),
    ({"policy": {"deny_models": [1]}}, "non-empty strings"),
    ({"policy": {"deny_families": ["vibe"]}}, "must be a table"),
    ({"policy": "claude"}, "must be a table"),
])
def test_a_malformed_policy_table_is_an_error(config: dict[str, object], message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        UserPolicy.from_config(config)

def test_an_installed_backend_without_models_gets_an_excluded_row() -> None:
    row = _row(evaluate([_discovery("claude")], []), "claude:*")
    assert (row.state, row.reason) == (Eligibility.EXCLUDED, EligibilityReason.UNMEASURED)


def test_a_backend_without_models_follows_the_rule_order() -> None:
    logged_out = _row(evaluate([_discovery("agy", logged_in=False)], []), "agy:*")
    assert (logged_out.state, logged_out.reason) == (Eligibility.EXCLUDED, EligibilityReason.NOT_LOGGED_IN)
    advisor = _row(evaluate([_discovery("claude", logged_in=False)], [],
                            policy=UserPolicy(never_worker=frozenset({"claude"}))), "claude:*")
    assert (advisor.state, advisor.reason) == (Eligibility.EXCLUDED, EligibilityReason.ADVISOR_ONLY)
    unknown = _row(evaluate([_discovery("nobody")], [], policy=UserPolicy(never_worker=frozenset({"nobody"}))),
                   "nobody:*")
    assert (unknown.state, unknown.reason) == (Eligibility.EXCLUDED, EligibilityReason.HARD_POLICY)


def test_a_backend_with_models_gets_no_backend_row_and_a_missing_one_gets_one_row() -> None:
    with_models = evaluate([_discovery("agy")], [_model("agy:gemini-4-neon-high", "gemini")])
    assert [r.ref for r in with_models] == ["agy:gemini-4-neon-high"]
    assert [r.ref for r in evaluate([_discovery("codex", installed=False)], [])] == ["codex:*"]


# --- rule 3: the advisor's backend, a spillover worker (ADR 0023 §1) and the escalation (ADR 0012 §7) --------------

def test_the_advisor_backend_is_a_regular_candidate_and_never_escalation_only() -> None:
    """ADR 0023 §1: a spillover backend is evaluated like every other model, so the gate decides its row."""
    policy = UserPolicy(never_worker=frozenset({"claude"}))
    before_gate = evaluate(
        [_discovery("claude")],
        [_model("claude:opus", "claude")],
        policy=policy,
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    assert _row(before_gate, "claude:opus").state is Eligibility.ACTIVE

    after_gate = evaluate(
        [_discovery("claude")],
        [_model("claude:opus", "claude")],
        policy=policy,
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    row = _row(after_gate, "claude:opus")
    assert (row.state, row.reason, row.detail) == (Eligibility.ACTIVE, None, "")


def test_without_the_spillover_setting_the_advisor_backend_stays_escalation_only() -> None:
    """The escalation row is the policy's answer: ``spillover_backends`` empty keeps ADR 0012 §7 exactly."""
    rows = evaluate(
        [_discovery("claude")],
        [_model("claude:opus", "claude")],
        policy=UserPolicy(never_worker=frozenset({"claude"}), spillover_backends=frozenset()),
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    row = _row(rows, "claude:opus")
    assert (row.state, row.reason) == (Eligibility.ESCALATION, EligibilityReason.ADVISOR_ESCALATION)
    assert "escalation" in row.detail


def test_a_spilled_over_backend_outside_the_setting_is_advisor_only() -> None:
    """A backend the policy does not name in ``spillover_backends`` is never a regular candidate."""
    rows = evaluate(
        [_discovery("claude"), _discovery("codex")],
        [_model("claude:opus", "claude"), _model("codex:gpt-6-luna", "gpt")],
        policy=UserPolicy(never_worker=frozenset({"claude", "codex"}), spillover_backends=frozenset()),
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS, "codex": WriteMode.FILE_TOOLS},
    )
    assert _row(rows, "claude:opus").state is Eligibility.ESCALATION
    assert _row(rows, "codex:gpt-6-luna").reason is EligibilityReason.ADVISOR_ONLY


def test_without_the_advisor_table_a_never_worker_stays_advisor_only() -> None:
    rows = evaluate(
        [_discovery("claude")],
        [_model("claude:opus", "claude")],
        policy=UserPolicy(never_worker=frozenset({"claude"})),
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    assert _row(rows, "claude:opus").reason is EligibilityReason.ADVISOR_ONLY


def test_a_backend_that_cannot_write_is_never_an_escalation_candidate() -> None:
    for write_modes in ({"claude": WriteMode.NONE}, {}):
        rows = evaluate(
            [_discovery("claude")],
            [_model("claude:opus", "claude")],
            policy=UserPolicy(never_worker=frozenset({"claude"})),
            advisor_backend="claude",
            write_modes=write_modes,
        )
        assert _row(rows, "claude:opus").reason is EligibilityReason.ADVISOR_ONLY


def test_only_the_advisor_backend_is_an_escalation_candidate() -> None:
    """With the escalation setting off, only the advisor's own backend is an escalation candidate."""
    rows = evaluate(
        [_discovery("claude"), _discovery("codex")],
        [_model("claude:opus", "claude"), _model("codex:gpt-6-luna", "gpt")],
        policy=UserPolicy(never_worker=frozenset({"claude", "codex"}), spillover_backends=frozenset()),
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS, "codex": WriteMode.FILE_TOOLS},
    )
    assert _row(rows, "claude:opus").state is Eligibility.ESCALATION
    assert _row(rows, "codex:gpt-6-luna").reason is EligibilityReason.ADVISOR_ONLY


def test_the_advisor_backend_is_a_regular_candidate_when_the_policy_lets_it_work() -> None:
    """Escalation needs the user policy to keep the backend out of regular work; otherwise it is evaluated normally."""
    rows = evaluate(
        [_discovery("claude")],
        [_model("claude:opus", "claude")],
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    assert _row(rows, "claude:opus").state is Eligibility.ACTIVE


def test_the_hard_policy_still_wins_over_the_escalation() -> None:
    rows = evaluate(
        [_discovery("claude")],
        [_model("claude:opus", "gpt")],
        policy=UserPolicy(never_worker=frozenset({"claude"})),
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    assert _row(rows, "claude:opus").reason is EligibilityReason.HARD_POLICY


def test_a_denied_family_or_model_is_never_an_escalation_candidate() -> None:
    """The user's denial wins over the escalation (ADR 0012 §7): a model the user excluded is never a candidate."""
    models = [_model("claude:opus", "claude"), _model("claude:sonnet", "claude")]
    by_family = evaluate(
        [_discovery("claude")],
        models,
        policy=UserPolicy(never_worker=frozenset({"claude"}), deny_families={"claude": frozenset({"claude"})}),
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    denied_family = _row(by_family, "claude:opus")
    assert (denied_family.state, denied_family.reason) == (Eligibility.EXCLUDED, EligibilityReason.USER_POLICY)
    assert "denied" in denied_family.detail
    by_model = evaluate(
        [_discovery("claude")],
        models,
        policy=UserPolicy(never_worker=frozenset({"claude"}), deny_models=frozenset({"claude:opus"})),
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    denied_model = _row(by_model, "claude:opus")
    assert (denied_model.state, denied_model.reason) == (Eligibility.EXCLUDED, EligibilityReason.USER_POLICY)
    assert "denied" in denied_model.detail
    # The model the user did not deny is a regular candidate, measured or not (ADR 0024 §4).
    assert _row(by_model, "claude:sonnet").state is Eligibility.ACTIVE


def test_a_logged_out_advisor_backend_is_never_an_escalation_candidate() -> None:
    """A CLI that reports no login cannot write, so its models are not escalation candidates (ADR 0012 §7)."""
    rows = evaluate(
        [_discovery("claude", logged_in=False)],
        [_model("claude:opus", "claude")],
        policy=UserPolicy(never_worker=frozenset({"claude"})),
        advisor_backend="claude",
        write_modes={"claude": WriteMode.FILE_TOOLS},
    )
    row = _row(rows, "claude:opus")
    assert (row.state, row.reason) == (Eligibility.EXCLUDED, EligibilityReason.NOT_LOGGED_IN)


def test_is_advisor_escalation_needs_all_three_facts() -> None:
    assert is_advisor_escalation("claude", "claude", {"claude": WriteMode.FILE_TOOLS}) is True
    assert is_advisor_escalation("claude", None, {"claude": WriteMode.FILE_TOOLS}) is False
    assert is_advisor_escalation("claude", "codex", {"claude": WriteMode.FILE_TOOLS}) is False
    assert is_advisor_escalation("claude", "claude", {"claude": WriteMode.NONE}) is False
    assert is_advisor_escalation("claude", "claude", {}) is False
    assert is_advisor_escalation("claude", "claude", {"claude": "not-a-mode"}) is False


def test_an_escalation_row_needs_a_reason() -> None:
    with pytest.raises(ValueError, match="needs a reason"):
        EligibilityRow(ref="claude:opus", state=Eligibility.ESCALATION)


def test_backend_rows_and_model_rows_are_sorted_together() -> None:
    rows = evaluate([_discovery("codex", installed=False), _discovery("agy"), _discovery("vibe")],
                    [_model("vibe:glm-5-3", "glm")])
    assert [r.ref for r in rows] == ["agy:*", "codex:*", "vibe:glm-5-3"]

# --- rule 6: a pool measured too small to be a worker (ADR 0023 §3) -------------------------------------------------
#
# The owner's decision of 2026-12-21: a pool is too small when its capacity is far below the LARGEST pool of the SAME
# backend, measured on the longest window the pool reports (never the five-hour one, which is a rate limit). The
# absolute floor stays, off by default.

CLAUDE_POOL = "Claude and GPT models"
GEMINI_POOL = "Gemini Models"


def _window(pool: str, calls_per_window: float | None, *, window: str = "weekly") -> Any:
    """One ``(pool, window)`` estimate, built the way ``quota_capacity`` builds it from its samples."""
    from agi_maestro import quota_capacity

    return quota_capacity.WindowEstimate(
        pool=pool,
        window=window,
        calls=12,
        pairs=3,
        percent_per_call=None if calls_per_window is None else 100.0 / calls_per_window,
        calls_per_window=calls_per_window,
        reason="" if calls_per_window is not None else "fewer than five calls between the samples",
    )


def _capacity(calls: dict[str, float | None], *, window: str = "weekly") -> dict:
    """Each named pool's measured capacity, keyed as ``discovery.pool_capacity`` hands it to ``evaluate``."""
    from agi_maestro import quota_capacity

    return {
        pool: quota_capacity.PoolEstimate(pool=pool, windows=(_window(pool, calls_per_window, window=window),))
        for pool, calls_per_window in calls.items()
    }


def _pooled_model(ref: str, family: str, pool: str) -> ModelInfo:
    _, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=canonical_line(slug), quota_pool=pool)


def _agy_rows(calls: dict[str, float | None], *, policy: UserPolicy | None = None,
              window: str = "weekly") -> list[EligibilityRow]:
    """The two agy pools the owner measured, one model each. No exam decides a row: the pool's size does."""
    models = [
        _pooled_model("agy:claude-opus-5-5", "claude", CLAUDE_POOL),
        _pooled_model("agy:gemini-4-neon-high", "gemini", GEMINI_POOL),
    ]
    return evaluate([_discovery("agy")], models, capacity=_capacity(calls, window=window), policy=policy)


def test_two_pools_of_similar_size_exclude_nobody() -> None:
    """A pool of 40 next to one of 50 is a real pool."""
    rows = _agy_rows({CLAUDE_POOL: 50.0, GEMINI_POOL: 40.0})
    assert _row(rows, "agy:claude-opus-5-5").state is Eligibility.ACTIVE
    assert _row(rows, "agy:gemini-4-neon-high").state is Eligibility.ACTIVE


def test_a_pool_far_below_the_largest_of_its_backend_is_excluded() -> None:
    """≈8 calls a week against a sibling at 50 is far below half of it: the pool is too small to be a worker."""
    rows = _agy_rows({CLAUDE_POOL: 50.0, GEMINI_POOL: 8.0})
    row = _row(rows, "agy:gemini-4-neon-high")
    assert (row.state, row.reason) == (Eligibility.EXCLUDED, EligibilityReason.QUOTA_TOO_SMALL)
    assert row.detail == "about 8 calls per weekly window, 50% of agy's largest pool (50) is 25"
    assert _row(rows, "agy:claude-opus-5-5").state is Eligibility.ACTIVE


@pytest.mark.parametrize(("calls", "state"), [(25.0, Eligibility.ACTIVE), (24.0, Eligibility.EXCLUDED)])
def test_the_floor_is_the_share_of_the_largest_pool(calls: float, state: Eligibility) -> None:
    """50% of 50 is 25: a pool at the floor stays, one below it goes."""
    rows = _agy_rows({CLAUDE_POOL: 50.0, GEMINI_POOL: calls})
    assert _row(rows, "agy:gemini-4-neon-high").state is state


def test_every_model_of_a_small_pool_is_excluded() -> None:
    """The rule is the pool's, not the model's: both Gemini models of the 8-call pool go."""
    models = [
        _pooled_model("agy:claude-opus-5-5", "claude", CLAUDE_POOL),
        _pooled_model("agy:gemini-4-neon-high", "gemini", GEMINI_POOL),
        _pooled_model("agy:gemini-4-neon-low", "gemini", GEMINI_POOL),
    ]
    rows = evaluate([_discovery("agy")], models, capacity=_capacity({CLAUDE_POOL: 50.0, GEMINI_POOL: 8.0}))
    excluded = {row.ref for row in rows if row.state is Eligibility.EXCLUDED}
    assert excluded == {"agy:gemini-4-neon-high", "agy:gemini-4-neon-low"}


def test_a_backend_with_one_pool_is_never_excluded_by_the_relative_rule() -> None:
    """A single pool has nothing to compare with: a small backend is a small backend, not a pool to drop."""
    rows = evaluate([_discovery("agy")], [_pooled_model("agy:claude-opus-5-5", "claude", CLAUDE_POOL)],
                    capacity=_capacity({CLAUDE_POOL: 3.0}))
    assert _row(rows, "agy:claude-opus-5-5").state is Eligibility.ACTIVE


def test_an_unknown_capacity_excludes_nothing() -> None:
    unknown_pool = _agy_rows({CLAUDE_POOL: None, GEMINI_POOL: 50.0})
    assert _row(unknown_pool, "agy:claude-opus-5-5").state is Eligibility.ACTIVE
    # The pool itself is measured, but the only pool it could be compared with is not.
    unknown_sibling = _agy_rows({CLAUDE_POOL: 2.0, GEMINI_POOL: None})
    assert _row(unknown_sibling, "agy:claude-opus-5-5").state is Eligibility.ACTIVE
    # A model that names no pool is not judged at all.
    no_pool = evaluate([_discovery("agy")], [_model("agy:claude-opus-5-5", "claude")],
                       capacity=_capacity({CLAUDE_POOL: 1.0}))
    assert _row(no_pool, "agy:claude-opus-5-5").state is Eligibility.ACTIVE


def test_the_five_hour_window_is_never_the_capacity() -> None:
    """A pool that only reports a five-hour window has no capacity: a rate limit is not a week's worth of calls."""
    rows = _agy_rows({CLAUDE_POOL: 2.0, GEMINI_POOL: 50.0}, window="5h")
    assert _row(rows, "agy:claude-opus-5-5").state is Eligibility.ACTIVE


def test_the_relative_rule_compares_only_the_pools_of_the_same_backend() -> None:
    """agy's small pool is not measured against codex's big one: the largest pool is the backend's own."""
    models = [
        _pooled_model("agy:claude-opus-5-5", "claude", CLAUDE_POOL),
        _pooled_model("codex:gpt-6-luna", "gpt", "Codex"),
    ]
    rows = evaluate([_discovery("agy"), _discovery("codex")], models,
                    capacity=_capacity({CLAUDE_POOL: 5.0, "Codex": 400.0}))
    assert _row(rows, "agy:claude-opus-5-5").state is Eligibility.ACTIVE


def test_zero_turns_the_relative_rule_off() -> None:
    rows = _agy_rows({CLAUDE_POOL: 50.0, GEMINI_POOL: 8.0}, policy=UserPolicy(min_relative_capacity=0))
    assert _row(rows, "agy:gemini-4-neon-high").state is Eligibility.ACTIVE


def test_the_absolute_rule_is_off_by_default_and_still_works_when_set() -> None:
    """``min_calls_per_window`` still applies on the weekly window; its default of 0 leaves the relative rule alone."""
    by_default = _agy_rows({CLAUDE_POOL: 20.0, GEMINI_POOL: 20.0})
    assert _row(by_default, "agy:gemini-4-neon-high").state is Eligibility.ACTIVE
    set_floor = _agy_rows({CLAUDE_POOL: 20.0, GEMINI_POOL: 20.0},
                          policy=UserPolicy(min_calls_per_window=100))
    row = _row(set_floor, "agy:gemini-4-neon-high")
    assert (row.state, row.reason) == (Eligibility.EXCLUDED, EligibilityReason.QUOTA_TOO_SMALL)
    assert row.detail == "about 20 calls per weekly window (threshold 100)"


def test_a_pool_at_or_above_the_absolute_floor_is_not_excluded() -> None:
    rows = _agy_rows({CLAUDE_POOL: 100.0, GEMINI_POOL: 100.0},
                     policy=UserPolicy(min_calls_per_window=100))
    assert _row(rows, "agy:claude-opus-5-5").state is Eligibility.ACTIVE


def test_the_small_pool_rule_comes_after_the_free_plan_rule() -> None:
    """A free plan is a RESERVE, which is a different answer than the pool's size (rule 5 before rule 6)."""
    rows = evaluate(
        [_discovery("codex", plan="free")],
        [_pooled_model("codex:gpt-6-luna", "gpt", "Codex")],
        capacity=_capacity({"Codex": 20.0}, window="5h"),
    )
    assert _row(rows, "codex:gpt-6-luna").state is Eligibility.RESERVE


def test_the_policy_reads_the_spillover_list_and_both_small_pool_keys() -> None:
    default = UserPolicy.from_config({})
    assert default.spillover_backends == frozenset({"claude"})
    assert default.min_calls_per_window == 0
    assert default.min_relative_capacity == pytest.approx(0.5)
    configured = UserPolicy.from_config(
        {"policy": {"spillover_backends": ["Claude"], "min_calls_per_window": 40,
                    "min_relative_capacity": 0.0}}
    )
    assert configured.spillover_backends == frozenset({"claude"})
    assert configured.min_calls_per_window == 40
    assert configured.min_relative_capacity == 0.0


def test_the_policy_defaults_are_the_capacity_modules_defaults() -> None:
    from agi_maestro import eligibility, quota_capacity

    assert eligibility.DEFAULT_MIN_CALLS_PER_WINDOW == quota_capacity.DEFAULT_MIN_CALLS_PER_WINDOW == 0
    assert eligibility.DEFAULT_MIN_RELATIVE_CAPACITY == quota_capacity.DEFAULT_MIN_RELATIVE_CAPACITY == 0.5


@pytest.mark.parametrize(
    ("policy", "message"),
    [
        ({"spillover_backends": "claude"}, "must be a list"),
        ({"min_calls_per_window": "100"}, "whole number"),
        ({"min_calls_per_window": -1}, "must not be negative"),
        ({"min_calls_per_window": 1.5}, "whole number"),
        ({"min_relative_capacity": "0.2"}, "between 0 and 1"),
        ({"min_relative_capacity": -0.1}, "between 0 and 1"),
        ({"min_relative_capacity": 1.5}, "between 0 and 1"),
        ({"min_relative_capacity": True}, "between 0 and 1"),
    ],
)
def test_a_malformed_spillover_policy_is_an_error(policy: dict, message: str) -> None:
    with pytest.raises(PolicyError, match=message):
        UserPolicy.from_config({"policy": policy})
