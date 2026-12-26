"""ADR 0017 §3: the pure statistics of one measurement.

Every test here is pure arithmetic: no database, no clock, no file. The samples are chosen so that the MAD of each
side is small enough that the noise rule does not fire, except in the tests that exercise it.
"""

from __future__ import annotations

import pytest

from agi_maestro.benchmarks import stats

# Seven samples with a median of 100 and a MAD of 0.5: a quiet side.
QUIET = [100.0, 101.0, 99.0, 100.5, 99.5, 100.2, 99.8]


def _scaled(values: list[float], factor: float) -> list[float]:
    """The same shape as ``values``, scaled: the MAD stays proportional, so the noise rule does not fire."""
    return [value * factor for value in values]


# --- the primitives --------------------------------------------------------------------------------------------------

def test_median_and_mad_of_an_odd_and_an_even_count() -> None:
    assert stats.median([3.0, 1.0, 2.0]) == 2.0
    assert stats.median([4.0, 1.0, 3.0, 2.0]) == 2.5
    assert stats.mad([1.0, 2.0, 3.0, 4.0, 5.0]) == 1.0
    with pytest.raises(ValueError):
        stats.median([])


def test_the_percentile_is_nearest_rank() -> None:
    values = [float(number) for number in range(1, 21)]
    assert stats.percentile(values, "p95") == 19.0
    assert stats.percentile(values, "p99") == 20.0
    assert stats.percentile([5.0], "p95") == 5.0
    with pytest.raises(ValueError):
        stats.percentile(values, "median")


def test_pair_order_is_deterministic_for_a_seed() -> None:
    assert stats.pair_order(7) == stats.pair_order(7)
    assert stats.pair_order(1) != stats.pair_order(2)
    order = stats.pair_order(42)
    assert len(order) == stats.PAIRS == 7
    assert all(pair in (("base", "head"), ("head", "base")) for pair in order)
    assert stats.pair_order(3, pairs=2) == stats.pair_order(3)[:2]
    assert len(stats.pair_order(3, pairs=2)) == 2


# --- rule 1: a non-positive value ------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [0.0, -1.0])
def test_a_non_positive_sample_is_unmeasured(bad: float) -> None:
    result = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=[*QUIET[:-1], bad])

    assert result["status"] == stats.UNMEASURED
    assert result["reason"] == stats.NON_POSITIVE
    assert result["severity"] is None


def test_a_non_positive_raw_sample_is_unmeasured() -> None:
    result = stats.evaluate(
        unit="ms",
        head_samples=QUIET,
        head_raw=[*[1.0] * 19, 0.0],
        budget={"stat": "p95", "value": 10.0, "unit": "ms"},
    )

    assert result["status"] == stats.UNMEASURED
    assert result["reason"] == stats.NON_POSITIVE


# --- rule 2: a noisy host --------------------------------------------------------------------------------------------

def test_a_noisy_host_is_unmeasured() -> None:
    noisy = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0]

    result = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=noisy)

    assert result["status"] == stats.UNMEASURED
    assert result["reason"] == stats.HOST_NOISY


def test_a_noisy_base_is_unmeasured_too() -> None:
    noisy = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0]

    result = stats.evaluate(unit="ms", base_samples=noisy, head_samples=QUIET)

    assert result["status"] == stats.UNMEASURED
    assert result["reason"] == stats.HOST_NOISY


# --- rule 3: a regression --------------------------------------------------------------------------------------------

def test_a_clear_regression_is_flagged_high() -> None:
    result = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 2.0))

    assert result["status"] == stats.REGRESSION
    assert result["severity"] == stats.HIGH
    assert result["base_median"] == pytest.approx(100.0)
    assert result["head_median"] == pytest.approx(200.0)
    assert result["ratio_median"] == pytest.approx(2.0, rel=1e-3)
    assert result["ratio_mad"] is not None
    assert result["scope_note"] is None
    assert "paired median ratio" in str(result["reason"])


def test_ten_identical_runs_flag_nothing() -> None:
    for _ in range(10):
        result = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=list(QUIET))

        assert result["status"] == stats.OK
        assert result["severity"] is None
        assert result["reason"] is None
        assert result["ratio_median"] == pytest.approx(1.0)


def test_a_small_regression_is_medium() -> None:
    result = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 1.2))

    assert result["status"] == stats.REGRESSION
    assert result["severity"] == stats.MEDIUM


def test_a_higher_metric_is_judged_the_right_way() -> None:
    slower = stats.evaluate(
        unit="ops/s", direction="higher", base_samples=QUIET, head_samples=_scaled(QUIET, 0.5)
    )
    faster = stats.evaluate(
        unit="ops/s", direction="higher", base_samples=QUIET, head_samples=_scaled(QUIET, 2.0)
    )

    assert slower["status"] == stats.REGRESSION
    assert slower["ratio_median"] == pytest.approx(2.0, rel=1e-3)
    assert faster["status"] == stats.OK
    assert faster["ratio_median"] == pytest.approx(0.5, rel=1e-3)


def test_the_one_millisecond_floor_is_expressed_in_the_declared_unit() -> None:
    # A 20 % rise of 1 ms is 0.2 ms: above the ratio threshold, below the 1 ms floor.
    below = stats.evaluate(unit="ms", base_samples=[1.0] * 7, head_samples=[1.2] * 7)
    above = stats.evaluate(unit="s", base_samples=[1.0] * 7, head_samples=[1.2] * 7)
    counted = stats.evaluate(unit="count", base_samples=[1.0] * 7, head_samples=[2.0] * 7)

    assert below["status"] == stats.OK
    assert above["status"] == stats.REGRESSION
    assert counted["status"] == stats.REGRESSION


def test_a_base_and_a_head_of_different_lengths_are_unmeasured() -> None:
    result = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=QUIET[:5])

    assert result["status"] == stats.UNMEASURED
    assert "same number" in str(result["reason"])


# --- rule 4: a budget ------------------------------------------------------------------------------------------------

def test_a_budget_violation_on_the_median_is_high() -> None:
    result = stats.evaluate(
        unit="ms", head_samples=QUIET, budget={"value": 50.0, "unit": "ms"}
    )

    assert result["status"] == stats.BUDGET_VIOLATION
    assert result["severity"] == stats.HIGH
    assert result["scope_note"] == stats.NO_BASE_NOTE
    assert result["head_stat"] == pytest.approx(100.0)
    assert "above the budget" in str(result["reason"])


def test_a_budget_met_is_ok() -> None:
    result = stats.evaluate(
        unit="ms", head_samples=QUIET, budget={"value": 500.0, "unit": "ms"}
    )

    assert result["status"] == stats.OK
    assert result["scope_note"] == stats.NO_BASE_NOTE


def test_a_budget_in_another_time_unit_is_converted() -> None:
    result = stats.evaluate(
        unit="ms", head_samples=QUIET, budget={"value": 0.05, "unit": "s"}
    )

    assert result["status"] == stats.BUDGET_VIOLATION
    assert result["head_stat"] == pytest.approx(100.0)


def test_a_higher_metric_below_its_budget_violates_it() -> None:
    result = stats.evaluate(
        unit="ops/s", direction="higher", head_samples=QUIET, budget={"value": 500.0, "unit": "ops/s"}
    )

    assert result["status"] == stats.BUDGET_VIOLATION
    assert "below the budget" in str(result["reason"])


def test_a_p95_budget_needs_twenty_raw_samples() -> None:
    raw = [100.0] * 20

    result = stats.evaluate(
        unit="ms",
        head_samples=QUIET,
        head_raw=raw,
        budget={"stat": "p95", "value": 50.0, "unit": "ms"},
    )
    refused = stats.evaluate(
        unit="ms",
        head_samples=QUIET,
        head_raw=raw[:19],
        budget={"stat": "p95", "value": 50.0, "unit": "ms"},
    )

    assert result["status"] == stats.BUDGET_VIOLATION
    assert result["head_stat"] == pytest.approx(100.0)
    assert refused["status"] == stats.UNMEASURED
    assert refused["reason"] == "p95 needs at least 20 samples"


def test_a_p99_budget_reads_the_tail() -> None:
    raw = [10.0] * 19 + [1000.0]

    result = stats.evaluate(
        unit="ms",
        head_samples=QUIET,
        head_raw=raw,
        budget={"stat": "p99", "value": 50.0, "unit": "ms"},
    )

    assert result["status"] == stats.BUDGET_VIOLATION
    assert result["head_stat"] == pytest.approx(1000.0)


def test_a_regression_is_reported_before_a_p95_budget_without_samples() -> None:
    result = stats.evaluate(
        unit="ms",
        base_samples=QUIET,
        head_samples=_scaled(QUIET, 2.0),
        head_raw=[100.0] * 19,
        budget={"stat": "p95", "value": 50.0, "unit": "ms"},
    )

    assert result["status"] == stats.REGRESSION
    assert result["severity"] == stats.HIGH
    assert "paired median ratio" in str(result["reason"])
    assert result["scope_note"] == "budget not evaluated: p95 needs at least 20 samples"
    assert result["head_stat"] == pytest.approx(200.0)


def test_a_p95_budget_without_samples_and_without_a_regression_is_unmeasured() -> None:
    result = stats.evaluate(
        unit="ms",
        base_samples=QUIET,
        head_samples=QUIET,
        head_raw=[100.0] * 19,
        budget={"stat": "p95", "value": 50.0, "unit": "ms"},
    )

    assert result["status"] == stats.UNMEASURED
    assert result["reason"] == "p95 needs at least 20 samples"
    assert result["scope_note"] is None


def test_a_budget_unit_that_cannot_be_converted_is_unmeasured() -> None:
    result = stats.evaluate(unit="ms", head_samples=QUIET, budget={"value": 1.0, "unit": "B"})

    assert result["status"] == stats.UNMEASURED
    assert "'B' cannot be converted to 'ms'" in str(result["reason"])


def test_a_regression_survives_a_budget_that_cannot_be_converted() -> None:
    result = stats.evaluate(
        unit="ms",
        base_samples=QUIET,
        head_samples=_scaled(QUIET, 2.0),
        budget={"value": 1.0, "unit": "B"},
    )

    assert result["status"] == stats.REGRESSION
    assert result["scope_note"] == (
        "budget not evaluated: the budget's unit 'B' cannot be converted to 'ms'"
    )


def test_an_unknown_budget_unit_is_refused() -> None:
    with pytest.raises(ValueError):
        stats.budget_document({"value": 1.0, "unit": "furlongs"})
    with pytest.raises(ValueError):
        stats.evaluate(unit="ms", head_samples=QUIET, budget={"value": 1.0, "unit": "furlongs"})


def test_a_regression_and_a_budget_violation_are_both_reported() -> None:
    result = stats.evaluate(
        unit="ms",
        base_samples=QUIET,
        head_samples=_scaled(QUIET, 2.0),
        budget={"value": 150.0, "unit": "ms"},
    )

    assert result["status"] == stats.REGRESSION_AND_BUDGET_VIOLATION
    assert result["severity"] == stats.HIGH
    assert "paired median ratio" in str(result["reason"])
    assert "above the budget" in str(result["reason"])


# --- no base, no budget ----------------------------------------------------------------------------------------------

def test_no_base_and_no_budget_is_unmeasured() -> None:
    result = stats.evaluate(unit="ms", head_samples=QUIET)

    assert result["status"] == stats.UNMEASURED
    assert result["reason"] == stats.NO_BASE_AND_BUDGET
    assert result["severity"] is None


def test_no_head_samples_is_unmeasured() -> None:
    result = stats.evaluate(unit="ms", head_samples=[])

    assert result["status"] == stats.UNMEASURED
    assert result["reason"] == "no head samples"


def test_a_malformed_budget_is_refused() -> None:
    with pytest.raises(ValueError):
        stats.evaluate(unit="ms", head_samples=QUIET, budget={"value": 0.0, "unit": "ms"})
    with pytest.raises(ValueError):
        stats.evaluate(unit="ms", head_samples=QUIET, budget={"value": 1.0, "unit": "ms", "stat": "max"})
    with pytest.raises(ValueError):
        stats.evaluate(unit="ms", head_samples=QUIET, budget={"value": float("nan"), "unit": "ms"})
    with pytest.raises(ValueError):
        stats.evaluate(unit="ms", head_samples=QUIET, direction="sideways")


# --- the fix ---------------------------------------------------------------------------------------------------------

def test_a_fix_that_removes_the_regression_is_accepted() -> None:
    before = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 2.0))
    after = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 1.01))

    accepted, reason = stats.fix_accepted(before, after)

    assert accepted is True
    assert "accepted" in reason


def test_a_fix_above_the_five_percent_ratio_is_not_accepted() -> None:
    before = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 2.0))
    after = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 1.08))

    accepted, reason = stats.fix_accepted(before, after)

    assert accepted is False
    assert "1.05" in reason


def test_a_fix_that_still_regresses_is_not_accepted() -> None:
    before = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 2.0))
    after = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 1.5))

    accepted, reason = stats.fix_accepted(before, after)

    assert accepted is False
    assert "regresses" in reason


def test_an_unmeasured_fix_is_not_accepted() -> None:
    before = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=_scaled(QUIET, 2.0))
    after = stats.evaluate(unit="ms", base_samples=QUIET, head_samples=[10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0])

    accepted, reason = stats.fix_accepted(before, after)

    assert accepted is False
    assert "unmeasured" in reason


def test_a_no_op_fix_of_a_budget_violation_is_not_accepted() -> None:
    before = stats.evaluate(unit="ms", head_samples=QUIET, budget={"value": 50.0, "unit": "ms"})
    after = stats.evaluate(unit="ms", head_samples=QUIET, budget={"value": 50.0, "unit": "ms"})

    accepted, reason = stats.fix_accepted(before, after)

    assert accepted is False
    assert "budget" in reason


def test_a_fix_that_meets_the_budget_is_accepted() -> None:
    before = stats.evaluate(unit="ms", head_samples=QUIET, budget={"value": 50.0, "unit": "ms"})
    after = stats.evaluate(unit="ms", head_samples=[10.0] * 7, budget={"value": 50.0, "unit": "ms"})

    accepted, reason = stats.fix_accepted(before, after)

    assert accepted is True
    assert "accepted" in reason


def test_a_finding_with_neither_a_base_nor_a_budget_cannot_be_fixed() -> None:
    before = stats.evaluate(unit="ms", head_samples=QUIET)
    after = stats.evaluate(unit="ms", head_samples=QUIET)

    accepted, reason = stats.fix_accepted(before, after)

    assert accepted is False
    assert "unmeasured" in reason
