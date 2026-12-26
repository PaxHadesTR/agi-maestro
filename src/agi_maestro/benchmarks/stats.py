"""The pure statistics of one measurement (ADR 0017 §3).

The rules, applied in the ADR's order:

1. **A non-positive value.** Any sample or median at or below zero makes the measurement
   ``unmeasured: non-positive value``: a time or a rate of zero is a broken run, not a fast one.
2. **A noisy host.** When ``1.4826 * MAD / median`` of either side exceeds :data:`NOISE_LIMIT`, the measurement is
   ``unmeasured: host noisy``. The host moved more than the program can attribute to the code.
3. **A regression.** The paired ratios are ``head_i / base_i``, inverted to ``base_i / head_i`` for a ``higher``
   metric. A regression is a median ratio above ``1 + max(0.10, 3 * 1.4826 * MAD of the ratios)`` **and** an absolute
   difference of the medians above the metric's floor (1 ms for a time, converted to the declared unit; 0 otherwise).
4. **A budget violation.** The head statistic is above the budget for ``lower``, or below it for ``higher``, after the
   budget is converted to the declared unit. ``p95`` and ``p99`` are nearest-rank and need at least
   :data:`MIN_RAW_SAMPLES` raw per-iteration samples, and a budget's unit must convert to the declared one. A budget
   that cannot be evaluated is a scope note — ``budget not evaluated: <why>``, joined with any other note by ``; `` —
   when rule 3 found a regression, and otherwise the measurement is ``unmeasured: <why>``. Rule 3 is computed first,
   so a budget that cannot be evaluated never hides a regression.

With no base and no budget the measurement is ``unmeasured: no base commit and no budget``. With no base and a budget
only the budget is checked, and the result carries the scope note ``regression: no base commit``.

**Severity.** A budget violation, or a regression whose paired median ratio is at least :data:`HIGH_RATIO`, is
``HIGH``; a smaller regression is ``MEDIUM``; a measurement that is not a finding has no severity.

**A fix is accepted** when the new measurement against the same base is not ``unmeasured``, and, with a base, it does
not regress and its paired median ratio is at most :data:`FIX_RATIO`, and, with a budget, the head meets it.

Nothing here reads a clock, a file or a database: the module is pure, so the same samples always give the same
verdict.
"""

from __future__ import annotations

import math
import random
from typing import Any, Mapping, Sequence

from agi_maestro.benchmarks.units import UNITS, convert, floor_for

# The number of pairs one measurement runs (ADR 0017 §3, "Runs").
PAIRS = 7
# The scale that makes the MAD a standard deviation for a normal distribution.
MAD_SCALE = 1.4826
# Rule 2: a side whose scaled MAD over its median exceeds this is a noisy host.
NOISE_LIMIT = 0.25
# Rule 3: the regression threshold is 1 + max(REGRESSION_FLOOR, REGRESSION_MAD_FACTOR * MAD_SCALE * MAD of ratios).
REGRESSION_FLOOR = 0.10
REGRESSION_MAD_FACTOR = 3.0
# Rule 4: p95 and p99 need this many raw per-iteration samples.
MIN_RAW_SAMPLES = 20
# Severity and fix acceptance.
HIGH_RATIO = 1.25
FIX_RATIO = 1.05

OK = "ok"
REGRESSION = "regression"
BUDGET_VIOLATION = "budget_violation"
REGRESSION_AND_BUDGET_VIOLATION = "regression_and_budget_violation"
UNMEASURED = "unmeasured"
STATUSES: tuple[str, ...] = (OK, REGRESSION, BUDGET_VIOLATION, REGRESSION_AND_BUDGET_VIOLATION, UNMEASURED)

HIGH = "HIGH"
MEDIUM = "MEDIUM"

# The reasons the ADR names, word for word.
NON_POSITIVE = "non-positive value"
HOST_NOISY = "host noisy"
NO_BASE_AND_BUDGET = "no base commit and no budget"
NO_BASE_NOTE = "regression: no base commit"
# The scope note a budget that cannot be evaluated carries when a regression was found anyway.
BUDGET_NOT_EVALUATED = "budget not evaluated"

BUDGET_STATS: tuple[str, ...] = ("median", "p95", "p99")
DEFAULT_BUDGET_STAT = "median"
LOWER = "lower"
HIGHER = "higher"


# --- the primitives --------------------------------------------------------------------------------------------------

def median(values: Sequence[float]) -> float:
    """The median of at least one value."""
    ordered = sorted(float(value) for value in values)
    if not ordered:
        raise ValueError("a median needs at least one value")
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def mad(values: Sequence[float]) -> float:
    """The median absolute deviation from the median."""
    centre = median(values)
    return median([abs(float(value) - centre) for value in values])


def percentile(values: Sequence[float], stat: str) -> float:
    """A nearest-rank percentile: ``p95`` of ``n`` samples is the ``ceil(0.95 * n)``-th smallest."""
    if stat not in ("p95", "p99"):
        raise ValueError(f"{stat!r} is not a percentile this program computes")
    ordered = sorted(float(value) for value in values)
    if not ordered:
        raise ValueError("a percentile needs at least one value")
    share = 0.95 if stat == "p95" else 0.99
    rank = max(1, math.ceil(share * len(ordered)))
    return ordered[min(rank, len(ordered)) - 1]


def pair_order(seed: int, pairs: int = PAIRS) -> list[tuple[str, str]]:
    """The random order inside each pair, from a recorded seed: deterministic for a seed.

    Each pair runs the base and the head once, in one of the two orders. The seed is what the evidence records, so a
    measurement can be replayed exactly.
    """
    rng = random.Random(seed)
    order: list[tuple[str, str]] = []
    for _ in range(max(0, int(pairs))):
        order.append(("base", "head") if rng.random() < 0.5 else ("head", "base"))
    return order


# --- the budget ------------------------------------------------------------------------------------------------------

def budget_document(budget: Any) -> dict[str, Any] | None:
    """A declaration's budget as ``{"stat", "value", "unit"}``, or ``None``; a malformed one is a ``ValueError``.

    The unit must be one of :data:`agi_maestro.benchmarks.units.UNITS`: a budget the program cannot convert is refused
    here, not at the comparison.
    """
    if budget is None:
        return None
    if isinstance(budget, Mapping):
        stat = budget.get("stat", DEFAULT_BUDGET_STAT)
        value = budget.get("value")
        unit = budget.get("unit")
    else:
        stat = getattr(budget, "stat", DEFAULT_BUDGET_STAT)
        value = getattr(budget, "value", None)
        unit = getattr(budget, "unit", None)
    if not isinstance(stat, str) or stat not in BUDGET_STATS:
        raise ValueError(f"a budget's stat must be one of {', '.join(BUDGET_STATS)}, not {stat!r}")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"a budget's value must be a number, not {value!r}")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise ValueError(f"a budget's value must be a positive finite number, not {value!r}")
    if not isinstance(unit, str) or not unit:
        raise ValueError("a budget needs a unit")
    if unit not in UNITS:
        raise ValueError(f"a budget's unit must be one of {', '.join(UNITS)}, not {unit!r}")
    return {"stat": stat, "value": number, "unit": unit}


def _budget_limit(budget: Mapping[str, Any], unit: str) -> float:
    """The budget's value in the declared unit."""
    return convert(float(budget["value"]), str(budget["unit"]), unit)


def _meets_budget(measurement: Mapping[str, Any], budget: Mapping[str, Any]) -> bool:
    """Whether a measurement's head statistic meets a budget, in the measurement's own unit."""
    head_stat = measurement.get("head_stat")
    if head_stat is None:
        return False
    unit = str(measurement.get("unit") or budget["unit"])
    limit = _budget_limit(budget, unit)
    direction = str(measurement.get("direction") or LOWER)
    if direction == HIGHER:
        return float(head_stat) >= limit
    return float(head_stat) <= limit


# --- the verdict -----------------------------------------------------------------------------------------------------

def _result(direction: str, unit: str, budget: dict[str, Any] | None) -> dict[str, Any]:
    """The document every path returns, with the fields the ADR names and the three the fix check needs."""
    return {
        "status": UNMEASURED,
        "reason": None,
        "base_median": None,
        "head_median": None,
        "ratio_median": None,
        "ratio_mad": None,
        "head_stat": None,
        "severity": None,
        "scope_note": None,
        "direction": direction,
        "unit": unit,
        "budget": budget,
    }


def evaluate(
    *,
    direction: str = LOWER,
    unit: str = "s",
    budget: Any = None,
    base_samples: Sequence[float] | None = None,
    head_samples: Sequence[float],
    head_raw: Sequence[float] | None = None,
) -> dict[str, Any]:
    """One measurement's verdict, applying the ADR's four rules in order (ADR 0017 §3).

    ``base_samples`` and ``head_samples`` are the paired samples (7 pairs, or no base at all); ``head_raw`` is the
    head's pooled per-iteration samples, which ``p95`` and ``p99`` are computed from. Rule 3 is computed before rule
    4's sample-count check, so a p95/p99 budget without enough raw samples is a scope note when the measurement
    regressed and the reason it is unmeasured when it did not.
    """
    wanted_direction = str(direction or LOWER)
    if wanted_direction not in (LOWER, HIGHER):
        raise ValueError(f"a direction must be 'lower' or 'higher', not {direction!r}")
    wanted_unit = str(unit or "s")
    budget_doc = budget_document(budget)
    result = _result(wanted_direction, wanted_unit, budget_doc)
    base = [float(value) for value in (base_samples or [])]
    head = [float(value) for value in (head_samples or [])]
    raw = [float(value) for value in (head_raw or [])]
    if not head:
        result["reason"] = "no head samples"
        return result
    if base and len(base) != len(head):
        result["reason"] = (
            f"the base has {len(base)} samples and the head {len(head)}; a paired measurement needs the same number"
        )
        return result

    # Rule 1: a non-positive sample or median.
    for value in (*base, *head, *raw):
        if value <= 0:
            result["reason"] = NON_POSITIVE
            return result
    base_median = median(base) if base else None
    head_median = median(head)
    if base_median is not None and base_median <= 0:
        result["reason"] = NON_POSITIVE
        return result
    if head_median <= 0:
        result["reason"] = NON_POSITIVE
        return result
    result["base_median"] = base_median
    result["head_median"] = head_median

    # Rule 2: a noisy host.
    for side in (base, head):
        if side and MAD_SCALE * mad(side) / median(side) > NOISE_LIMIT:
            result["reason"] = HOST_NOISY
            return result

    # Neither a base nor a budget: there is nothing to compare the head with.
    if not base and budget_doc is None:
        result["reason"] = NO_BASE_AND_BUDGET
        return result

    # Rule 3: a regression against the base. It is computed before the budget, so a budget that cannot be evaluated
    # never hides a regression.
    regression = False
    threshold: float | None = None
    if base:
        ratios = [
            head_value / base_value if wanted_direction == LOWER else base_value / head_value
            for base_value, head_value in zip(base, head)
        ]
        ratio_median = median(ratios)
        ratio_mad = mad(ratios)
        result["ratio_median"] = ratio_median
        result["ratio_mad"] = ratio_mad
        threshold = 1.0 + max(REGRESSION_FLOOR, REGRESSION_MAD_FACTOR * MAD_SCALE * ratio_mad)
        floor = floor_for(wanted_unit)
        regression = (
            ratio_median > threshold
            and abs(head_median - float(base_median)) > floor
        )
    else:
        result["scope_note"] = NO_BASE_NOTE

    # Rule 4: the budget. A budget that cannot be evaluated — a p95/p99 without MIN_RAW_SAMPLES raw samples, or a
    # unit that cannot be converted to the declared one — is a scope note when rule 3 found a regression, and the
    # reason the measurement is unmeasured when it did not.
    notes: list[str] = [result["scope_note"]] if result["scope_note"] else []
    head_stat = head_median
    limit: float | None = None
    budget_note: str | None = None
    if budget_doc is not None:
        if budget_doc["stat"] in ("p95", "p99") and len(raw) < MIN_RAW_SAMPLES:
            budget_note = f"{budget_doc['stat']} needs at least {MIN_RAW_SAMPLES} samples"
        else:
            try:
                limit = _budget_limit(budget_doc, wanted_unit)
            except ValueError:
                budget_note = (
                    f"the budget's unit {budget_doc['unit']!r} cannot be converted to {wanted_unit!r}"
                )
            else:
                if budget_doc["stat"] in ("p95", "p99"):
                    head_stat = percentile(raw, budget_doc["stat"])
    if budget_note is not None:
        if not regression:
            result["reason"] = budget_note
            return result
        notes.append(f"{BUDGET_NOT_EVALUATED}: {budget_note}")
    result["head_stat"] = head_stat
    result["scope_note"] = "; ".join(notes) or None

    # Rule 4: a budget violation.
    violated = False
    if budget_doc is not None and limit is not None:
        violated = head_stat > limit if wanted_direction == LOWER else head_stat < limit

    if regression and violated:
        status = REGRESSION_AND_BUDGET_VIOLATION
    elif regression:
        status = REGRESSION
    elif violated:
        status = BUDGET_VIOLATION
    else:
        status = OK
    result["status"] = status
    if status == OK:
        return result

    reasons: list[str] = []
    if regression and threshold is not None:
        reasons.append(
            f"the paired median ratio {float(result['ratio_median']):.3f} exceeds {threshold:.3f}"
        )
    if violated and limit is not None and budget_doc is not None:
        side = "above" if wanted_direction == LOWER else "below"
        reasons.append(
            f"the head {budget_doc['stat']} {head_stat:g} {wanted_unit} is {side} the budget "
            f"{limit:g} {wanted_unit}"
        )
    result["reason"] = "; ".join(reasons) or None
    if violated:
        result["severity"] = HIGH
    elif regression and float(result["ratio_median"] or 0.0) >= HIGH_RATIO:
        result["severity"] = HIGH
    else:
        result["severity"] = MEDIUM
    return result


def fix_accepted(
    before: Mapping[str, Any], after_measurement: Mapping[str, Any]
) -> tuple[bool, str]:
    """Whether a new measurement accepts the fix of ``before`` (ADR 0017 §3, "A fix is accepted").

    The new measurement is against the same base, so it is not ``unmeasured``; with a base, it does not regress and its
    paired median ratio is at most :data:`FIX_RATIO`; with a budget, the head meets it. A no-op fix — the same
    measurement again — is never accepted.
    """
    after = after_measurement or {}
    status = str(after.get("status") or UNMEASURED)
    if status == UNMEASURED:
        return False, f"the new measurement is unmeasured: {after.get('reason') or 'no reason'}"
    has_base = before.get("base_median") is not None
    budget = budget_document(before.get("budget"))
    if not has_base and budget is None:
        return False, "the finding has neither a base nor a budget, so no fix can be measured"
    if has_base:
        if status in (REGRESSION, REGRESSION_AND_BUDGET_VIOLATION):
            return False, "the new measurement still regresses against the base"
        ratio = after.get("ratio_median")
        if ratio is None:
            return False, "the new measurement has no paired ratio against the base"
        if float(ratio) > FIX_RATIO:
            return False, (
                f"the paired median ratio {float(ratio):.3f} is above {FIX_RATIO:.2f}"
            )
    if budget is not None:
        if status in (BUDGET_VIOLATION, REGRESSION_AND_BUDGET_VIOLATION):
            return False, "the new measurement still violates the budget"
        if not _meets_budget(after, budget):
            return False, "the new measurement's head does not meet the budget"
    return True, "the new measurement is accepted"


__all__ = [
    "BUDGET_NOT_EVALUATED",
    "BUDGET_STATS",
    "BUDGET_VIOLATION",
    "DEFAULT_BUDGET_STAT",
    "FIX_RATIO",
    "HIGH",
    "HIGHER",
    "HIGH_RATIO",
    "HOST_NOISY",
    "LOWER",
    "MAD_SCALE",
    "MEDIUM",
    "MIN_RAW_SAMPLES",
    "NOISE_LIMIT",
    "NO_BASE_AND_BUDGET",
    "NO_BASE_NOTE",
    "NON_POSITIVE",
    "OK",
    "PAIRS",
    "REGRESSION",
    "REGRESSION_AND_BUDGET_VIOLATION",
    "REGRESSION_FLOOR",
    "REGRESSION_MAD_FACTOR",
    "STATUSES",
    "UNMEASURED",
    "budget_document",
    "evaluate",
    "fix_accepted",
    "mad",
    "median",
    "pair_order",
    "percentile",
]
