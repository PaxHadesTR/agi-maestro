"""Two pools are compared by the tokens they hold, not by the number of calls (ADR 0023 §3, amended)."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agi_maestro import quota_capacity  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402

SMALL, LARGE = "Claude and GPT models", "Gemini Models"
WEEKLY = "Weekly Limit Remaining"
START = datetime.now(timezone.utc) - timedelta(days=2)


def _pool(db: Path, pool: str, *, percent_per_step: float, tokens: int) -> None:
    """Three samples with three calls between each two, every step spending ``percent_per_step``."""
    with connect(db) as conn:
        for step in range(3):
            read_at = (START + timedelta(hours=step)).isoformat()
            conn.execute(
                "INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source) "
                "VALUES(?, ?, ?, '2030-01-01T00:00:00Z', ?, 'test')",
                (pool, WEEKLY, 100.0 - step * percent_per_step, read_at),
            )
        for call in range(6):
            created = START + timedelta(hours=call // 3, minutes=10 + call % 3)
            conn.execute(
                "INSERT INTO model_dispatches(dispatch_id, task_type, task_risk, requested_model, quota_pool, "
                "routing_policy_version, dispatch_status, total_tokens, created_at) "
                "VALUES(?, 'PRIMARY_AUDIT', 'NORMAL', 'agy:m', ?, 'v2', 'OK', ?, ?)",
                (f"{pool}-{call}", pool, tokens, created.strftime("%Y-%m-%d %H:%M:%S")),
            )
        conn.commit()


def _detail(db: Path) -> str | None:
    capacity = quota_capacity.estimates(db)
    return quota_capacity.too_small_detail(capacity[SMALL], backend="agy", other_pools=[LARGE], capacity=capacity)


def test_a_pool_that_only_ran_short_calls_is_still_too_small(tmp_path: Path) -> None:
    db = tmp_path / "agi-maestro.db"
    initialize(db)
    _pool(db, SMALL, percent_per_step=6.0, tokens=15_000)
    _pool(db, LARGE, percent_per_step=6.0, tokens=100_000)

    capacity = quota_capacity.estimates(db)
    assert capacity[SMALL].calls_per_window == capacity[LARGE].calls_per_window  # in calls they look the same
    assert round(capacity[SMALL].tokens_per_window or 0) == 750_000
    assert round(capacity[LARGE].tokens_per_window or 0) == 5_000_000
    assert _detail(db) == "about 750k tokens per weekly window, 50% of agy's largest pool (5.0M) is 2.5M"


def test_without_token_counts_the_pools_are_compared_in_calls(tmp_path: Path) -> None:
    db = tmp_path / "agi-maestro.db"
    initialize(db)
    _pool(db, SMALL, percent_per_step=6.0, tokens=0)
    _pool(db, LARGE, percent_per_step=6.0, tokens=100_000)
    assert quota_capacity.estimates(db)[SMALL].tokens_per_window is None
    assert _detail(db) is None


def test_a_renamed_window_label_does_not_hide_the_measured_one(tmp_path: Path) -> None:
    """Two labels of one window length: the measured one is the capacity, never the unmeasured one.

    A CLI update can rename a pool's weekly window (``weekly`` -> ``weekly limit remaining``), and both labels stay in
    the 30-day lookback until the older one ages out. While they overlap, the label nobody measured yet must not be
    the one the pool is judged by: that would answer "capacity unknown" for a pool the other label measures.
    """
    db = tmp_path / "agi-maestro.db"
    initialize(db)
    _pool(db, SMALL, percent_per_step=6.0, tokens=15_000)  # the new label: three samples, six calls between them
    with connect(db) as conn:  # the old label: one sample, so it cannot be estimated
        conn.execute(
            "INSERT INTO quota_samples(pool, window, percent_left, reset_at, read_at, source) "
            "VALUES(?, 'weekly', 100.0, '2030-01-01T00:00:00Z', ?, 'test')",
            (SMALL, START.isoformat()),
        )
        conn.commit()

    estimate = quota_capacity.estimates(db)[SMALL]
    assert {window.window for window in estimate.windows} == {WEEKLY, "weekly"}
    assert estimate.for_window("weekly") is not None and estimate.for_window("weekly").calls_per_window is None
    window = estimate.capacity_window
    assert window is not None and window.window == WEEKLY
    assert estimate.calls_per_window == window.calls_per_window
    assert estimate.detail() == "about 50 calls per weekly window"
# --- the pool names two sides use (ADR 0023 §3, ADR 0024 §1) -------------------------------------------------------

def _pooled(ref: str, family: str, pool: str) -> Any:
    """One ModelInfo of a backend, with the pool its backend's own map gives it."""
    from agi_maestro.backends.base import ModelInfo

    _backend, _, slug = ref.partition(":")
    return ModelInfo(ref=ref, provider_model_id=slug, family=family, line=slug, quota_pool=pool)


def _reading(pool: str, percent: float = 40.0) -> Any:
    from agi_maestro.backends.base import QuotaReading

    return QuotaReading(pool=pool, percent_left=percent, source="agy /usage")


def test_a_renamed_pool_is_matched_by_its_family_hint_when_one_name_is_obvious() -> None:
    """A CLI that renames "Gemini Models" to "Google Gemini" says enough: one family, one new name."""
    models = [_pooled("agy:gemini-4-neon-high", "gemini", "Gemini Models"),
              _pooled("agy:claude-opus-5-5", "claude", "Claude and GPT models")]
    names = quota_capacity.reconcile_pools(models, [_reading("Google Gemini"), _reading("Claude and GPT models")])

    assert dict(names.mapped) == {"Gemini Models": "Google Gemini"}
    assert names.unknown == ()


def test_a_name_covering_two_families_is_never_guessed() -> None:
    """agy's "Claude and GPT models" -> "Partner models" says nothing: both sides are named, not mapped."""
    models = [_pooled("agy:gemini-4-neon-high", "gemini", "Gemini Models"),
              _pooled("agy:claude-opus-5-5", "claude", "Claude and GPT models")]
    names = quota_capacity.reconcile_pools(models, [_reading("Gemini Models"), _reading("Partner models")])

    assert dict(names.mapped) == {}
    assert names.unknown == ({"declared": "Claude and GPT models", "observed": ["Partner models"]},)
    assert quota_capacity.family_hint("Partner models") is None


def test_a_renamed_pool_still_skips_its_candidates_and_a_guessed_one_does_not() -> None:
    """The dispatcher's pool map also answers the models' own pool name, so an empty window still skips the model."""
    from agi_maestro import discovery
    from agi_maestro.dispatch_bridge import quota_by_pool

    models = [_pooled("agy:gemini-4-neon-high", "gemini", "Gemini Models"),
              _pooled("agy:claude-opus-5-5", "claude", "Claude and GPT models")]
    snapshot = discovery.Snapshot(
        taken_at="2026-12-22T00:00:00.000000Z",
        host=discovery.HostFacts(os="linux", cpu_count=1, memory_bytes=1),
        models=models,
        quota=[("agy", _reading("Google Gemini", 4.0)), ("agy", _reading("Partner models", 3.0))],
    )

    pools = quota_by_pool(snapshot)

    # The unambiguous rename is reachable under the name the model carries: its window is nearly empty.
    assert pools["Gemini Models"].percent_left == 4.0
    # The ambiguous one is left alone: a wrong guess would skip a candidate whose pool is fine.
    assert "Claude and GPT models" not in pools
