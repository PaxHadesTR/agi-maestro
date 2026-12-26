"""The first routing table is built from true facts (ADR 0026 §3).

On 2026-12-24 the owner installed the program from scratch and got a table that put agy's tiny "Claude and GPT models"
pool in every tier ("a separate, full quota pool"), had never heard of Claude Opus 5.6, and was reviewed twice. Each
test here is one of the reasons.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from agi_maestro import (
    cli_versions,
    discovery,
    eligibility,
    model_benchmarks,
    model_identity,
    model_ops,
    model_review,
    pool_history,
    quota_capacity,
)
from agi_maestro import model_routing_proposals as rp
from agi_maestro.backends.base import Discovery, LocalUsage, ModelInfo, QuotaReading
from agi_maestro.db import connect
from tests.test_model_review import _model, _setup_db

NOW = datetime.now(timezone.utc)
RESET = (NOW + timedelta(days=3)).isoformat()
SOON = (NOW + timedelta(hours=1)).isoformat()
SIDE, MAIN = "Claude and GPT models", "Gemini Models"
CURRENT_IDENTITIES = model_identity.current  # `_setup_db` replaces it with a fixed answer


def _reading(pool: str, left: float | None, window: str = "Weekly Limit Remaining",
             reset: str | None = RESET) -> QuotaReading:
    return QuotaReading(pool=pool, percent_left=left, window=window, resets_at=reset)


def _agy_models() -> list[ModelInfo]:
    return [_model("agy:gemini-4-neon-high", "gemini", pool=MAIN),
            _model("agy:claude-opus-5-5-high", "claude", pool=SIDE)]


class Records:
    """A CLI that keeps records of its own: what was used in each pool since a moment."""

    name = "agy"
    alias_refs = False

    def __init__(self, **used: tuple[int, int]) -> None:
        self.used = {"side": SIDE, "main": MAIN}
        self.usage = {self.used[key]: value for key, value in used.items()}
        self.asked: dict[str, datetime] = {}

    def local_usage(self, since: dict[str, datetime]) -> list[LocalUsage]:
        self.asked = dict(since)
        return [LocalUsage(pool=pool, tokens=tokens, calls=sessions * 5, sessions=sessions)
                for pool, (tokens, sessions) in self.usage.items() if pool in since]


# --- the tightest window -------------------------------------------------------------------------------------------

def test_a_pool_is_limited_by_its_tightest_window_and_not_by_the_first_one(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    quota = [("agy", _reading(SIDE, 100.0, "Five Hour Limit Remaining", None)), ("agy", _reading(SIDE, 10.0)),
             ("agy", _reading(MAIN, 92.0, "Five Hour Limit Remaining", SOON)), ("agy", _reading(MAIN, 20.0))]
    db = _setup_db(tmp_path, monkeypatch, models=_agy_models(), quota=quota)
    snapshot = discovery.latest_snapshot(db)
    left = {model.ref: rp._quota_left(snapshot, model) for model in snapshot.models}
    assert left == {"agy:gemini-4-neon-high": 20.0, "agy:claude-opus-5-5-high": 10.0}
    assert model_benchmarks._snapshot_pool_left(snapshot, "agy", SIDE) == 10.0
    evidence = rp.build_v2_proposal(db)["evidence"]
    assert evidence["quota"] == {SIDE: 10.0, MAIN: 20.0}


def test_a_window_that_has_reset_limits_nothing() -> None:
    over = _reading(MAIN, 1.0, "Five Hour Limit Remaining", (NOW - timedelta(minutes=1)).isoformat())
    assert quota_capacity.tightest([over, _reading(MAIN, 40.0)], now=NOW).percent_left == 40.0
    assert quota_capacity.tightest([over, _reading(MAIN, None)], now=NOW) is None


# --- what a pool holds, from the CLI's own records --------------------------------------------------------------------

def test_a_small_pool_is_known_on_the_first_day(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The owner's real numbers of that day: 830k tokens were 90% of one week, 11.5M were 80% of the other."""
    db = _setup_db(tmp_path, monkeypatch, models=_agy_models(), quota=[])
    readings = [("agy", _reading(SIDE, 100.0, "Five Hour Limit Remaining", SOON)), ("agy", _reading(SIDE, 10.0)),
                ("agy", _reading(MAIN, 20.0))]
    cli = Records(side=(830_419, 24), main=(11_466_092, 142))
    assert len(pool_history.measure(db, [cli], readings, now=NOW)) == 2
    assert cli.asked[SIDE] == datetime.fromisoformat(RESET) - timedelta(days=7)  # the week, not the five hours

    capacity = quota_capacity.estimates(db, now=NOW)
    assert round(capacity[SIDE].tokens_per_window) == 922_688
    assert capacity[MAIN].detail() == "about 14.3M tokens (178 runs) per weekly window"
    refreshed = discovery.refresh_eligibility(db)
    rows = {row.ref: row for row in refreshed.eligibility}
    assert rows["agy:claude-opus-5-5-high"].reason.value == "QUOTA_TOO_SMALL"
    assert rows["agy:gemini-4-neon-high"].state.value == "ACTIVE"


@pytest.mark.parametrize("left, usage", [
    (97.0, (900_000, 20)),   # 3% used: /usage reports whole percents, so that says nothing
    (10.0, (900_000, 1)),    # one conversation
    (10.0, (0, 5)),
])
def test_too_little_use_measures_nothing(left: float, usage: tuple[int, int]) -> None:
    assert pool_history.measure(None, [Records(side=usage)], [("agy", _reading(SIDE, left))], now=NOW) == []


def test_a_later_read_of_the_same_week_replaces_the_earlier_one(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    db = _setup_db(tmp_path, monkeypatch, models=_agy_models(), quota=[])
    for left, tokens in ((90.0, 100_000), (50.0, 600_000)):
        pool_history.measure(db, [Records(side=(tokens, 4))], [("agy", _reading(SIDE, left))], now=NOW)
    last_week = (NOW - timedelta(days=4)).isoformat()
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM pool_measurements").fetchone()[0] == 1
        conn.execute("INSERT INTO pool_measurements VALUES('agy', ?, 'Weekly Limit Remaining', ?, 100.0, 900000, 9, 6, ?)",
                     (SIDE, last_week, last_week))
        conn.commit()
    assert quota_capacity.estimates(db, now=NOW)[SIDE].tokens_per_window == pytest.approx(1_000_000)  # 1.5M over 150%


def test_records_that_cannot_be_read_never_fail_a_discovery(tmp_path: Path) -> None:
    class Broken(Records):
        def local_usage(self, since: dict[str, datetime]) -> list[LocalUsage]:
            raise OSError("locked")

    assert pool_history.measure(tmp_path / "none.db", [Broken()], [("agy", _reading(SIDE, 10.0))], now=NOW) == []
    # A database that was never migrated: the measurement is lost, nothing else.
    assert pool_history.measure(tmp_path / "none.db", [Records(side=(9, 9))], [("agy", _reading(SIDE, 10.0))], now=NOW)


# --- a side pool nobody measured --------------------------------------------------------------------------------------

def test_an_unmeasured_side_pool_goes_last_whatever_the_advisor_says(tmp_path: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    models = [*_agy_models(), _model("agy:gemini-4-hydrogen-high", "gemini", pool=MAIN),
              _model("vibe:deepseek-v4-flash", "deepseek", pool="Mistral API")]
    db = _setup_db(tmp_path, monkeypatch, models=models, quota=[],
                   published={"claude-opus-5-5-high": 70.0, "gemini-4-neon-high": 59.0})
    side = "agy:claude-opus-5-5-high"
    assert quota_capacity.unmeasured_side_pools(models, {}) == {("agy", SIDE)}
    table = rp.build_v2_proposal(db)["assignments"]
    assert all(refs[-1] == side for refs in table.values() if side in refs) and table["CRITICAL"][0] != side

    plan = model_review.Plan(review_id="R", created_at="", tiers={"CRITICAL": (side, "agy:gemini-4-neon-high")},
                             reasons={}, leave_out=(), leave_out_reasons={})
    monkeypatch.setattr(model_review, "current_plan", lambda _db: plan)
    assert rp.build_v2_proposal(db)["assignments"]["CRITICAL"][0] == "agy:gemini-4-neon-high"

    facts = model_review.facts(db)
    assert facts["pools"][SIDE] == {"cli": "agy", "size": "unknown", "side": True}
    assert "side" not in facts["pools"][MAIN] and "side" not in facts["pools"]["Mistral API"]
    assert not any("quota_left" in model for model in facts["models"])


def test_the_advisor_reads_the_tightest_window_by_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    quota = [("agy", _reading(MAIN, 92.0, "Five Hour Limit Remaining", SOON)), ("agy", _reading(MAIN, 20.0))]
    db = _setup_db(tmp_path, monkeypatch, models=_agy_models()[:1], quota=quota)
    pool_history.measure(db, [Records(main=(8_000_000, 90))], quota, now=NOW)
    assert model_review.facts(db)["pools"][MAIN] == {
        "cli": "agy", "week_tokens": 10_000_000, "left": 20.0, "window": "Weekly Limit Remaining",
        "resets": RESET[:16]}


def test_the_stored_rationale_is_strict_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _setup_db(tmp_path, monkeypatch)

    def refuse(name: str) -> Any:
        raise AssertionError(f"{name} is not JSON")

    rp.create_proposal(db)
    with connect(db) as conn:
        text = conn.execute("SELECT rationale_json FROM routing_table_versions").fetchone()[0]
    assert json.loads(text, parse_constant=refuse)[0]["candidates"][0]["cost"] is None


# --- which model an alias is -------------------------------------------------------------------------------------------

class Aliases:
    name = "claude"
    alias_refs = True

    def __init__(self, **ids: str) -> None:
        self.ids, self.asked = ids, []

    def resolve_model_ids(self, refs: list[str]) -> dict[str, str]:
        self.asked.append(list(refs))
        return {ref: self.ids[ref.partition(":")[2]] for ref in refs if ref.partition(":")[2] in self.ids}


def test_an_alias_is_resolved_before_the_published_index_is_read(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    db = _setup_db(tmp_path, monkeypatch, published={"claude-opus-5-6": 65.0, "gemini-4-neon-high": 59.0})
    monkeypatch.setattr(model_identity, "current", CURRENT_IDENTITIES)
    assert rp._facts_bundle(db, "agy")["facts"]["claude:opus"]["index"] is None  # "opus" is published nowhere
    cli = Aliases(opus="claude-opus-5-6")
    assert model_identity.resolve_aliases(db, backends=[cli, Records()], now=NOW) == []
    assert cli.asked == [["claude:opus"]]
    assert rp._facts_bundle(db, "agy")["facts"]["claude:opus"]["index"] == 65.0
    changed = model_identity.resolve_aliases(db, backends=[Aliases(opus="claude-opus-6")],
                                             now=NOW + timedelta(minutes=1))
    assert [(entry["old_model_id"], entry["new_model_id"]) for entry in changed] == [
        ("claude-opus-5-6", "claude-opus-6")]


def test_a_cli_that_is_logged_out_or_gone_is_not_asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = [Discovery(backend="claude", installed=True, executable="x", version="2", logged_in=False)]
    db = _setup_db(tmp_path, monkeypatch, discoveries=out)
    cli = Aliases(opus="claude-opus-5-6")
    assert model_identity.resolve_aliases(db, backends=[cli]) == [] and cli.asked == []


def test_the_first_build_resolves_the_aliases_first(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import cli, model_evidence

    db = _setup_db(tmp_path, monkeypatch)
    order: list[str] = []
    monkeypatch.setattr(model_identity, "resolve_aliases", lambda *_a, **_k: order.append("aliases") or [])
    monkeypatch.setattr(model_evidence, "run_program_read", lambda *_a, **_k: order.append("index") or {})
    monkeypatch.setattr(model_review, "run", lambda *_a, **_k: order.append("review") or {"status": "ACCEPTED"})
    monkeypatch.setattr(cli, "advisor_settings", lambda: SimpleNamespace(backend="claude", model="sonnet"))
    model_ops.sync_document(db, review="always", backends=["claude"])
    assert order == ["aliases", "index", "review"]


# --- the six-hourly check ----------------------------------------------------------------------------------------------

def test_one_review_at_a_time(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The first build ends with a review of its own; the Engine's first check asked for a second one beside it."""
    from agi_maestro.engine import jobs

    db = _setup_db(tmp_path, monkeypatch)
    monkeypatch.setattr(model_review, "due", lambda *_a, **_k: ["first review"])
    asked: list[Any] = []

    def check() -> None:
        document: dict[str, Any] = {"changed": [], "errors": []}
        cli_versions._maybe_enqueue_review(document, db, config=None, now=NOW, log=None,
                                           enqueue_review=lambda *_a, **kwargs: asked.append(kwargs) or {})
        assert document["errors"] == []

    job = jobs.enqueue(db, "model_measure", payload={"trigger": "setup"}, dedupe_key="models:measure")
    check()
    assert asked == []
    jobs.cancel(db, str(job["job_id"]))
    check()
    assert len(asked) == 1


def test_a_pool_that_turns_out_too_small_leaves_the_table_the_same_day(tmp_path: Path,
                                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    db = _setup_db(tmp_path, monkeypatch, models=_agy_models(), quota=[
        ("agy", _reading(SIDE, 40.0)), ("agy", _reading(MAIN, 50.0))])
    proposed: list[Path] = []
    monkeypatch.setattr(model_ops, "propose_document", lambda path: proposed.append(path) or {"status": "PROPOSAL"})

    def watch(cli: Records) -> dict[str, Any]:
        document: dict[str, Any] = {"errors": []}
        cli_versions._watch_pools(document, db, config={}, backends=[cli], now=NOW, log=None)
        assert document["errors"] == []
        return document

    small = Records(side=(500_000, 3), main=(9_000_000, 60))
    assert watch(small)["pools"]["too_small"] == [SIDE] and len(proposed) == 1
    assert "pools" not in watch(small) and len(proposed) == 1  # known by now: nothing is rebuilt again
    snapshot = discovery.latest_snapshot(db)
    enough = eligibility.pool_size_changes(snapshot, replace(eligibility.UserPolicy(), min_relative_capacity=0.0),
                                           discovery.pool_capacity(db))
    assert enough == (frozenset(), frozenset({SIDE}))


def test_a_free_plan_is_not_a_pool_that_was_measured(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    free = [Discovery(backend="codex", installed=True, executable="x", version="1", logged_in=True, plan="free")]
    policy = replace(eligibility.UserPolicy(), free_plan="exclude")
    models = [_model("codex:gpt-6-luna", "gpt", pool="codex")]
    rows = eligibility.evaluate(free, models, policy=policy)
    db = _setup_db(tmp_path, monkeypatch, models=models, discoveries=free, eligibility=rows, quota=[])
    assert rows[0].reason.value == "QUOTA_TOO_SMALL"
    assert eligibility.pool_size_changes(discovery.latest_snapshot(db), policy, {}) == (frozenset(), frozenset())


def test_the_reasons_the_owner_reads_are_written_in_the_owners_language(monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import notification_text

    monkeypatch.setattr(notification_text, "language", lambda **_kwargs: "tr")
    assert 'Write every "why" and the "notes" in Turkish' in model_review._build_prompt({"models": []}, ["setup"])
    monkeypatch.setattr(notification_text, "language", lambda **_kwargs: "en")
    assert "Write every" not in model_review._build_prompt({"models": []}, ["setup"])


def test_a_measured_side_pool_waits_until_the_clis_own_pool_is_measured_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The small pool is used up, and so measured, while the large one has hardly been touched: it is no first choice."""
    db = _setup_db(tmp_path, monkeypatch, models=_agy_models(), quota=[])
    records = Records(side=(100_000, 4), main=(3_000_000, 40))

    pool_history.measure(db, [records], [("agy", _reading(SIDE, 10.0)), ("agy", _reading(MAIN, 99.0))], now=NOW)
    capacity = quota_capacity.estimates(db, now=NOW)
    assert capacity[SIDE].calls_per_window is not None and quota_capacity.largest_capacity(capacity, [MAIN]) is None
    assert quota_capacity.unmeasured_side_pools(_agy_models(), capacity) == {("agy", SIDE)}

    pool_history.measure(db, [records], [("agy", _reading(MAIN, 40.0))], now=NOW)
    # Both are known now: its size decides from here on.
    assert quota_capacity.unmeasured_side_pools(_agy_models(), quota_capacity.estimates(db, now=NOW)) == frozenset()


def test_the_advisor_is_asked_again_when_the_size_of_a_side_pool_becomes_known_or_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _setup_db(tmp_path, monkeypatch, models=_agy_models(), quota=[])
    now = model_review.state(db)
    assert now["side_pools"] == [SIDE]
    old = {key: value for key, value in now.items() if key != "side_pools"}  # a review from before the rule
    monkeypatch.setattr(model_review, "_load_advisor_settings", lambda config: SimpleNamespace(backend="claude"))

    def due(previous: dict, current: dict) -> list[str]:
        monkeypatch.setattr(model_review, "state", lambda *args, **kwargs: current)
        monkeypatch.setattr(model_review, "_latest_review_row", lambda *args, **kwargs: {
            "created_at": (NOW - timedelta(days=2)).isoformat(), "state_json": json.dumps(previous),
            "status": model_review.ACCEPTED})
        return model_review.due(db, now=NOW)

    assert due(old, now) == [f"the pool '{SIDE}' ranks behind the others until its size is known"]
    assert due(now, now) == []
    assert due(now, {**now, "side_pools": []}) == [f"the size of the pool '{SIDE}' is known now"]
