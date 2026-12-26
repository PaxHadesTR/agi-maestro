"""Tests for the advisor's routing-table review (ADR 0024 §1-§3)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import advisor, budget, discovery, model_identity, model_pins, model_registry as reg, model_review, model_routing_proposals as rp
from agi_maestro.advisor_settings import AdvisorSettings
from agi_maestro.backends.base import (
    AttestationLevel,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
    canonical_line,
)
from agi_maestro.db import connect, initialize

ADVISOR_CONFIG = {"advisor": {"backend": "claude", "model": "opus"}}
NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)


def _host() -> discovery.HostFacts:
    return discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=1, gpus=[], data_dir="C:/x")


def _published(db: Path, index: dict[str, float], *, created_at: str | None = None) -> None:
    scores = [
        {
            "model_line": reg.model_line(slug),
            "effort": reg.model_effort(slug) or "unspecified",
            "benchmark": "aa_index",
            "value": value,
            "reported_by": "independent",
        }
        for slug, value in index.items()
    ]
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO model_evidence_reports(report_id, backend, researcher_model, target_lines_json, status, "
            "scores_json, rejected_json, web_tool_calls, issues_json, created_at) "
            "VALUES(?, 'agy', 'gemini-4-hydrogen-high', '{}', 'COMPLETED', ?, '[]', 3, '[]', ?)",
            (f"E-{uuid.uuid4().hex[:8]}", json.dumps(scores), created_at or NOW.strftime("%Y-%m-%dT%H:%M:%S.%fZ")),
        )
        conn.commit()


def _model(ref: str, family: str, *, pool: str = "Gemini Models", effort: str | None = "high") -> ModelInfo:
    _backend, _, slug = ref.partition(":")
    return ModelInfo(
        ref=ref,
        provider_model_id=slug,
        family=family,
        line=canonical_line(slug),
        effort=effort,
        quota_pool=pool,
    )


def _active(ref: str) -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.ACTIVE)


def _excluded(ref: str, reason: EligibilityReason, detail: str = "") -> EligibilityRow:
    return EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=reason, detail=detail)


def _setup_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    models: list[ModelInfo] | None = None,
    eligibility: list[EligibilityRow] | None = None,
    discoveries: list[Discovery] | None = None,
    quota: list[tuple[str, QuotaReading]] | None = None,
    published: dict[str, float] | None = None,
    identities: dict[str, str] | None = None,
) -> Path:
    db = tmp_path / "database" / "auditor.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    initialize(db)
    monkeypatch.setattr(rp, "_measurements", lambda _db: {})
    monkeypatch.setattr(model_pins, "load_pins", lambda: {})
    monkeypatch.setattr(rp, "current_host_app", lambda: "agy")
    monkeypatch.setattr(model_review, "current_host_app", lambda: "agy")

    if models is None:
        models = [
            _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
            _model("claude:opus", "claude", pool="Claude"),
        ]
    if eligibility is None:
        eligibility = [_active(m.ref) for m in models]
    if discoveries is None:
        discoveries = [
            Discovery(backend="agy", installed=True, executable="C:/secret/path/agy.exe", version="1.6.1", logged_in=True),
            Discovery(backend="claude", installed=True, executable="C:/secret/path/claude.exe", version="2.0.0", logged_in=True),
        ]
    if quota is None:
        quota = [
            ("agy", QuotaReading(pool="Gemini Models", percent_left=80.0)),
            ("claude", QuotaReading(pool="Claude", percent_left=60.0)),
        ]

    snap = discovery.Snapshot(
        taken_at=NOW.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        host=_host(),
        discoveries=list(discoveries),
        models=list(models),
        quota=list(quota),
        eligibility=list(eligibility),
        capabilities={},
    )
    discovery.save_snapshot(db, snap)

    if published:
        _published(db, published)

    if identities is not None:
        monkeypatch.setattr(model_identity, "current", lambda _db: dict(identities))
    else:
        monkeypatch.setattr(model_identity, "current", lambda _db: {})

    return db


def _record_dispatch(
    db: Path,
    ref: str,
    statuses: list[str],
    *,
    kind: str = "audit",
    observed: str | None = None,
    duration: float = 12.5,
) -> None:
    _, _, slug = ref.partition(":")
    created = NOW.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    with connect(db) as conn:
        for status in statuses:
            conn.execute(
                "INSERT INTO model_dispatches(dispatch_id, task_type, task_risk, requested_model, observed_model, "
                "routing_policy_version, dispatch_status, budget_kind, execution_duration, created_at) "
                "VALUES(?, 'PRIMARY_AUDIT', 'NORMAL', ?, ?, 'v2', ?, ?, ?, ?)",
                (f"d-{uuid.uuid4().hex}", ref, observed or slug, status, kind, duration, created),
            )
        conn.commit()


class FakeBackend:
    def __init__(self, result: DispatchResult | Exception) -> None:
        self.result = result
        self.requests: list[DispatchRequest] = []
        self.cwd_was_empty: bool | None = None

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        self.requests.append(request)
        self.cwd_was_empty = request.cwd.is_dir() and list(request.cwd.iterdir()) == []
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _ok_result(
    *,
    structured: Any = None,
    text: str = "",
    input_tokens: int = 100,
    output_tokens: int = 50,
) -> DispatchResult:
    return DispatchResult(
        status=DispatchStatus.OK,
        requested_model="claude:opus",
        observed_model="claude-opus-5-6",
        observed_family="claude",
        observed_line="opus",
        attestation=AttestationLevel.CLI_STREAM,
        text=text,
        structured_output=structured,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
    )


def _valid_plan(primary: str = "claude:opus", secondary: str = "agy:gemini-4-neon-high") -> dict[str, Any]:
    return {
        "tiers": {
            "ENTRY": [{"ref": secondary, "why": "Fast and plenty of quota."}],
            "STANDARD": [{"ref": secondary, "why": "Good balance."}],
            "CRITICAL": [{"ref": primary, "why": "Strongest quality."}, {"ref": secondary, "why": "Second family."}],
            "CATASTROPHIC": [{"ref": primary, "why": "Top model."}, {"ref": secondary, "why": "Second family."}],
        },
        "leave_out": [],
        "notes": "Table looks good.",
    }


def test_facts_and_prompt_have_no_secrets_or_paths_and_omit_unknown_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    models = [
        _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
        _model("claude:opus", "claude", pool="Claude"),
        *[_model(f"agy:excluded-{i}", "gemini", pool="Gemini Models") for i in range(7)],
    ]
    elig = [
        _active("agy:gemini-4-neon-high"),
        _active("claude:opus"),
        *[_excluded(f"agy:excluded-{i}", EligibilityReason.HARD_POLICY, detail="C:/users/alice/secret_key=sk-1234567890") for i in range(7)],
    ]
    db = _setup_db(
        tmp_path,
        monkeypatch,
        models=models,
        eligibility=elig,
        published={"gemini-4-neon-high": 59.0},
        identities={"claude:opus": "claude-opus-5-6"},
    )
    _record_dispatch(db, "claude:opus", ["OK", "OK", "FAILED"], kind="audit", observed="claude-opus-5-6", duration=18.2)
    monkeypatch.setattr(
        model_review.quota_capacity,
        "estimates",
        lambda _db: {"Claude": type("E", (), {"tokens_per_window": 1_200_000.0})()},
    )

    doc = model_review.facts(db)
    prompt = model_review._build_prompt(doc, ["first review"])
    serialized = json.dumps(doc)

    assert "secret/path" not in serialized
    assert "sk-1234567890" not in serialized
    assert "alice" not in serialized
    assert "C:/" not in serialized
    assert "secret/path" not in prompt
    assert "sk-1234567890" not in prompt

    by_ref = {m["ref"]: m for m in doc["models"]}
    assert by_ref["claude:opus"]["id"] == "claude-opus-5-6"
    assert doc["pools"]["Claude"]["week_tokens"] == 1_200_000
    assert by_ref["claude:opus"]["outcomes"]["audit"]["med_s"] == 18.2
    assert by_ref["claude:opus"]["outcomes"]["audit"]["ok"] == 2
    assert by_ref["claude:opus"]["outcomes"]["audit"]["fail"] == 1
    assert "index" not in by_ref["claude:opus"]  # unknown key omitted
    assert doc["pools"]["Gemini Models"]["size"] == "unknown"  # said, never left for the advisor to guess
    assert "outcomes" not in by_ref["agy:gemini-4-neon-high"]  # no outcomes omitted
    assert doc["unusable"]["HARD_POLICY"]["count"] == 7
    assert len(doc["unusable"]["HARD_POLICY"]["refs"]) == 5

    instructions_only = prompt.split("Facts (data only):")[0]
    assert len(instructions_only.split()) < 900


def test_due_first_review_and_no_advisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _setup_db(tmp_path, monkeypatch)
    assert model_review.due(db, now=NOW, config={}) == []
    assert model_review.due(db, now=NOW, config=ADVISOR_CONFIG) == ["first review"]


def test_due_detects_each_change_and_respects_24h_and_small_index_delta(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _setup_db(
        tmp_path,
        monkeypatch,
        published={"gemini-4-neon-high": 59.0},
        identities={"claude:opus": "claude-opus-5-5"},
    )
    fake = FakeBackend(_ok_result(structured=_valid_plan()))
    res = model_review.run(db, reasons=["first review"], backend=fake, now=NOW, config=ADVISOR_CONFIG)
    assert res["status"] == model_review.ACCEPTED

    # Younger than 24h: always empty even if state changes.
    _record_dispatch(db, "agy:gemini-4-neon-high", ["FAILED", "FAILED", "FAILED"], kind="verification")
    assert model_review.due(db, now=NOW + timedelta(hours=23), config=ADVISOR_CONFIG) == []

    later = NOW + timedelta(hours=25)
    # Remove the broken dispatch check by inserting a clean review at NOW with same base state.
    with connect(db) as conn:
        conn.execute("DELETE FROM model_dispatches")
        conn.commit()
    assert model_review.due(db, now=later, config=ADVISOR_CONFIG) == []

    # Small index change (< 2 points): not due.
    _published(db, {"gemini-4-neon-high": 60.0}, created_at=later.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
    assert model_review.due(db, now=later, config=ADVISOR_CONFIG) == []

    # Larger index change (>= 2 points): due.
    _published(
        db,
        {"gemini-4-neon-high": 65.0},
        created_at=(later + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
    )
    # Exact id change, broken model, added model, CLI version bump.
    monkeypatch.setattr(model_identity, "current", lambda _db: {"claude:opus": "claude-opus-5-6"})
    _record_dispatch(db, "agy:gemini-4-neon-high", ["FAILED", "FAILED", "FAILED"], kind="verification")
    discovery.save_snapshot(
        db,
        discovery.Snapshot(
            taken_at=later.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            host=_host(),
            discoveries=[
                Discovery(backend="agy", installed=True, version="1.6.2", logged_in=True),
                Discovery(backend="claude", installed=True, version="2.0.0", logged_in=True),
            ],
            models=[
                _model("agy:gemini-4-neon-high", "gemini", pool="Gemini Models"),
                _model("claude:opus", "claude", pool="Claude"),
                _model("vibe:glm-5-3", "glm", pool="Vibe"),
            ],
            quota=[],
            eligibility=[
                _active("agy:gemini-4-neon-high"),
                _active("claude:opus"),
                _active("vibe:glm-5-3"),
            ],
            capabilities={},
        ),
    )

    reasons = model_review.due(db, now=later, config=ADVISOR_CONFIG)
    assert "model added: vibe:glm-5-3" in reasons
    assert "claude:opus now runs claude-opus-5-6" in reasons
    assert "index changed: agy:gemini-4-neon-high 59 -> 65" in reasons
    assert "agy:gemini-4-neon-high keeps failing" in reasons
    assert "CLI updated: agy 1.6.1 -> 1.6.2" in reasons


def test_a_failed_review_is_tried_again_after_a_day(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Nothing changed, but the advisor never answered for this state: once a day it is asked again."""
    db = _setup_db(tmp_path, monkeypatch)
    now = NOW
    failing = FakeBackend(RuntimeError("no answer"))
    assert model_review.run(db, reasons=["first review"], backend=failing, now=now, config=ADVISOR_CONFIG)["status"] == model_review.FAILED
    assert model_review.due(db, now + timedelta(hours=23), config=ADVISOR_CONFIG) == []
    assert model_review.due(db, now + timedelta(hours=25), config=ADVISOR_CONFIG) == ["the last review gave no usable answer"]


def test_a_failing_review_backs_off_one_two_four_then_seven_days(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same failure, with the same reasons and the same advisor, waits longer every time (ADR 0024 §2).

    Nothing changed but the advisor never answered, so every retry spends a turn on a configuration nobody touched. A
    retry of the first review is one day (its reasons changed, which is the daily floor), and the failures that repeat
    the very same reasons then wait 2, 4 and 7 days.
    """
    db = _setup_db(tmp_path, monkeypatch)
    failing = FakeBackend(RuntimeError("no answer"))

    def failed(moment: datetime, reasons: list[str]) -> None:
        result = model_review.run(db, reasons=reasons, backend=failing, now=moment, config=ADVISOR_CONFIG)
        assert result["status"] == model_review.FAILED

    # The first failure. Its retry carries another reason ("the last review gave no usable answer"), so it waits the
    # daily floor: one day.
    failed(NOW, ["first review"])
    moment = NOW + timedelta(days=1, hours=1)
    reasons = model_review.due(db, moment, config=ADVISOR_CONFIG)
    assert reasons

    for wait_days in (1, 2, 4, 7, 7):
        failed(moment, reasons)
        if wait_days > 1:  # a one-day wait is the daily floor, which the check below cannot tell apart
            assert model_review.due(db, moment + timedelta(days=wait_days) - timedelta(hours=1),
                                    config=ADVISOR_CONFIG) == []
        later = moment + timedelta(days=wait_days, hours=1)
        reasons = model_review.due(db, later, config=ADVISOR_CONFIG)
        assert reasons, f"the review should be asked again after {wait_days} day(s)"
        moment = later


def test_another_advisor_resets_the_backoff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Another advisor is a new question, so the same failure waits one day again (ADR 0024 §2)."""
    db = _setup_db(tmp_path, monkeypatch)
    failing = FakeBackend(RuntimeError("no answer"))

    def failed(moment: datetime, reasons: list[str]) -> None:
        result = model_review.run(db, reasons=reasons, backend=failing, now=moment, config=ADVISOR_CONFIG)
        assert result["status"] == model_review.FAILED

    failed(NOW, ["first review"])
    moment = NOW + timedelta(days=1, hours=1)
    reasons = model_review.due(db, moment, config=ADVISOR_CONFIG)
    assert reasons
    failed(moment, reasons)  # the first repeat: one day
    moment = moment + timedelta(days=1, hours=1)
    reasons = model_review.due(db, moment, config=ADVISOR_CONFIG)
    assert reasons
    failed(moment, reasons)  # the second repeat: two days
    assert model_review.due(db, moment + timedelta(days=1), config=ADVISOR_CONFIG) == []
    assert model_review.due(db, moment + timedelta(days=2, hours=1), config=ADVISOR_CONFIG)
    # The owner chooses another advisor: the same failure is a new question, and one day is enough again.
    monkeypatch.setattr(model_review, "_load_advisor_settings",
                        lambda config=None: AdvisorSettings.from_config(
                            {"advisor": {"backend": "agy", "model": "gemini-4-neon-high"}}))
    assert model_review.due(db, moment + timedelta(days=1, hours=1), config=ADVISOR_CONFIG)


def test_a_model_named_in_a_tier_is_not_left_out() -> None:
    answer = {"tiers": {"CRITICAL": [{"ref": "claude:opus", "why": "best"}]},
              "leave_out": [{"ref": "claude:opus", "why": "slow"}], "notes": ""}
    status, plan, dropped, _notes = model_review._validate_answer(answer, {"claude:opus"})
    assert status == model_review.ACCEPTED and plan is not None and plan["leave_out"] == []
    assert dropped == [{"tier": "leave_out", "ref": "claude:opus", "reason": "named_in_a_tier"}]


def test_the_configured_model_keeps_a_colon_of_its_own(tmp_path: Path) -> None:
    db = tmp_path / "none.db"
    assert model_review._resolve_model_ref(db, "claude", "sonnet") == "claude:sonnet"
    assert model_review._resolve_model_ref(db, "claude", "claude:sonnet") == "claude:sonnet"
    ref = model_review._resolve_model_ref(db, "ollama", "qwen4:7b")
    assert ref is None or ref.startswith("ollama:qwen4")


def test_the_advisors_first_listed_model_is_the_fallback_and_not_the_alphabet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """models-a-5: with no index anywhere, the CLI's own order decides — ``claude`` lists ``opus`` before ``haiku``.

    Sorting the refs picked ``claude:haiku``, although setup offers an empty model as "the CLI's own default".
    """
    db = _setup_db(
        tmp_path,
        monkeypatch,
        models=[
            # The backend's own listing: `claude --help` and the CLI's model list name opus first.
            _model("claude:opus", "claude", pool="Claude", effort=None),
            _model("claude:haiku", "claude", pool="Claude", effort=None),
            _model("agy:gemini-4-neon-high", "gemini"),
        ],
    )

    assert model_review._resolve_model_ref(db, "claude", None) == "claude:opus"


def test_run_valid_answer_read_only_empty_dir_and_turn_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _setup_db(tmp_path, monkeypatch)
    fake = FakeBackend(_ok_result(structured=_valid_plan()))

    out = model_review.run(db, reasons=["first review"], backend=fake, now=NOW, config=ADVISOR_CONFIG)
    assert out["status"] == model_review.ACCEPTED
    assert out["turn_id"]
    assert len(fake.requests) == 1
    req = fake.requests[0]
    assert req.read_only is True
    assert req.json_schema == model_review.REVIEW_SCHEMA
    assert req.resume_session_id is None
    assert fake.cwd_was_empty is True

    turn = advisor.get_turn(db, out["turn_id"])
    assert turn is not None
    assert turn.backend == "claude"
    assert turn.model == "claude:opus"
    assert turn.status == "OK"
    assert turn.total_tokens == 150

    plan = model_review.current_plan(db)
    assert plan is not None
    assert plan.review_id == out["review_id"]
    assert plan.models_for("CRITICAL") == ["claude:opus", "agy:gemini-4-neon-high"]
    assert plan.reason_for("CRITICAL", "claude:opus") == "Strongest quality."


def test_run_drops_invented_and_duplicate_refs_and_redacts_truncates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _setup_db(tmp_path, monkeypatch)
    long_why = "Good model. api_key=sk-supersecret123 " + ("x" * 250)
    long_notes = "Summary token=tok-999999 " + ("y" * 700)
    answer = {
        "tiers": {
            "ENTRY": [
                {"ref": "agy:invented-model", "why": "Made up."},
                {"ref": "agy:gemini-4-neon-high", "why": long_why},
                {"ref": "agy:gemini-4-neon-high", "why": "Duplicate."},
            ],
            "STANDARD": [],
            "CRITICAL": [],
            "CATASTROPHIC": [],
        },
        "leave_out": [{"ref": "agy:nope", "why": "Unknown."}],
        "notes": long_notes,
    }
    fake = FakeBackend(_ok_result(structured=answer))
    out = model_review.run(db, reasons=["test"], backend=fake, now=NOW, config=ADVISOR_CONFIG)
    assert out["status"] == model_review.ACCEPTED
    assert [d["reason"] for d in out["dropped"]] == ["not_usable", "duplicate", "not_usable"]
    why = out["plan"]["tiers"]["ENTRY"][0]["why"]
    assert len(why) == model_review.MAX_WHY_CHARS
    assert "sk-supersecret123" not in why
    assert len(out["notes"]) == model_review.MAX_NOTES_CHARS
    assert "tok-999999" not in out["notes"]


def test_run_empty_answer_is_rejected_and_does_not_replace_accepted_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _setup_db(tmp_path, monkeypatch)
    first = model_review.run(
        db, reasons=["first"], backend=FakeBackend(_ok_result(structured=_valid_plan())), now=NOW, config=ADVISOR_CONFIG
    )
    assert first["status"] == model_review.ACCEPTED

    empty = {
        "tiers": {
            "ENTRY": [{"ref": "agy:invented", "why": "bad"}],
            "STANDARD": [],
            "CRITICAL": [],
            "CATASTROPHIC": [],
        },
        "leave_out": [],
        "notes": "nothing usable",
    }
    second = model_review.run(
        db,
        reasons=["second"],
        backend=FakeBackend(_ok_result(structured=empty)),
        now=NOW + timedelta(hours=1),
        config=ADVISOR_CONFIG,
    )
    assert second["status"] == model_review.REJECTED
    assert model_review.current_plan(db).review_id == first["review_id"]


def test_run_accepts_json_inside_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _setup_db(tmp_path, monkeypatch)
    wrapped = "Here is my plan:\n```json\n" + json.dumps(_valid_plan()) + "\n```\nDone."
    fake = FakeBackend(_ok_result(structured=None, text=wrapped))
    out = model_review.run(db, reasons=["text json"], backend=fake, now=NOW, config=ADVISOR_CONFIG)
    assert out["status"] == model_review.ACCEPTED
    assert model_review.current_plan(db) is not None


def test_run_dispatch_failure_stores_failed_with_redacted_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _setup_db(tmp_path, monkeypatch)
    fake_status = FakeBackend(
        DispatchResult(
            status=DispatchStatus.UNAVAILABLE,
            requested_model="claude:opus",
            error_message="auth failed Bearer super-secret-token-xyz",
        )
    )
    out1 = model_review.run(db, reasons=["fail1"], backend=fake_status, now=NOW, config=ADVISOR_CONFIG)
    assert out1["status"] == model_review.FAILED
    assert "super-secret-token-xyz" not in (out1["error"] or "")

    fake_exc = FakeBackend(RuntimeError("boom api_key=sk-boom-123"))
    out2 = model_review.run(
        db, reasons=["fail2"], backend=fake_exc, now=NOW + timedelta(seconds=1), config=ADVISOR_CONFIG
    )
    assert out2["status"] == model_review.FAILED
    assert "sk-boom-123" not in (out2["error"] or "")


def test_run_budget_refusal_raises_budget_exhausted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _setup_db(tmp_path, monkeypatch)
    fake = FakeBackend(_ok_result(structured=_valid_plan()))
    first = model_review.run(db, reasons=["one"], backend=fake, now=NOW, config=ADVISOR_CONFIG)
    assert first["status"] == model_review.ACCEPTED

    tight = {
        "advisor": {"backend": "claude", "model": "opus"},
        "budget": {"advisor_report": {"Claude": {"max_requests": 1}}},
    }
    with pytest.raises(budget.BudgetExhausted):
        model_review.run(
            db, reasons=["two"], backend=fake, now=NOW + timedelta(seconds=5), config=tight
        )
    assert len(fake.requests) == 1
