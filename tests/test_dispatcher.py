"""Unit tests for agi_maestro.dispatcher using fakes only."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from agi_maestro.backends.base import (
    AttestationLevel,
    AttestedModel,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    IndependenceLevel,
    ModelInfo,
    QuotaReading,
)
from agi_maestro.dispatcher import Attempt, Candidate, Dispatcher, DispatchTask
from agi_maestro.model_policy import TaskType

_FAKES: list["FakeBackend"] = []


class FakeBackend(Backend):
    """Scripted in-memory backend for dispatcher unit tests."""

    def __init__(
        self,
        name: str,
        responses: Sequence[DispatchResult | Exception] = (),
        *,
        native_schema_output: bool = False,
        attestation: AttestationLevel = AttestationLevel.CLI_STREAM,
    ) -> None:
        self.name = name
        self._caps = Capabilities(
            read_only_mode=True,
            native_schema_output=native_schema_output,
            read_only_search=True,
            attestation=attestation,
        )
        self._responses: list[DispatchResult | Exception] = list(responses)
        self.requests: list[DispatchRequest] = []
        self.unexpected_dispatches: list[DispatchRequest] = []
        _FAKES.append(self)

    @property
    def capabilities(self) -> Capabilities:
        return self._caps

    def discover(self) -> Discovery:
        return Discovery(backend=self.name, installed=True)

    def list_models(self) -> list[ModelInfo]:
        return []

    def read_quota(self) -> list[QuotaReading]:
        return []

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        self.requests.append(request)
        if not self._responses:
            # The dispatcher's safety net turns this into a FAILED result, so the extra dispatch is
            # also recorded and asserted on at the end of the test (see the autouse fixture).
            self.unexpected_dispatches.append(request)
            raise AssertionError(f"FakeBackend {self.name!r} has no scripted response left.")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _NonResultBackend(FakeBackend):
    """A backend that breaks its contract by returning something that is not a DispatchResult."""

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        self.requests.append(request)
        return None  # type: ignore[return-value]


@pytest.fixture(autouse=True)
def _no_unexpected_dispatch() -> Iterator[None]:
    """Fail the test when a fake backend is dispatched more often than its script allows."""
    _FAKES.clear()
    yield
    unexpected = [
        (fake.name, [request.model_ref for request in fake.unexpected_dispatches])
        for fake in _FAKES
        if fake.unexpected_dispatches
    ]
    _FAKES.clear()
    assert not unexpected, f"unexpected extra dispatch: {unexpected}"


def _candidate(
    ref: str,
    *,
    family: str = "gemini",
    line: str = "gemini-4-neon",
    eligibility: Eligibility = Eligibility.ACTIVE,
    quota_pool: str | None = None,
    spillover: bool = False,
) -> Candidate:
    info = ModelInfo(
        ref=ref,
        provider_model_id=ref.partition(":")[2],
        family=family,
        line=line,
        quota_pool=quota_pool,
    )
    return Candidate(ref=ref, info=info, eligibility=eligibility, spillover=spillover)


def _ok_result(
    ref: str,
    *,
    family: str = "gemini",
    line: str = "gemini-4-neon",
    attestation: AttestationLevel = AttestationLevel.CLI_STREAM,
    text: str = "ok",
    structured_output: Any = None,
    stderr_tail: str = "",
    error_message: str = "",
    details: dict[str, Any] | None = None,
) -> DispatchResult:
    return DispatchResult(
        status=DispatchStatus.OK,
        requested_model=ref,
        observed_model=ref,
        observed_family=family,
        observed_line=line,
        attestation=attestation,
        text=text,
        structured_output=structured_output,
        stderr_tail=stderr_tail,
        error_message=error_message,
        details=details or {},
    )


def _task(
    *,
    prompt: str = "Audit this repository.",
    json_schema: dict[str, Any] | None = None,
    primary: AttestedModel | None = None,
    required_independence: IndependenceLevel = IndependenceLevel.NONE,
    prefer_family_independence: bool = True,
    allow_reserve: bool = False,
    allow_escalation: bool = False,
    min_quota_percent: float = 5.0,
) -> DispatchTask:
    return DispatchTask(
        task_type=TaskType.ROUTINE_VERIFICATION,
        prompt=prompt,
        cwd=Path("."),
        timeout_seconds=60,
        json_schema=json_schema,
        primary=primary,
        required_independence=required_independence,
        prefer_family_independence=prefer_family_independence,
        allow_reserve=allow_reserve,
        allow_escalation=allow_escalation,
        min_quota_percent=min_quota_percent,
    )


def test_ordering_active_then_reserve_only_when_allowed() -> None:
    c_active_1 = _candidate("agy:model-a", line="model-a", eligibility=Eligibility.ACTIVE)
    c_reserve_1 = _candidate("codex:model-r", family="gpt", line="model-r", eligibility=Eligibility.RESERVE)
    c_active_2 = _candidate("agy:model-b", line="model-b", eligibility=Eligibility.ACTIVE)

    # Without allow_reserve: only ACTIVE candidates run, in their given rank.
    agy_no_res = FakeBackend(
        "agy",
        [
            DispatchResult(status=DispatchStatus.QUOTA_EXHAUSTED, requested_model="agy:model-a"),
            DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model="agy:model-b"),
        ],
    )
    codex_no_res = FakeBackend("codex", [_ok_result("codex:model-r", family="gpt", line="model-r")])
    dispatcher = Dispatcher({"agy": agy_no_res, "codex": codex_no_res})
    outcome = dispatcher.dispatch(_task(allow_reserve=False), [c_active_1, c_reserve_1, c_active_2])

    assert outcome.ok is False
    assert [r.model_ref for r in agy_no_res.requests] == ["agy:model-a", "agy:model-b"]
    assert codex_no_res.requests == []
    assert [a.ref for a in outcome.attempts] == ["agy:model-a", "agy:model-b"]

    # With allow_reserve: ACTIVE candidates run first in rank, then RESERVE candidates.
    agy_res = FakeBackend(
        "agy",
        [
            DispatchResult(status=DispatchStatus.QUOTA_EXHAUSTED, requested_model="agy:model-a"),
            DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model="agy:model-b"),
        ],
    )
    codex_res = FakeBackend("codex", [_ok_result("codex:model-r", family="gpt", line="model-r")])
    dispatcher_res = Dispatcher({"agy": agy_res, "codex": codex_res})
    outcome_res = dispatcher_res.dispatch(_task(allow_reserve=True), [c_active_1, c_reserve_1, c_active_2])

    assert outcome_res.ok is True
    assert outcome_res.ref == "codex:model-r"
    assert [a.ref for a in outcome_res.attempts] == ["agy:model-a", "agy:model-b", "codex:model-r"]


def test_excluded_candidate_raises_value_error() -> None:
    agy = FakeBackend("agy", [_ok_result("agy:model-a")])
    dispatcher = Dispatcher({"agy": agy})
    candidates = [
        _candidate("agy:model-a", eligibility=Eligibility.ACTIVE),
        _candidate("agy:model-x", eligibility=Eligibility.EXCLUDED),
    ]
    with pytest.raises(ValueError, match="Excluded"):
        dispatcher.dispatch(_task(), candidates)
    assert agy.requests == []


def test_independence_filtering_and_family_first_reordering() -> None:
    primary = AttestedModel(
        family="gemini",
        line="gemini-4-neon",
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    # Rank order: same line (dropped), different line same family (LINE),
    # unattested backend (dropped), different family #1 (FAMILY), different family #2 (FAMILY).
    c_same = _candidate("agy:gemini-4-neon-high", family="gemini", line="gemini-4-neon")
    c_line = _candidate("agy:gemini-4-argon-high", family="gemini", line="gemini-4-argon")
    c_unattested = _candidate("weak:glm-5-3", family="glm", line="glm-5-3")
    c_fam_1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    c_fam_2 = _candidate("vibe:deepseek-v3", family="deepseek", line="deepseek-v3")

    agy = FakeBackend("agy", [_ok_result("agy:gemini-4-argon-high", family="gemini", line="gemini-4-argon")], attestation=AttestationLevel.RUNTIME_ATTESTED)
    weak = FakeBackend("weak", [], attestation=AttestationLevel.REQUESTED_ONLY)
    vibe = FakeBackend(
        "vibe",
        [
            DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model="vibe:glm-5-3"),
            _ok_result("vibe:deepseek-v3", family="deepseek", line="deepseek-v3", attestation=AttestationLevel.CLI_STREAM),
        ],
        attestation=AttestationLevel.CLI_STREAM,
    )

    dispatcher = Dispatcher({"agy": agy, "weak": weak, "vibe": vibe})
    outcome = dispatcher.dispatch(
        _task(
            primary=primary,
            required_independence=IndependenceLevel.LINE,
            prefer_family_independence=True,
        ),
        [c_same, c_line, c_unattested, c_fam_1, c_fam_2],
    )

    assert outcome.ok is True
    assert outcome.ref == "vibe:deepseek-v3"
    assert outcome.independence is IndependenceLevel.FAMILY
    # FAMILY candidates ran in their relative rank order before LINE candidate.
    assert [r.model_ref for r in vibe.requests] == ["vibe:glm-5-3", "vibe:deepseek-v3"]
    assert agy.requests == []
    assert weak.requests == []
    # The accepted candidate ranks before the two NOT_INDEPENDENT ones, so the walk stops first.
    assert [(a.ref, a.status) for a in outcome.attempts] == [
        ("vibe:glm-5-3", DispatchStatus.UNAVAILABLE),
        ("vibe:deepseek-v3", DispatchStatus.OK),
    ]


def test_not_independent_skip_is_recorded_in_routing_order() -> None:
    primary = AttestedModel(
        family="gemini",
        line="gemini-4-neon",
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    c_same = _candidate("agy:gemini-4-neon-high", family="gemini", line="gemini-4-neon")
    c_line = _candidate("agy:gemini-4-argon", family="gemini", line="gemini-4-argon")
    c_fam = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")

    agy = FakeBackend(
        "agy",
        [_ok_result("agy:gemini-4-argon", family="gemini", line="gemini-4-argon", attestation=AttestationLevel.RUNTIME_ATTESTED)],
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    vibe = FakeBackend("vibe", [], attestation=AttestationLevel.CLI_STREAM)
    recorded: list[Attempt] = []

    outcome = Dispatcher({"agy": agy, "vibe": vibe}, recorder=lambda t, c, r, a: recorded.append(a)).dispatch(
        _task(
            primary=primary,
            required_independence=IndependenceLevel.LINE,
            prefer_family_independence=False,
        ),
        [c_same, c_line, c_fam],
    )

    assert outcome.ok is True
    assert outcome.ref == "agy:gemini-4-argon"
    # The skip is recorded where the candidate would have been tried, before the accepted one.
    assert [(a.ref, a.status, a.skipped_reason) for a in outcome.attempts] == [
        ("agy:gemini-4-neon-high", None, "NOT_INDEPENDENT"),
        ("agy:gemini-4-argon", DispatchStatus.OK, ""),
    ]
    assert [a.ref for a in recorded] == ["agy:gemini-4-neon-high", "agy:gemini-4-argon"]


def test_independence_without_family_preference_keeps_rank() -> None:
    primary = AttestedModel(
        family="gemini",
        line="gemini-4-neon",
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    c_line = _candidate("agy:gemini-4-argon", family="gemini", line="gemini-4-argon")
    c_fam = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")

    agy = FakeBackend(
        "agy",
        [_ok_result("agy:gemini-4-argon", family="gemini", line="gemini-4-argon", attestation=AttestationLevel.RUNTIME_ATTESTED)],
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    vibe = FakeBackend("vibe", [], attestation=AttestationLevel.CLI_STREAM)

    dispatcher = Dispatcher({"agy": agy, "vibe": vibe})
    outcome = dispatcher.dispatch(
        _task(
            primary=primary,
            required_independence=IndependenceLevel.LINE,
            prefer_family_independence=False,
        ),
        [c_line, c_fam],
    )

    assert outcome.ok is True
    assert outcome.ref == "agy:gemini-4-argon"
    assert outcome.independence is IndependenceLevel.LINE
    assert vibe.requests == []


def test_required_family_independence_rejects_line_candidates() -> None:
    primary = AttestedModel(
        family="gemini",
        line="gemini-4-neon",
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    c_line = _candidate("agy:gemini-4-argon", family="gemini", line="gemini-4-argon")
    c_fam = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")

    agy = FakeBackend("agy", [], attestation=AttestationLevel.RUNTIME_ATTESTED)
    vibe = FakeBackend(
        "vibe",
        [_ok_result("vibe:glm-5-3", family="glm", line="glm-5-3")],
        attestation=AttestationLevel.CLI_STREAM,
    )

    outcome = Dispatcher({"agy": agy, "vibe": vibe}).dispatch(
        _task(
            primary=primary,
            required_independence=IndependenceLevel.FAMILY,
            prefer_family_independence=False,
        ),
        [c_line, c_fam],
    )

    assert outcome.ok is True
    assert outcome.ref == "vibe:glm-5-3"
    assert outcome.independence is IndependenceLevel.FAMILY
    assert agy.requests == []
    assert [(a.ref, a.status, a.skipped_reason, a.independence) for a in outcome.attempts] == [
        ("agy:gemini-4-argon", None, "NOT_INDEPENDENT", IndependenceLevel.LINE),
        ("vibe:glm-5-3", DispatchStatus.OK, "", IndependenceLevel.FAMILY),
    ]


def test_reserve_tier_is_filtered_by_independence_too() -> None:
    primary = AttestedModel(
        family="gemini",
        line="gemini-4-neon",
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    c_active = _candidate("agy:gemini-4-argon", family="gemini", line="gemini-4-argon", eligibility=Eligibility.ACTIVE)
    c_reserve_same = _candidate("codex:gemini-4-neon", family="gemini", line="gemini-4-neon", eligibility=Eligibility.RESERVE)
    c_reserve_fam = _candidate("codex:gpt-5", family="gpt", line="gpt-5", eligibility=Eligibility.RESERVE)

    agy = FakeBackend(
        "agy",
        [DispatchResult(status=DispatchStatus.QUOTA_EXHAUSTED, requested_model="agy:gemini-4-argon")],
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    codex = FakeBackend(
        "codex",
        [_ok_result("codex:gpt-5", family="gpt", line="gpt-5")],
        attestation=AttestationLevel.CLI_STREAM,
    )

    outcome = Dispatcher({"agy": agy, "codex": codex}).dispatch(
        _task(
            primary=primary,
            required_independence=IndependenceLevel.LINE,
            allow_reserve=True,
            prefer_family_independence=False,
        ),
        [c_active, c_reserve_same, c_reserve_fam],
    )

    assert outcome.ok is True
    assert outcome.ref == "codex:gpt-5"
    assert [r.model_ref for r in codex.requests] == ["codex:gpt-5"]
    assert [(a.ref, a.status, a.skipped_reason) for a in outcome.attempts] == [
        ("agy:gemini-4-argon", DispatchStatus.QUOTA_EXHAUSTED, ""),
        ("codex:gemini-4-neon", None, "NOT_INDEPENDENT"),
        ("codex:gpt-5", DispatchStatus.OK, ""),
    ]


def test_primary_none_does_not_apply_the_independence_requirement() -> None:
    """Documented behaviour: without a primary there is nothing to be independent of.

    ``required_independence`` is only meaningful against ``task.primary``. With ``primary=None``
    the dispatcher cannot compute independence, so it skips no candidate for it and reports no
    independence level.
    """
    c_same = _candidate("agy:gemini-4-neon", family="gemini", line="gemini-4-neon")
    agy = FakeBackend("agy", [_ok_result("agy:gemini-4-neon")])

    outcome = Dispatcher({"agy": agy}).dispatch(
        _task(primary=None, required_independence=IndependenceLevel.FAMILY),
        [c_same],
    )

    assert outcome.ok is True
    assert outcome.ref == "agy:gemini-4-neon"
    assert outcome.independence is None
    assert outcome.attempts[0].skipped_reason == ""
    assert len(agy.requests) == 1


def test_backend_missing_and_quota_skip_and_unknown_quota() -> None:
    c_missing = _candidate("codex:gpt-5", family="gpt", line="gpt-5")
    c_low = _candidate("agy:gemini-low", family="gemini", line="gemini-low", quota_pool="Gemini Models")
    c_boundary = _candidate("agy:gemini-edge", family="gemini", line="gemini-edge", quota_pool="Edge Pool")
    c_unknown = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3", quota_pool="Unknown Pool")

    agy = FakeBackend("agy", [])
    vibe = FakeBackend("vibe", [_ok_result("vibe:glm-5-3", family="glm", line="glm-5-3")])
    quota = {
        "Gemini Models": QuotaReading(pool="Gemini Models", percent_left=3.0),
        "Edge Pool": QuotaReading(pool="Edge Pool", percent_left=5.0),
        "Unknown Pool": QuotaReading.unknown("Unknown Pool"),
    }

    dispatcher = Dispatcher({"agy": agy, "vibe": vibe}, quota=quota)
    outcome = dispatcher.dispatch(
        _task(min_quota_percent=5.0),
        [c_missing, c_low, c_boundary, c_unknown],
    )

    assert outcome.ok is True
    assert outcome.ref == "vibe:glm-5-3"
    assert agy.requests == []
    assert [(a.ref, a.status, a.skipped_reason) for a in outcome.attempts] == [
        ("codex:gpt-5", None, "BACKEND_MISSING"),
        ("agy:gemini-low", None, "QUOTA_LOW (3.0% left in 'Gemini Models')"),
        ("agy:gemini-edge", None, "QUOTA_LOW (5.0% left in 'Edge Pool')"),
        ("vibe:glm-5-3", DispatchStatus.OK, ""),
    ]


def test_quota_pool_absent_from_the_mapping_is_not_a_skip() -> None:
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3", quota_pool="Unread Pool")
    vibe = FakeBackend("vibe", [_ok_result("vibe:glm-5-3", family="glm", line="glm-5-3")])

    dispatcher = Dispatcher(
        {"vibe": vibe},
        quota={"Other Pool": QuotaReading(pool="Other Pool", percent_left=1.0)},
    )
    outcome = dispatcher.dispatch(_task(), [c1])

    assert outcome.ok is True
    assert outcome.attempts[0].skipped_reason == ""
    assert len(vibe.requests) == 1


@pytest.mark.parametrize(
    "fallback_status",
    [
        DispatchStatus.QUOTA_EXHAUSTED,
        DispatchStatus.UNAVAILABLE,
        DispatchStatus.AUTH_REQUIRED,
        DispatchStatus.MODEL_SUBSTITUTED,
    ],
)
def test_fallback_statuses_move_to_next_candidate(fallback_status: DispatchStatus) -> None:
    c1 = _candidate("agy:m1", line="m1")
    c2 = _candidate("vibe:m2", family="glm", line="m2")
    agy = FakeBackend("agy", [DispatchResult(status=fallback_status, requested_model="agy:m1")])
    vibe = FakeBackend("vibe", [_ok_result("vibe:m2", family="glm", line="m2")])

    outcome = Dispatcher({"agy": agy, "vibe": vibe}).dispatch(_task(), [c1, c2])

    assert outcome.ok is True
    assert outcome.ref == "vibe:m2"
    assert [(a.ref, a.status) for a in outcome.attempts] == [
        ("agy:m1", fallback_status),
        ("vibe:m2", DispatchStatus.OK),
    ]


@pytest.mark.parametrize(
    "stop_status",
    [
        DispatchStatus.FAILED,
        DispatchStatus.TIMEOUT,
        DispatchStatus.POLICY_DENIED,
    ],
)
def test_non_fallback_statuses_stop_immediately(stop_status: DispatchStatus) -> None:
    c1 = _candidate("agy:m1", line="m1")
    c2 = _candidate("vibe:m2", family="glm", line="m2")
    agy = FakeBackend("agy", [DispatchResult(status=stop_status, requested_model="agy:m1")])
    vibe = FakeBackend("vibe", [_ok_result("vibe:m2", family="glm", line="m2")])

    outcome = Dispatcher({"agy": agy, "vibe": vibe}).dispatch(_task(), [c1, c2])

    assert outcome.ok is False
    assert outcome.ref is None
    assert outcome.result is not None
    assert outcome.result.status is stop_status
    assert vibe.requests == []
    assert len(outcome.attempts) == 1


def test_schema_retry_once_for_non_native_backend_then_accepted() -> None:
    schema = {
        "type": "object",
        "required": ["count"],
        "properties": {"count": {"type": "integer"}},
    }
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    vibe = FakeBackend(
        "vibe",
        [
            _ok_result("vibe:glm-5-3", family="glm", line="glm-5-3", structured_output={"count": "bad"}),
            _ok_result("vibe:glm-5-3", family="glm", line="glm-5-3", structured_output={"count": 3}),
        ],
        native_schema_output=False,
    )

    outcome = Dispatcher({"vibe": vibe}).dispatch(_task(json_schema=schema), [c1])

    assert outcome.ok is True
    assert outcome.ref == "vibe:glm-5-3"
    assert len(vibe.requests) == 2
    assert "$.count: expected integer" in vibe.requests[1].prompt
    assert outcome.attempts[0].retried_for_schema is True
    assert outcome.attempts[0].schema_errors == ()
    # The first-pass errors are kept even though the retry produced a valid answer.
    assert outcome.attempts[0].first_schema_errors == ("$.count: expected integer",)


def test_schema_retry_once_still_invalid_stops_without_fallback() -> None:
    schema = {
        "type": "object",
        "required": ["count"],
        "properties": {"count": {"type": "integer"}},
    }
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    c2 = _candidate("agy:gemini-4-neon", family="gemini", line="gemini-4-neon")
    vibe = FakeBackend(
        "vibe",
        [
            _ok_result("vibe:glm-5-3", family="glm", line="glm-5-3", structured_output=None),
            _ok_result("vibe:glm-5-3", family="glm", line="glm-5-3", structured_output={"count": True}),
        ],
        native_schema_output=False,
    )
    agy = FakeBackend("agy", [_ok_result("agy:gemini-4-neon")])

    outcome = Dispatcher({"vibe": vibe, "agy": agy}).dispatch(_task(json_schema=schema), [c1, c2])

    assert outcome.ok is False
    assert outcome.result is not None
    assert outcome.result.status is DispatchStatus.SCHEMA_INVALID
    assert len(vibe.requests) == 2
    assert agy.requests == []
    assert outcome.attempts[0].retried_for_schema is True
    assert outcome.attempts[0].schema_errors == ("$.count: expected integer",)
    assert outcome.attempts[0].first_schema_errors == ("$: structured_output is missing",)


def test_schema_retry_returning_non_ok_status_ends_as_schema_invalid_and_stops() -> None:
    schema = {
        "type": "object",
        "required": ["count"],
        "properties": {"count": {"type": "integer"}},
    }
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    c2 = _candidate("agy:gemini-4-neon", family="gemini", line="gemini-4-neon")
    vibe = FakeBackend(
        "vibe",
        [
            _ok_result("vibe:glm-5-3", family="glm", line="glm-5-3", structured_output={"count": "bad"}),
            DispatchResult(
                status=DispatchStatus.UNAVAILABLE,
                requested_model="vibe:glm-5-3",
                error_message="connection reset",
            ),
        ],
        native_schema_output=False,
    )
    agy = FakeBackend("agy", [])

    outcome = Dispatcher({"vibe": vibe, "agy": agy}).dispatch(_task(json_schema=schema), [c1, c2])

    assert outcome.ok is False
    assert outcome.result is not None
    # A transport failure on the retry does not turn an invalid answer into a fallback case.
    assert outcome.result.status is DispatchStatus.SCHEMA_INVALID
    assert outcome.result.error_message == "connection reset"
    assert len(vibe.requests) == 2
    assert agy.requests == []
    assert outcome.attempts[0].retried_for_schema is True
    assert outcome.attempts[0].schema_errors == ("$.count: expected integer",)
    assert outcome.attempts[0].first_schema_errors == ("$.count: expected integer",)
    assert outcome.reason == "stopped on SCHEMA_INVALID from vibe:glm-5-3"


def test_native_schema_invalid_stops_without_retry_or_fallback() -> None:
    schema = {
        "type": "object",
        "required": ["count"],
        "properties": {"count": {"type": "integer"}},
    }
    c1 = _candidate("codex:gpt-5", family="gpt", line="gpt-5")
    c2 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    codex = FakeBackend(
        "codex",
        [_ok_result("codex:gpt-5", family="gpt", line="gpt-5", structured_output={"count": "nope"})],
        native_schema_output=True,
    )
    vibe = FakeBackend("vibe", [_ok_result("vibe:glm-5-3", family="glm", line="glm-5-3")])

    outcome = Dispatcher({"codex": codex, "vibe": vibe}).dispatch(_task(json_schema=schema), [c1, c2])

    assert outcome.ok is False
    assert outcome.result is not None
    assert outcome.result.status is DispatchStatus.SCHEMA_INVALID
    assert len(codex.requests) == 1
    assert vibe.requests == []
    assert outcome.attempts[0].retried_for_schema is False
    assert outcome.attempts[0].schema_errors == ("$.count: expected integer",)
    assert outcome.attempts[0].first_schema_errors == ()


def test_observed_model_independence_failure_falls_back_as_model_substituted() -> None:
    primary = AttestedModel(
        family="gemini",
        line="gemini-4-neon",
        attestation=AttestationLevel.RUNTIME_ATTESTED,
    )
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    c2 = _candidate("vibe:deepseek-v3", family="deepseek", line="deepseek-v3")

    # c1 silently ran the primary's model line instead of glm-5-3.
    vibe = FakeBackend(
        "vibe",
        [
            _ok_result(
                "vibe:glm-5-3",
                family="gemini",
                line="gemini-4-neon",
                attestation=AttestationLevel.CLI_STREAM,
            ),
            _ok_result(
                "vibe:deepseek-v3",
                family="deepseek",
                line="deepseek-v3",
                attestation=AttestationLevel.CLI_STREAM,
            ),
        ],
        attestation=AttestationLevel.CLI_STREAM,
    )

    outcome = Dispatcher({"vibe": vibe}).dispatch(
        _task(primary=primary, required_independence=IndependenceLevel.LINE),
        [c1, c2],
    )

    assert outcome.ok is True
    assert outcome.ref == "vibe:deepseek-v3"
    assert outcome.independence is IndependenceLevel.FAMILY
    assert [(a.ref, a.status, a.independence) for a in outcome.attempts] == [
        ("vibe:glm-5-3", DispatchStatus.MODEL_SUBSTITUTED, IndependenceLevel.NONE),
        ("vibe:deepseek-v3", DispatchStatus.OK, IndependenceLevel.FAMILY),
    ]


def test_observed_line_mismatch_is_model_substituted_without_a_primary() -> None:
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    c2 = _candidate("vibe:deepseek-v3", family="deepseek", line="deepseek-v3")
    vibe = FakeBackend(
        "vibe",
        [
            # Another line answered than the one requested.
            _ok_result("vibe:glm-5-3", family="glm", line="glm-5-4"),
            _ok_result("vibe:deepseek-v3", family="deepseek", line="deepseek-v3"),
        ],
    )

    outcome = Dispatcher({"vibe": vibe}).dispatch(_task(primary=None), [c1, c2])

    assert outcome.ok is True
    assert outcome.ref == "vibe:deepseek-v3"
    assert [(a.ref, a.status) for a in outcome.attempts] == [
        ("vibe:glm-5-3", DispatchStatus.MODEL_SUBSTITUTED),
        ("vibe:deepseek-v3", DispatchStatus.OK),
    ]


def test_empty_observed_line_is_not_a_substitution() -> None:
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    vibe = FakeBackend("vibe", [_ok_result("vibe:glm-5-3", family="glm", line="")])

    outcome = Dispatcher({"vibe": vibe}).dispatch(_task(), [c1])

    assert outcome.ok is True
    assert outcome.attempts[0].status is DispatchStatus.OK


def test_observed_line_is_compared_in_canonical_form() -> None:
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    # Another spelling and an effort suffix of the same line are not a substitution.
    vibe = FakeBackend("vibe", [_ok_result("vibe:glm-5-3", family="glm", line="GLM-5.3-high")])

    outcome = Dispatcher({"vibe": vibe}).dispatch(_task(), [c1])

    assert outcome.ok is True
    assert outcome.attempts[0].status is DispatchStatus.OK


def test_a_display_name_as_the_observed_line_is_a_substitution() -> None:
    """The check compares canonical lines of slugs. A display name (agy's drifted names included) is never accepted
    as the requested line, so display-name drift can never make another line look like the requested one."""
    c1 = _candidate("agy:gemini-4-hydrogen-medium", line="gemini-4-hydrogen")
    agy = FakeBackend("agy", [_ok_result("agy:gemini-4-hydrogen-medium", family="gemini",
                                         line="Gemini Hydrogen (Medium)")])

    outcome = Dispatcher({"agy": agy}).dispatch(_task(primary=None), [c1])

    assert outcome.ok is False
    assert outcome.attempts[0].status is DispatchStatus.MODEL_SUBSTITUTED


def test_backend_raising_exception_is_caught_as_failed_and_stops() -> None:
    c1 = _candidate("agy:m1", line="m1")
    c2 = _candidate("vibe:m2", family="glm", line="m2")
    agy = FakeBackend("agy", [RuntimeError("boom with sk-1234567890abcdef1234")])
    vibe = FakeBackend("vibe", [_ok_result("vibe:m2", family="glm", line="m2")])

    outcome = Dispatcher({"agy": agy, "vibe": vibe}).dispatch(_task(), [c1, c2])

    assert outcome.ok is False
    assert outcome.result is not None
    assert outcome.result.status is DispatchStatus.FAILED
    assert "RuntimeError" in outcome.result.error_message
    assert "sk-1234567890abcdef1234" not in outcome.result.error_message
    assert vibe.requests == []


def test_backend_returning_a_non_dispatch_result_is_failed() -> None:
    c1 = _candidate("agy:m1", line="m1")
    c2 = _candidate("vibe:m2", family="glm", line="m2")
    agy = _NonResultBackend("agy")
    vibe = FakeBackend("vibe", [_ok_result("vibe:m2", family="glm", line="m2")])

    outcome = Dispatcher({"agy": agy, "vibe": vibe}).dispatch(_task(), [c1, c2])

    assert outcome.ok is False
    assert outcome.result is not None
    assert outcome.result.status is DispatchStatus.FAILED
    assert "NoneType" in outcome.result.error_message
    assert vibe.requests == []


def test_recorder_called_for_every_attempt_with_scrubbed_text_and_clock() -> None:
    secret = "sk-1234567890abcdef1234"
    c_missing = _candidate("missing:m0", line="m0")
    c_low = _candidate("agy:m1", line="m1", quota_pool="Pool A")
    c_ok = _candidate("vibe:m2", family="glm", line="m2")

    vibe = FakeBackend(
        "vibe",
        [
            _ok_result(
                "vibe:m2",
                family="glm",
                line="m2",
                error_message=f"warn {secret}",
                stderr_tail=f"stderr token={secret}",
                details={"note": f"leaked {secret}", "nested": [f"val {secret}"], "code": 200},
            )
        ],
    )
    recorded: list[tuple[DispatchTask, Candidate, DispatchResult | None, Attempt]] = []
    ticks = iter([10.0, 12.5])

    dispatcher = Dispatcher(
        {"agy": FakeBackend("agy", []), "vibe": vibe},
        quota={"Pool A": QuotaReading(pool="Pool A", percent_left=2.0)},
        recorder=lambda t, c, r, a: recorded.append((t, c, r, a)),
        clock=lambda: next(ticks),
    )
    outcome = dispatcher.dispatch(_task(), [c_missing, c_low, c_ok])

    assert outcome.ok is True
    assert len(recorded) == 3
    assert recorded[0][2] is None and recorded[0][3].skipped_reason == "BACKEND_MISSING"
    assert recorded[1][2] is None and recorded[1][3].skipped_reason == "QUOTA_LOW (2.0% left in 'Pool A')"

    rec_result = recorded[2][2]
    rec_attempt = recorded[2][3]
    assert rec_result is not None
    assert rec_attempt.duration_seconds == pytest.approx(2.5)
    assert secret not in rec_result.stderr_tail
    assert secret not in rec_result.error_message
    assert secret not in rec_result.details["note"]
    assert secret not in rec_result.details["nested"][0]
    assert rec_result.details["code"] == 200
    assert outcome.result is not None
    assert secret not in outcome.result.stderr_tail


def test_recorder_gets_scrubbed_text_and_structured_output_but_the_caller_keeps_them() -> None:
    secret = "sk-1234567890abcdef1234"
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    vibe = FakeBackend(
        "vibe",
        [
            _ok_result(
                "vibe:glm-5-3",
                family="glm",
                line="glm-5-3",
                text=f"the audited code contains {secret}",
                structured_output={"note": f"leaked {secret}", "nested": [f"val {secret}"], "count": 2},
                error_message=f"warn {secret}",
                stderr_tail=f"stderr {secret}",
                details={"note": f"leaked {secret}"},
            )
        ],
    )
    recorded: list[DispatchResult | None] = []

    outcome = Dispatcher({"vibe": vibe}, recorder=lambda t, c, r, a: recorded.append(r)).dispatch(_task(), [c1])

    assert outcome.ok is True
    assert outcome.result is not None
    # The pipeline parses text and structured output, so the caller keeps them unscrubbed.
    assert secret in outcome.result.text
    assert secret in outcome.result.structured_output["note"]
    assert secret in outcome.result.structured_output["nested"][0]
    # Everything that is stored is scrubbed in both copies.
    assert secret not in outcome.result.error_message
    assert secret not in outcome.result.stderr_tail
    assert secret not in outcome.result.details["note"]

    rec_result = recorded[0]
    assert rec_result is not None
    assert secret not in rec_result.text
    assert secret not in rec_result.structured_output["note"]
    assert secret not in rec_result.structured_output["nested"][0]
    assert rec_result.structured_output["count"] == 2
    assert secret not in rec_result.error_message
    assert secret not in rec_result.stderr_tail
    assert secret not in rec_result.details["note"]


def test_recorder_raising_does_not_change_outcome() -> None:
    c1 = _candidate("vibe:glm-5-3", family="glm", line="glm-5-3")
    vibe = FakeBackend("vibe", [_ok_result("vibe:glm-5-3", family="glm", line="glm-5-3")])

    def broken_recorder(
        _task: DispatchTask,
        _candidate: Candidate,
        _result: DispatchResult | None,
        _attempt: Attempt,
    ) -> None:
        raise OSError("disk full")

    outcome = Dispatcher({"vibe": vibe}, recorder=broken_recorder).dispatch(_task(), [c1])

    assert outcome.ok is True
    assert outcome.ref == "vibe:glm-5-3"
    assert len(outcome.attempts) == 1


def test_required_independence_is_coerced_to_the_enum() -> None:
    task = _task(required_independence="LINE")  # type: ignore[arg-type]
    assert task.required_independence is IndependenceLevel.LINE


def test_unknown_required_independence_raises_value_error_at_construction() -> None:
    with pytest.raises(ValueError):
        _task(required_independence="SIDEWAYS")  # type: ignore[arg-type]


def test_outcome_reason_reports_why_it_stopped() -> None:
    c1 = _candidate("agy:m1", line="m1")
    c2 = _candidate("vibe:m2", family="glm", line="m2")

    accepted = Dispatcher({"agy": FakeBackend("agy", [_ok_result("agy:m1", line="m1")])}).dispatch(_task(), [c1])
    assert accepted.reason == "accepted agy:m1"

    stopped = Dispatcher(
        {"agy": FakeBackend("agy", [DispatchResult(status=DispatchStatus.FAILED, requested_model="agy:m1")])}
    ).dispatch(_task(), [c1, c2])
    assert stopped.reason == "stopped on FAILED from agy:m1"

    exhausted = Dispatcher(
        {"agy": FakeBackend("agy", [DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model="agy:m1")])}
    ).dispatch(_task(), [c1])
    assert exhausted.reason == "no candidate left"


# --- escalation (ADR 0012 §7) -------------------------------------------------------------------------

def test_a_regular_task_refuses_an_escalation_candidate() -> None:
    """An ESCALATION model is never a regular candidate: the dispatcher refuses it, it does not rank it."""
    claude = FakeBackend("claude", [_ok_result("claude:opus", family="claude", line="opus")])
    candidate = _candidate("claude:opus", family="claude", line="opus", eligibility=Eligibility.ESCALATION)

    with pytest.raises(ValueError, match="does not allow escalation"):
        Dispatcher({"claude": claude}).dispatch(_task(), [candidate])
    assert claude.requests == []


def test_an_escalation_dispatch_runs_only_the_escalation_candidates() -> None:
    agy = FakeBackend("agy", [_ok_result("agy:model-a", line="model-a")])
    claude = FakeBackend("claude", [_ok_result("claude:opus", family="claude", line="opus")])

    outcome = Dispatcher({"agy": agy, "claude": claude}).dispatch(
        _task(allow_escalation=True),
        [
            _candidate("agy:model-a", line="model-a"),
            _candidate("claude:opus", family="claude", line="opus", eligibility=Eligibility.ESCALATION),
        ],
    )

    assert outcome.ok is True and outcome.ref == "claude:opus"
    assert agy.requests == []  # the regular candidate is not offered again
    assert [attempt.ref for attempt in outcome.attempts] == ["claude:opus"]


def test_an_escalation_dispatch_without_an_escalation_candidate_runs_nothing() -> None:
    agy = FakeBackend("agy", [_ok_result("agy:model-a", line="model-a")])

    outcome = Dispatcher({"agy": agy}).dispatch(
        _task(allow_escalation=True), [_candidate("agy:model-a", line="model-a")]
    )

    assert outcome.ok is False and outcome.reason == "no candidate left"
    assert agy.requests == []


def test_an_escalation_dispatch_falls_through_its_own_candidates() -> None:
    claude = FakeBackend(
        "claude",
        [
            DispatchResult(status=DispatchStatus.QUOTA_EXHAUSTED, requested_model="claude:opus"),
            _ok_result("claude:sonnet", family="claude", line="sonnet"),
        ],
    )

    outcome = Dispatcher({"claude": claude}).dispatch(
        _task(allow_escalation=True),
        [
            _candidate("claude:opus", family="claude", line="opus", eligibility=Eligibility.ESCALATION),
            _candidate("claude:sonnet", family="claude", line="sonnet", eligibility=Eligibility.ESCALATION),
        ],
    )

    assert outcome.ok is True and outcome.ref == "claude:sonnet"
    assert [request.model_ref for request in claude.requests] == ["claude:opus", "claude:sonnet"]


# --- the quota spillover (ADR 0023 §1) -------------------------------------------------------------------

def _spillover_task(**kwargs: Any) -> DispatchTask:
    return _task(**kwargs)


def test_a_spillover_candidate_runs_when_the_candidate_above_it_ran_out_of_quota() -> None:
    """Claude Code is used as soon as the Gemini window is out — not once every other model is empty."""
    agy = FakeBackend("agy", [])
    claude = FakeBackend("claude", [_ok_result("claude:opus", family="claude", line="opus")])
    outcome = Dispatcher(
        {"agy": agy, "claude": claude},
        quota={"Gemini Models": QuotaReading(pool="Gemini Models", percent_left=1.0)},
    ).dispatch(
        _spillover_task(),
        [
            _candidate("agy:gemini-4-neon-high", line="gemini-4-neon", quota_pool="Gemini Models"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
        ],
    )

    assert outcome.ok is True and outcome.ref == "claude:opus"
    assert agy.requests == []
    assert [attempt.ref for attempt in outcome.attempts] == ["agy:gemini-4-neon-high", "claude:opus"]
    assert outcome.attempts[0].skipped_reason.startswith("QUOTA_LOW")


def test_a_spillover_candidate_runs_after_a_quota_exhausted_answer() -> None:
    agy = FakeBackend("agy", [DispatchResult(status=DispatchStatus.QUOTA_EXHAUSTED, requested_model="agy:m1")])
    claude = FakeBackend("claude", [_ok_result("claude:opus", family="claude", line="opus")])

    outcome = Dispatcher({"agy": agy, "claude": claude}).dispatch(
        _spillover_task(),
        [
            _candidate("agy:m1", line="m1"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
        ],
    )

    assert outcome.ok is True and outcome.ref == "claude:opus"
    assert [request.model_ref for request in agy.requests] == ["agy:m1"]


def test_a_spillover_candidate_runs_after_the_quota_reserve_skipped_the_one_above_it() -> None:
    agy = FakeBackend("agy", [])
    claude = FakeBackend("claude", [_ok_result("claude:opus", family="claude", line="opus")])

    def reserve(task: DispatchTask, candidate: Candidate) -> str | None:
        return "QUOTA_RESERVED (verification)" if candidate.ref == "agy:m1" else None

    outcome = Dispatcher({"agy": agy, "claude": claude}, reserve=reserve).dispatch(
        _spillover_task(),
        [
            _candidate("agy:m1", line="m1"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
        ],
    )

    assert outcome.ok is True and outcome.ref == "claude:opus"
    assert outcome.attempts[0].skipped_reason.startswith("QUOTA_RESERVED")


def test_a_spillover_candidate_runs_after_the_per_job_budget_refused_the_one_above_it() -> None:
    agy = FakeBackend("agy", [])
    claude = FakeBackend("claude", [_ok_result("claude:opus", family="claude", line="opus")])

    def budget(task: DispatchTask, candidate: Candidate) -> str | None:
        return "the audit job's budget is spent" if candidate.ref == "agy:m1" else None

    outcome = Dispatcher({"agy": agy, "claude": claude}, budget=budget).dispatch(
        _spillover_task(),
        [
            _candidate("agy:m1", line="m1"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
        ],
    )

    assert outcome.ok is True and outcome.ref == "claude:opus"
    assert outcome.attempts[0].status is DispatchStatus.BUDGET_EXHAUSTED


def test_a_spillover_candidate_is_skipped_after_another_failure_and_the_walk_goes_on() -> None:
    """Never because another model merely broke: the spillover is recorded SPILLOVER_NOT_NEEDED and nothing spends it."""
    agy = FakeBackend("agy", [DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model="agy:m1")])
    claude = FakeBackend("claude", [])
    vibe = FakeBackend("vibe", [_ok_result("vibe:model-b", family="glm", line="model-b")])

    outcome = Dispatcher({"agy": agy, "claude": claude, "vibe": vibe}).dispatch(
        _spillover_task(),
        [
            _candidate("agy:m1", line="m1"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
            _candidate("vibe:model-b", family="glm", line="model-b"),
        ],
    )

    assert outcome.ok is True and outcome.ref == "vibe:model-b"
    assert claude.requests == []
    assert [attempt.ref for attempt in outcome.attempts] == ["agy:m1", "claude:opus", "vibe:model-b"]
    assert outcome.attempts[1].skipped_reason == "SPILLOVER_NOT_NEEDED"
    assert outcome.attempts[1].status is None


def test_a_spillover_candidate_is_skipped_after_an_auth_error() -> None:
    agy = FakeBackend("agy", [DispatchResult(status=DispatchStatus.AUTH_REQUIRED, requested_model="agy:m1")])
    claude = FakeBackend("claude", [])

    outcome = Dispatcher({"agy": agy, "claude": claude}).dispatch(
        _spillover_task(),
        [
            _candidate("agy:m1", line="m1"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
        ],
    )

    assert outcome.ok is False
    assert claude.requests == []
    assert outcome.attempts[-1].skipped_reason == "SPILLOVER_NOT_NEEDED"


def test_a_spillover_candidate_is_skipped_when_the_one_above_it_was_not_independent() -> None:
    """A structural skip is not a quota reason either: the spillover waits for a quota answer, not for a failure."""
    agy = FakeBackend("agy", [])
    claude = FakeBackend("claude", [_ok_result("claude:opus", family="claude", line="opus")])
    task = _spillover_task(
        primary=AttestedModel(family="gemini", line="gemini-4-neon", attestation=AttestationLevel.CLI_STREAM),
        required_independence=IndependenceLevel.FAMILY,
        prefer_family_independence=False,  # keep the routing order: the verifier would otherwise be walked first
    )

    outcome = Dispatcher({"agy": agy, "claude": claude}).dispatch(
        task,
        [
            _candidate("agy:m1", line="m1"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
        ],
    )

    assert outcome.ok is False
    assert claude.requests == []
    assert outcome.attempts[0].skipped_reason == "NOT_INDEPENDENT"
    assert outcome.attempts[1].skipped_reason == "SPILLOVER_NOT_NEEDED"


def test_a_spillover_candidate_is_skipped_when_the_candidate_above_it_has_no_backend() -> None:
    """A candidate whose backend this process does not have did not run out of quota: the spillover is not needed."""
    claude = FakeBackend("claude", [_ok_result("claude:opus", family="claude", line="opus")])

    outcome = Dispatcher({"claude": claude}).dispatch(
        _spillover_task(prefer_family_independence=False),
        [
            _candidate("nova:m1", line="m1"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
        ],
    )

    assert outcome.ok is False
    assert claude.requests == []
    assert outcome.attempts[0].skipped_reason == "BACKEND_MISSING"
    assert outcome.attempts[1].skipped_reason == "SPILLOVER_NOT_NEEDED"


def test_a_spillover_candidate_that_is_not_needed_costs_nothing() -> None:
    """The candidate above it is accepted, so the spillover is never reached and never recorded."""
    agy = FakeBackend("agy", [_ok_result("agy:m1", line="m1")])
    claude = FakeBackend("claude", [])

    outcome = Dispatcher({"agy": agy, "claude": claude}).dispatch(
        _spillover_task(),
        [
            _candidate("agy:m1", line="m1"),
            _candidate("claude:opus", family="claude", line="opus", spillover=True),
        ],
    )

    assert outcome.ok is True and outcome.ref == "agy:m1"
    assert [attempt.ref for attempt in outcome.attempts] == ["agy:m1"]
    assert claude.requests == []


def test_prompt_for_builds_the_prompt_of_each_candidate() -> None:
    """A task whose prompt depends on the candidate (a context pack for a backend without search tools)."""
    agy = FakeBackend("agy", [DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model="agy:model-a")])
    vibe = FakeBackend("vibe", [_ok_result("vibe:model-b", family="glm", line="model-b")])
    task = DispatchTask(
        task_type=TaskType.ROUTINE_VERIFICATION,
        prompt="shared prompt",
        cwd=Path("."),
        timeout_seconds=60,
        prompt_for=lambda candidate: f"shared prompt for {candidate.ref}",
    )

    outcome = Dispatcher({"agy": agy, "vibe": vibe}).dispatch(
        task,
        [_candidate("agy:model-a", line="model-a"), _candidate("vibe:model-b", family="glm", line="model-b")],
    )

    assert outcome.ok is True and outcome.ref == "vibe:model-b"
    assert [request.prompt for request in agy.requests] == ["shared prompt for agy:model-a"]
    assert [request.prompt for request in vibe.requests] == ["shared prompt for vibe:model-b"]


def test_prompt_for_is_used_for_the_schema_retry_too() -> None:
    schema = {"type": "object", "required": ["count"], "properties": {"count": {"type": "integer"}}}
    vibe = FakeBackend(
        "vibe",
        [
            _ok_result("vibe:glm-5-3", family="glm", line="glm-5-3", structured_output={"count": "bad"}),
            _ok_result("vibe:glm-5-3", family="glm", line="glm-5-3", structured_output={"count": 3}),
        ],
        native_schema_output=False,
    )
    task = DispatchTask(
        task_type=TaskType.ROUTINE_VERIFICATION,
        prompt="shared prompt",
        cwd=Path("."),
        timeout_seconds=60,
        json_schema=schema,
        prompt_for=lambda candidate: f"prompt for {candidate.ref}",
    )

    outcome = Dispatcher({"vibe": vibe}).dispatch(task, [_candidate("vibe:glm-5-3", family="glm", line="glm-5-3")])

    assert outcome.ok is True
    assert vibe.requests[0].prompt == "prompt for vibe:glm-5-3"
    assert vibe.requests[1].prompt.startswith("prompt for vibe:glm-5-3")
    assert "$.count: expected integer" in vibe.requests[1].prompt


@pytest.mark.parametrize(
    "failure_status",
    [
        DispatchStatus.FAILED,
        DispatchStatus.TIMEOUT,
    ],
)
def test_on_trial_candidate_moves_on_after_failure_and_records_attempt(
    failure_status: DispatchStatus,
) -> None:
    """A model on trial falls through on non-fallback failures and records the failed attempt (ADR 0024 §4)."""
    c1 = _candidate("agy:trial-model", line="trial-model")
    c2 = _candidate("vibe:proven-model", family="glm", line="proven-model")
    agy = FakeBackend("agy", [DispatchResult(status=failure_status, requested_model="agy:trial-model")])
    vibe = FakeBackend("vibe", [_ok_result("vibe:proven-model", family="glm", line="proven-model")])
    recorded: list[Attempt] = []

    outcome = Dispatcher(
        {"agy": agy, "vibe": vibe},
        recorder=lambda t, c, r, a: recorded.append(a),
        on_trial=lambda cand: cand.ref == "agy:trial-model",
    ).dispatch(_task(), [c1, c2])

    assert outcome.ok is True
    assert outcome.ref == "vibe:proven-model"
    assert [(a.ref, a.status) for a in outcome.attempts] == [
        ("agy:trial-model", failure_status),
        ("vibe:proven-model", DispatchStatus.OK),
    ]
    assert [(a.ref, a.status) for a in recorded] == [
        ("agy:trial-model", failure_status),
        ("vibe:proven-model", DispatchStatus.OK),
    ]


def test_on_trial_candidate_moves_on_after_schema_invalid() -> None:
    schema = {
        "type": "object",
        "required": ["count"],
        "properties": {"count": {"type": "integer"}},
    }
    c1 = _candidate("codex:trial-model", family="gpt", line="trial-model")
    c2 = _candidate("vibe:proven-model", family="glm", line="proven-model")
    codex = FakeBackend(
        "codex",
        [_ok_result("codex:trial-model", family="gpt", line="trial-model", structured_output={"count": "bad"})],
        native_schema_output=True,
    )
    vibe = FakeBackend(
        "vibe",
        [_ok_result("vibe:proven-model", family="glm", line="proven-model", structured_output={"count": 1})],
        native_schema_output=True,
    )

    outcome = Dispatcher(
        {"codex": codex, "vibe": vibe},
        on_trial=lambda cand: cand.ref == "codex:trial-model",
    ).dispatch(_task(json_schema=schema), [c1, c2])

    assert outcome.ok is True
    assert outcome.ref == "vibe:proven-model"
    assert [(a.ref, a.status) for a in outcome.attempts] == [
        ("codex:trial-model", DispatchStatus.SCHEMA_INVALID),
        ("vibe:proven-model", DispatchStatus.OK),
    ]


def test_not_on_trial_candidate_stops_on_failed_as_today() -> None:
    c1 = _candidate("agy:proven-a", line="proven-a")
    c2 = _candidate("vibe:proven-b", family="glm", line="proven-b")
    agy = FakeBackend("agy", [DispatchResult(status=DispatchStatus.FAILED, requested_model="agy:proven-a")])
    vibe = FakeBackend("vibe", [_ok_result("vibe:proven-b", family="glm", line="proven-b")])

    outcome = Dispatcher(
        {"agy": agy, "vibe": vibe},
        on_trial=lambda _cand: False,
    ).dispatch(_task(), [c1, c2])

    assert outcome.ok is False
    assert outcome.ref is None
    assert outcome.result is not None
    assert outcome.result.status is DispatchStatus.FAILED
    assert vibe.requests == []
    assert len(outcome.attempts) == 1


def test_on_trial_with_no_candidate_left_returns_last_failure() -> None:
    c1 = _candidate("agy:trial-1", line="trial-1")
    c2 = _candidate("vibe:trial-2", family="glm", line="trial-2")
    agy = FakeBackend("agy", [DispatchResult(status=DispatchStatus.FAILED, requested_model="agy:trial-1")])
    vibe = FakeBackend(
        "vibe",
        [DispatchResult(status=DispatchStatus.TIMEOUT, requested_model="vibe:trial-2", error_message="timed out")],
    )

    outcome = Dispatcher(
        {"agy": agy, "vibe": vibe},
        on_trial=lambda _cand: True,
    ).dispatch(_task(), [c1, c2])

    assert outcome.ok is False
    assert outcome.ref is None
    assert outcome.result is not None
    assert outcome.result.status is DispatchStatus.TIMEOUT
    assert outcome.result.error_message == "timed out"
    assert [(a.ref, a.status) for a in outcome.attempts] == [
        ("agy:trial-1", DispatchStatus.FAILED),
        ("vibe:trial-2", DispatchStatus.TIMEOUT),
    ]


def test_on_trial_raising_callback_counts_as_not_on_trial() -> None:
    c1 = _candidate("agy:m1", line="m1")
    c2 = _candidate("vibe:m2", family="glm", line="m2")
    agy = FakeBackend("agy", [DispatchResult(status=DispatchStatus.FAILED, requested_model="agy:m1")])
    vibe = FakeBackend("vibe", [_ok_result("vibe:m2", family="glm", line="m2")])

    def _boom(_cand: Candidate) -> bool:
        raise RuntimeError("db unavailable")

    outcome = Dispatcher({"agy": agy, "vibe": vibe}, on_trial=_boom).dispatch(_task(), [c1, c2])

    assert outcome.ok is False
    assert outcome.result is not None
    assert outcome.result.status is DispatchStatus.FAILED
    assert vibe.requests == []
    assert len(outcome.attempts) == 1


def test_the_last_schema_errors_are_those_of_the_attempt_that_ran() -> None:
    """A skipped candidate after an invalid answer must not hide why the work failed (ADR 0024 §4)."""
    from agi_maestro.dispatcher import Attempt, last_schema_errors

    ran = Attempt(ref="vibe:a", status=DispatchStatus.SCHEMA_INVALID, schema_errors=("missing required property",))
    skipped = Attempt(ref="agy:b", status=None, skipped_reason="NO_BACKEND")
    assert last_schema_errors((ran, skipped)) == "missing required property"
    assert last_schema_errors((skipped,)) == "" == last_schema_errors(())
