"""The backend interface types (ADR 0011)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from agi_maestro.backends.base import (
    AttestationLevel,
    AttestedModel,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    DispatchResult,
    DispatchStatus,
    IndependenceLevel,
    LocalUsage,
    ModelInfo,
    QuotaReading,
    canonical_line,
    independence,
)

A = AttestationLevel
_MOMENT = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)


def _m(family: str, line: str, att: AttestationLevel = A.CLI_STREAM) -> AttestedModel:
    return AttestedModel(family=family, line=line, attestation=att)


@pytest.mark.parametrize(
    ("primary", "verifier", "expected"),
    [
        (_m("gemini", "gemini-4-hydrogen", A.RUNTIME_ATTESTED), _m("deepseek", "deepseek-v4-flash"), IndependenceLevel.FAMILY),
        (_m("gemini", "gemini-4-hydrogen", A.RUNTIME_ATTESTED), _m("gemini", "gemini-4-neon", A.RUNTIME_ATTESTED), IndependenceLevel.LINE),
        (_m("deepseek", "deepseek-v4-flash"), _m("glm", "glm-5.3", A.LOCAL), IndependenceLevel.FAMILY),
        # efforts and spellings of one line are one model
        (_m("gemini", "gemini-4-neon"), _m("gemini", "Gemini-4-Neon "), IndependenceLevel.NONE),
        (_m("gemini", "gemini-4-neon-high"), _m("gemini", "gemini-4-neon-low"), IndependenceLevel.NONE),
        (_m("gemini", "agy:gemini-4-neon-high"), _m("gemini", "gemini-4-neon"), IndependenceLevel.NONE),
        (_m("glm", "glm-5.3"), _m("glm", "GLM_5-3-max"), IndependenceLevel.NONE),
        (_m("glm", "glm-5.3", A.LOCAL), _m("deepseek", "deepseek-v4", A.LOCAL), IndependenceLevel.FAMILY),
        # an unverified side never counts
        (_m("gemini", "gemini-4-neon"), _m("deepseek", "deepseek-v4-flash", A.REQUESTED_ONLY), IndependenceLevel.NONE),
        (_m("gemini", "gemini-4-neon", A.REQUESTED_ONLY), _m("glm", "glm-5.3"), IndependenceLevel.NONE),
        # unknown values fail closed
        (_m("gemini", ""), _m("glm", "glm-5.3"), IndependenceLevel.NONE),
        (_m("unknown", "x-1"), _m("glm", "glm-5.3"), IndependenceLevel.NONE),
        (_m("", "x-1"), _m("glm", "glm-5.3"), IndependenceLevel.NONE),
        (AttestedModel(family=None, line=None, attestation=A.CLI_STREAM), _m("glm", "glm-5.3"), IndependenceLevel.NONE),  # type: ignore[arg-type]
    ],
)
def test_independence(primary: AttestedModel, verifier: AttestedModel, expected: IndependenceLevel) -> None:
    assert independence(primary, verifier) is expected
    assert independence(verifier, primary) is expected


def test_canonical_line() -> None:
    assert canonical_line("agy:Gemini-4-Neon-HIGH") == "gemini-4-neon"
    assert canonical_line("glm_5.3") == "glm-5-3"
    assert canonical_line(None) == canonical_line("  ") == ""


def test_strings_are_coerced_to_enums() -> None:
    res = DispatchResult(status="OK", requested_model="x", attestation="CLI_STREAM")  # type: ignore[arg-type]
    assert res.ok and res.attestation is A.CLI_STREAM
    with pytest.raises(ValueError):
        DispatchResult(status="NOPE", requested_model="x")  # type: ignore[arg-type]
    assert AttestedModel(family="glm", line="glm-5", attestation="LOCAL").attestation is A.LOCAL  # type: ignore[arg-type]


def test_observed_side_of_a_result() -> None:
    res = DispatchResult(
        status=DispatchStatus.OK, requested_model="vibe:glm-5-3", observed_model="zai-glm-5-3",
        observed_family="glm", observed_line="glm-5-3", attestation=A.CLI_STREAM,
    )
    assert independence(_m("gemini", "gemini-4-hydrogen", A.RUNTIME_ATTESTED), res.observed) is IndependenceLevel.FAMILY
    unknown = DispatchResult(status=DispatchStatus.OK, requested_model="vibe:glm-5-3", attestation=A.CLI_STREAM)
    assert independence(_m("gemini", "gemini-4-hydrogen"), unknown.observed) is IndependenceLevel.NONE


def test_eligibility_row_fails_closed() -> None:
    row = EligibilityRow(ref="codex:gpt-5")
    assert row.state is Eligibility.EXCLUDED and row.reason is EligibilityReason.UNMEASURED
    assert EligibilityRow(ref="vibe:glm-5-3", state="ACTIVE", reason=None).state is Eligibility.ACTIVE  # type: ignore[arg-type]
    assert EligibilityRow(ref="codex:gpt-5", state=Eligibility.RESERVE, reason="QUOTA_TOO_SMALL").reason is EligibilityReason.QUOTA_TOO_SMALL  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        EligibilityRow(ref="codex:gpt-5", state=Eligibility.RESERVE, reason=None)


def test_only_requested_only_is_not_attested() -> None:
    assert [lvl for lvl in A if not lvl.counts_for_independence] == [A.REQUESTED_ONLY]


def test_fallback_statuses() -> None:
    falls_back = {s for s in DispatchStatus if s.falls_back}
    assert falls_back == {
        DispatchStatus.QUOTA_EXHAUSTED,
        DispatchStatus.UNAVAILABLE,
        DispatchStatus.MODEL_UNAVAILABLE,
        DispatchStatus.AUTH_REQUIRED,
        DispatchStatus.MODEL_SUBSTITUTED,
    }


def test_result_defaults_fail_closed() -> None:
    res = DispatchResult(status=DispatchStatus.FAILED, requested_model="vibe:glm-5-3")
    assert not res.ok
    assert res.attestation is A.REQUESTED_ONLY
    ok = DispatchResult(status=DispatchStatus.OK, requested_model="x", input_tokens=3, output_tokens=4, thinking_tokens=5)
    assert ok.ok and ok.total_tokens == 12


def test_quota_unknown() -> None:
    q = QuotaReading.unknown("Included API", source="vibe")
    assert not q.is_known and q.pool == "Included API"
    assert QuotaReading(pool="Gemini Models", percent_left=0.0).is_known
    for bad in (-1.0, 100.5):
        with pytest.raises(ValueError):
            QuotaReading(pool="p", percent_left=bad)


def test_model_info_backend() -> None:
    info = ModelInfo(ref="vibe:zai-glm-5-3-flash", provider_model_id="glm-5.3-flash", family="glm", line="glm-5.3-flash")
    assert info.backend == "vibe"
    for bad in ("gemini-4-hydrogen", ":x", "agy:", "AGY:x"):
        with pytest.raises(ValueError):
            ModelInfo(ref=bad, provider_model_id="x", family="gemini", line="x")


def test_backend_is_abstract() -> None:
    with pytest.raises(TypeError):
        Backend()  # type: ignore[abstract]

    class Fake(Backend):
        name = "fake"

        @property
        def capabilities(self) -> Capabilities:
            return Capabilities(read_only_mode=True, native_schema_output=False, read_only_search=False, attestation=A.CLI_STREAM)

        def discover(self) -> Discovery:
            return Discovery(backend=self.name, installed=False)

        def list_models(self) -> list[ModelInfo]:
            return []

        def read_quota(self) -> list[QuotaReading]:
            return [QuotaReading.unknown("pool")]

        def dispatch(self, request: DispatchRequest) -> DispatchResult:
            return DispatchResult(status=DispatchStatus.UNAVAILABLE, requested_model=request.model_ref)

    fake = Fake()
    res = fake.dispatch(DispatchRequest(prompt="p", model_ref="fake:m", cwd=Path(".")))
    assert res.status.falls_back and not fake.discover().installed


def test_the_default_readers_answer_nothing() -> None:
    """A backend whose refs are exact ids has nothing to resolve, and one that keeps no local records counts nothing."""

    class Fake(Backend):
        name = "fake"

        @property
        def capabilities(self) -> Capabilities:
            return Capabilities(read_only_mode=True, native_schema_output=False, read_only_search=False,
                                attestation=A.REQUESTED_ONLY)

        def discover(self) -> Discovery:
            return Discovery(backend=self.name, installed=True)

        def list_models(self) -> list[ModelInfo]:
            return []

        def read_quota(self) -> list[QuotaReading]:
            return []

        def dispatch(self, request: DispatchRequest) -> DispatchResult:
            return DispatchResult(status=DispatchStatus.OK, requested_model=request.model_ref)

    fake = Fake()
    assert Fake.alias_refs is False
    assert fake.resolve_model_ids(["fake:model-1"]) == {}
    assert fake.local_usage({"Gemini Models": _MOMENT}) == []


def test_local_usage_defaults_to_a_complete_reading_of_nothing() -> None:
    usage = LocalUsage(pool="Gemini Models")
    assert (usage.tokens, usage.calls, usage.sessions) == (0, 0, 0)
    assert usage.newest_at is None and usage.complete is True
