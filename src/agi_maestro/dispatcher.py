"""Backend-agnostic model dispatcher (ADR 0011 §7).

Routes a task through ranked ``ACTIVE`` (and optionally ``RESERVE``) candidates,
enforcing pre- and post-dispatch independence, quota thresholds, JSON schema
validation with a single retry for non-native backends, fallback semantics, and
scrubbed attempt recording.

A tier is ordered first (family-first when asked, with the pre-dispatch skips kept
in the slot the candidate would have taken), then walked once. The walk stops at
the first accepted candidate, so ``DispatchOutcome.attempts`` and the recorder
follow the routing order, and a skip ranked after the accepted candidate is not
recorded.

An ``ESCALATION`` candidate (the advisor's models, ADR 0012 §7) is never a regular
candidate: a task that does not allow escalation refuses it, and a task that does
allow it runs the escalation candidates and nothing else.

A ``spillover`` candidate (ADR 0023 §1) is a regular candidate that may only run when
the candidates ranked above it in the same dispatch ran out of quota: a ``QUOTA_LOW``
skip, a ``QUOTA_RESERVED`` reserve skip, a ``BUDGET_EXHAUSTED`` refusal or a
``QUOTA_EXHAUSTED`` answer. After any other outcome of a candidate above it — a failure,
an auth error, a substitution, a structural skip — it is skipped with
``SPILLOVER_NOT_NEEDED`` and the walk goes on to the next candidate. So Claude Code is
used when the Gemini quota is out, never because another model broke.

The per-job budget (ADR 0015 §8) is a pre-dispatch gate: ``budget`` is called with the
task and the candidate before every dispatch, and a refusal is a
``DispatchStatus.BUDGET_EXHAUSTED`` attempt that is never made. The rest of the pool is
skipped with it, because the pool's usage is what crossed the limit; a candidate of
another pool is still tried, exactly as a quota-exhausted pool is skipped.

The reservation for scarce models (ADR 0016 §2) is the second pre-dispatch gate, next to
the quota skips: ``reserve`` is called with the task and the candidate, and a reason it
answers is a ``QUOTA_RESERVED`` skip of that candidate. The task's own ``budget_kind``
decides whether the pool is reserved for it; there is no translation from task types.
"""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agi_maestro import schema_check
from agi_maestro.backends.base import (
    AttestedModel,
    Backend,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    IndependenceLevel,
    ModelInfo,
    QuotaReading,
    canonical_line,
    independence,
)
from agi_maestro.model_policy import TaskType
from agi_maestro.redaction import redact_text

_INDEPENDENCE_RANK: dict[IndependenceLevel, int] = {
    IndependenceLevel.NONE: 0,
    IndependenceLevel.LINE: 1,
    IndependenceLevel.FAMILY: 2,
}


# The skip a spillover candidate gets when a candidate ranked above it did not run out of quota: it was not needed.
SPILLOVER_NOT_NEEDED = "SPILLOVER_NOT_NEEDED"

# Non-fallback failure statuses that still move on to the next candidate while a model is on trial (ADR 0024 §4).
# Policy refusals (POLICY_DENIED) and budget refusals (BUDGET_EXHAUSTED) are not model failures and never fall through.
_TRIAL_FALLBACK_STATUSES: frozenset[DispatchStatus] = frozenset({
    DispatchStatus.FAILED,
    DispatchStatus.TIMEOUT,
    DispatchStatus.SCHEMA_INVALID,
})


def last_schema_errors(attempts: Any) -> str:
    """The validation errors of the last attempt that ran, or ``""``.

    A model on trial hands over after an invalid answer (ADR 0024 §4), so the last attempt of a walk can be a skipped
    candidate that says nothing about why the work failed.
    """
    ran = [attempt for attempt in attempts if attempt.status is not None]
    return "; ".join(ran[-1].schema_errors) if ran else ""


def is_quota_status(status: "DispatchStatus | None") -> bool:
    """Whether a dispatch's answer is a quota answer: an exhausted window, or a refused budget.

    The skips before a dispatch are quota reasons too — ``QUOTA_LOW`` (the pool's reading is at or below the task's
    floor), ``QUOTA_RESERVED`` (the quota reserve) and ``BUDGET_EXHAUSTED`` (the per-job budget) — and none of them sets
    the spillover walk's "a candidate above did not run out of quota" flag, so a spillover candidate still runs after
    them (ADR 0023 §1).
    """
    return status in (DispatchStatus.QUOTA_EXHAUSTED, DispatchStatus.BUDGET_EXHAUSTED)


@dataclass(frozen=True)
class Candidate:
    ref: str                 # "vibe:glm-5-3"
    info: ModelInfo          # family, line, quota_pool
    eligibility: Eligibility # ACTIVE or RESERVE (EXCLUDED candidates are rejected up front)
    # A regular candidate that only runs when the candidates ranked above it ran out of quota (ADR 0023 §1): Claude
    # Code in the ENTRY and STANDARD tiers. The router sets it, never the backend's name.
    spillover: bool = False


@dataclass(frozen=True)
class DispatchTask:
    task_type: TaskType
    prompt: str
    cwd: Path
    timeout_seconds: int
    json_schema: Mapping[str, Any] | None = None
    read_only: bool = True
    primary: AttestedModel | None = None              # the model whose work is being checked
    required_independence: IndependenceLevel = IndependenceLevel.NONE
    prefer_family_independence: bool = True
    allow_reserve: bool = False                        # decided before routing (ADR 0011 §5)
    allow_escalation: bool = False                     # an escalation dispatch: ESCALATION candidates only (ADR 0012 §7)
    min_quota_percent: float = 5.0                     # skip a candidate whose known quota is at or below this
    # The budget kind the dispatch counts under (ADR 0015 §8), which is also the kind the reserve reads (ADR 0016
    # §2): the dispatch bridge sets it from its caller, so a task type is never translated into a kind.
    budget_kind: str | None = None
    # The prompt of one candidate, when it depends on the candidate (e.g. a context pack for a backend without
    # read-only search tools). ``prompt`` is used for every candidate when this is None.
    prompt_for: Callable[[Candidate], str] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "required_independence", IndependenceLevel(self.required_independence))

    def prompt_for_candidate(self, candidate: Candidate) -> str:
        """The prompt to send to ``candidate``: ``prompt_for`` when set, else the shared ``prompt``."""
        return self.prompt_for(candidate) if self.prompt_for is not None else self.prompt


@dataclass(frozen=True)
class Attempt:
    ref: str
    status: DispatchStatus | None   # None when skipped before dispatch
    # "NOT_INDEPENDENT", "BACKEND_MISSING", "QUOTA_LOW (...)", "QUOTA_RESERVED (...)". The skips recorded before a
    # candidate is tried are the structural ones: `quota_reserve.STRUCTURAL_SKIP_REASONS` lists them, and the
    # reserve's attribution rule ignores them (ADR 0016 §2).
    skipped_reason: str = ""
    independence: IndependenceLevel | None = None
    schema_errors: tuple[str, ...] = ()        # the final validation errors of the attempt
    first_schema_errors: tuple[str, ...] = ()  # the first answer's errors, kept when a retry replaced them
    retried_for_schema: bool = False
    duration_seconds: float = 0.0


@dataclass(frozen=True)
class DispatchOutcome:
    ok: bool
    result: DispatchResult | None      # the accepted result, or the last result when nothing was accepted
    ref: str | None                    # the accepted candidate
    independence: IndependenceLevel | None
    attempts: tuple[Attempt, ...]
    reason: str                        # one line: why it stopped (accepted / no candidate left / non-fallback status ...)


@dataclass(frozen=True)
class _PlannedAttempt:
    """One slot of a tier's final routing order: a dispatch, or a skip decided before dispatch."""

    candidate: Candidate
    backend: Backend | None
    independence: IndependenceLevel | None
    skip_reason: str = ""


def _scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {k: _scrub_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_scrub_value(v) for v in value)
    return value


def _scrub_result(result: DispatchResult) -> DispatchResult:
    """The caller's copy: the stored fields are scrubbed, ``text`` and ``structured_output`` are not.

    The pipeline parses the answer, so it keeps the unscrubbed text and structured output; only the
    recorder's copy scrubs them (see :func:`_scrub_for_record`).
    """
    return dataclasses.replace(
        result,
        error_message=redact_text(result.error_message),
        stderr_tail=redact_text(result.stderr_tail),
        details={k: _scrub_value(v) for k, v in result.details.items()},
    )


def _scrub_for_record(result: DispatchResult) -> DispatchResult:
    """The recorder's copy: text and structured output are scrubbed too (ADR 0011 §7.6)."""
    return dataclasses.replace(
        _scrub_result(result),
        text=redact_text(result.text),
        structured_output=_scrub_value(result.structured_output),
    )


def _validate_schema(schema: Mapping[str, Any], structured_output: Any) -> list[str]:
    if structured_output is None:
        return ["$: structured_output is missing"]
    return schema_check.errors(schema, structured_output)


def _schema_retry_prompt(original_prompt: str, errs: Sequence[str]) -> str:
    bullet_errors = "\n".join(f"- {err}" for err in errs)
    return (
        f"{original_prompt}\n\n"
        "Your previous response did not match the required JSON schema. "
        "Fix the following validation errors and return a corrected JSON object only:\n"
        f"{bullet_errors}\n"
    )


def _backend_name(candidate: Candidate) -> str:
    return candidate.ref.partition(":")[0]


def _family_first_key(planned: _PlannedAttempt) -> int:
    """Sort key: family-independent first, then line-independent, then the rest, stable within a rank."""
    if planned.independence is None:
        return 1
    return -_INDEPENDENCE_RANK[planned.independence]


class Dispatcher:
    """Dispatches a task across ranked model candidates with fallback and verification."""

    def __init__(
        self,
        backends: Mapping[str, Backend],
        *,
        quota: Mapping[str, QuotaReading] | None = None,
        recorder: Callable[[DispatchTask, Candidate, DispatchResult | None, Attempt], None] | None = None,
        budget: Callable[[DispatchTask, Candidate], str | None] | None = None,
        reserve: Callable[[DispatchTask, Candidate], str | None] | None = None,
        on_trial: Callable[[Candidate], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._backends: dict[str, Backend] = dict(backends)
        self._quota: dict[str, QuotaReading] = dict(quota) if quota is not None else {}
        self._recorder = recorder
        self._budget = budget
        self._reserve = reserve
        self._on_trial = on_trial
        self._clock = clock

    def _record(
        self,
        task: DispatchTask,
        candidate: Candidate,
        result: DispatchResult | None,
        attempt: Attempt,
    ) -> bool:
        """Record one attempt; ``False`` when the recorder raised, so the attempt is not in the database.

        A recorder failure never changes the outcome, but it does decide whether the budget slot may be freed: a
        dispatch that ran and could not be recorded must stay counted (ADR 0015 §8).
        """
        if self._recorder is None:
            return True
        try:
            self._recorder(task, candidate, result, attempt)
        except Exception:
            return False
        return True

    def _record_skip(
        self,
        task: DispatchTask,
        candidate: Candidate,
        reason: str,
        independence_level: IndependenceLevel | None,
        attempts: list[Attempt],
    ) -> None:
        attempt = Attempt(
            ref=candidate.ref,
            status=None,
            skipped_reason=reason,
            independence=independence_level,
        )
        attempts.append(attempt)
        self._record(task, candidate, None, attempt)

    @staticmethod
    def _safe_backend_dispatch(
        backend: Backend,
        request: DispatchRequest,
        candidate_ref: str,
    ) -> DispatchResult:
        """Run one dispatch; a raise or a non-``DispatchResult`` becomes ``FAILED`` (which does not fall back)."""
        try:
            result = backend.dispatch(request)
        except Exception as exc:
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=candidate_ref,
                error_message=redact_text(f"{type(exc).__name__}: {exc}"),
            )
        if not isinstance(result, DispatchResult):
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=candidate_ref,
                error_message=f"backend returned {type(result).__name__}, not a DispatchResult",
            )
        return result

    def _prepare_tier(
        self,
        task: DispatchTask,
        tier_candidates: Sequence[Candidate],
    ) -> list[_PlannedAttempt]:
        """Build one tier's final routing order, with the pre-dispatch skips in their slot.

        Independence is decided before dispatch. A candidate that fails it keeps the slot it would
        have taken in the order (sorted by the independence it reached) and is recorded as a skip
        when the walk reaches it, so the audit trail follows the routing order.
        """
        required_rank = _INDEPENDENCE_RANK[task.required_independence]
        planned: list[_PlannedAttempt] = []

        for candidate in tier_candidates:
            backend = self._backends.get(_backend_name(candidate))
            if backend is None:
                planned.append(_PlannedAttempt(candidate=candidate, backend=None, independence=None))
                continue
            if task.primary is None:
                # Nothing to be independent of: the requirement is not applied (documented in the tests).
                planned.append(_PlannedAttempt(candidate=candidate, backend=backend, independence=None))
                continue

            expected_model = AttestedModel(
                family=candidate.info.family,
                line=candidate.info.line,
                attestation=backend.capabilities.attestation,
            )
            expected_indep = independence(task.primary, expected_model)
            skip_reason = "NOT_INDEPENDENT" if _INDEPENDENCE_RANK[expected_indep] < required_rank else ""
            planned.append(
                _PlannedAttempt(
                    candidate=candidate,
                    backend=backend,
                    independence=expected_indep,
                    skip_reason=skip_reason,
                )
            )

        if task.prefer_family_independence:
            planned.sort(key=_family_first_key)

        return planned

    def _budget_refusal(self, task: DispatchTask, candidate: Candidate) -> Any | None:
        """The per-job budget's refusal of this dispatch, or ``None`` when it may be made (ADR 0015 §8).

        The gate is the caller's: it knows the database, the scope and the kind. It answers with a refusal object
        (``reason`` and ``to_dict()``, as :class:`agi_maestro.budget.BudgetDecision` does) or with a plain string.
        ``BudgetExhausted`` is re-raised; any other gate error fails closed so a broken check never overspends.
        """
        if self._budget is None:
            return None
        from agi_maestro import budget

        try:
            return self._budget(task, candidate)
        except budget.BudgetExhausted:
            raise
        except Exception as exc:  # noqa: BLE001 - fail closed when the budget gate itself fails
            return f"budget gate unavailable: {type(exc).__name__}: {exc}"

    def _budget_reserve(self, task: DispatchTask, candidate: Candidate) -> tuple[Any | None, Callable[[], None]]:
        """Atomically reserve one budget slot if the gate supports it, else run the plain check (fail closed)."""
        if self._budget is None:
            return None, lambda: None
        from agi_maestro import budget

        reserve_fn = getattr(self._budget, "reserve", None)
        if callable(reserve_fn):
            try:
                refusal, release = reserve_fn(task, candidate)
                return refusal, (release if callable(release) else (lambda: None))
            except budget.BudgetExhausted:
                raise
            except Exception as exc:  # noqa: BLE001 - fail closed when the budget gate itself fails
                return f"budget gate unavailable: {type(exc).__name__}: {exc}", lambda: None
        return self._budget_refusal(task, candidate), lambda: None

    def _reserve_skip_reason(self, task: DispatchTask, candidate: Candidate) -> str | None:
        """The reserve's skip of this candidate, or ``None`` when it may run (ADR 0016 §2).

        The gate is the caller's: it knows the database, the pool's samples and the kinds. A gate that raises never
        stops a dispatch: an unknown quota is not enforced, and a broken check is not a reason to starve a pass.
        """
        if self._reserve is None:
            return None
        try:
            reason = self._reserve(task, candidate)
        except Exception:  # noqa: BLE001 - a reserve that cannot be read is not enforced
            return None
        text = str(reason or "").strip()
        return text or None

    def _is_on_trial(self, candidate: Candidate) -> bool:
        """Whether ``candidate`` is on trial (ADR 0024 §4): a callback that raises counts as not on trial."""
        if self._on_trial is None:
            return False
        try:
            return bool(self._on_trial(candidate))
        except Exception:  # noqa: BLE001 - a broken trial check counts as not on trial
            return False

    def _quota_skip_reason(self, task: DispatchTask, candidate: Candidate) -> str | None:
        pool = candidate.info.quota_pool
        if pool is None:
            return None
        reading = self._quota.get(pool)
        if reading is None or not reading.is_known or reading.percent_left is None:
            return None
        if reading.percent_left <= task.min_quota_percent:
            return f"QUOTA_LOW ({reading.percent_left:.1f}% left in {pool!r})"
        return None

    def dispatch(self, task: DispatchTask, candidates: Sequence[Candidate]) -> DispatchOutcome:
        active: list[Candidate] = []
        reserve: list[Candidate] = []
        escalation: list[Candidate] = []
        for candidate in candidates:
            elig = Eligibility(candidate.eligibility)
            if elig is Eligibility.EXCLUDED:
                raise ValueError(f"Excluded candidate {candidate.ref!r} cannot be dispatched.")
            if elig is Eligibility.ESCALATION:
                if not task.allow_escalation:
                    raise ValueError(
                        f"Escalation candidate {candidate.ref!r} cannot be dispatched: the task does not allow "
                        "escalation."
                    )
                escalation.append(candidate)
                continue
            if elig is Eligibility.ACTIVE:
                active.append(candidate)
            else:
                reserve.append(candidate)

        if task.allow_escalation:
            # An escalation dispatch runs the escalation candidates and nothing else (ADR 0012 §7): they are ranked
            # after nothing, because no regular candidate is offered again.
            tiers: list[list[Candidate]] = [escalation]
        else:
            tiers = [active]
            if task.allow_reserve:
                tiers.append(reserve)

        attempts: list[Attempt] = []
        last_result: DispatchResult | None = None
        required_rank = _INDEPENDENCE_RANK[task.required_independence]
        # The pools the budget refused, with the refusal: every later candidate of one of them is skipped, because
        # the pool's usage is what crossed the limit (ADR 0015 §8).
        exhausted_pools: dict[str, str] = {}
        budget_result: DispatchResult | None = None

        for tier in tiers:
            if not tier:
                continue
            # Whether a candidate ranked above the one being walked left the dispatch for a reason that is not quota
            # (ADR 0023 §1): a spillover candidate is then not needed, and is skipped rather than spent.
            not_quota_above = False
            for planned in self._prepare_tier(task, tier):
                candidate = planned.candidate
                if planned.skip_reason:
                    not_quota_above = True
                    self._record_skip(task, candidate, planned.skip_reason, planned.independence, attempts)
                    continue

                if candidate.spillover and not_quota_above:
                    self._record_skip(
                        task, candidate, SPILLOVER_NOT_NEEDED, planned.independence, attempts
                    )
                    continue

                backend = planned.backend
                if backend is None:
                    not_quota_above = True
                    self._record_skip(task, candidate, "BACKEND_MISSING", None, attempts)
                    continue

                quota_reason = self._quota_skip_reason(task, candidate)
                if quota_reason is not None:
                    self._record_skip(task, candidate, quota_reason, planned.independence, attempts)
                    continue

                reserve_reason = self._reserve_skip_reason(task, candidate)
                if reserve_reason is not None:
                    self._record_skip(task, candidate, reserve_reason, planned.independence, attempts)
                    continue

                pool = candidate.info.quota_pool or candidate.info.backend
                if pool in exhausted_pools:
                    self._record_skip(
                        task,
                        candidate,
                        f"BUDGET_EXHAUSTED ({exhausted_pools[pool]})",
                        planned.independence,
                        attempts,
                    )
                    continue
                budget_refusal, release_budget = self._budget_reserve(task, candidate)
                if budget_refusal is not None:
                    budget_reason = str(getattr(budget_refusal, "reason", budget_refusal) or "")
                    budget_details = (
                        budget_refusal.to_dict()
                        if hasattr(budget_refusal, "to_dict")
                        else {"pool": pool, "reason": budget_reason}
                    )
                    exhausted_pools[pool] = budget_reason
                    budget_result = DispatchResult(
                        status=DispatchStatus.BUDGET_EXHAUSTED,
                        requested_model=candidate.ref,
                        error_message=budget_reason,
                        details=budget_details,
                    )
                    attempt = Attempt(
                        ref=candidate.ref,
                        status=DispatchStatus.BUDGET_EXHAUSTED,
                        skipped_reason=budget_reason,
                        independence=planned.independence,
                    )
                    attempts.append(attempt)
                    self._record(task, candidate, _scrub_for_record(budget_result), attempt)
                    last_result = budget_result
                    continue

                try:
                    attempt_start = self._clock()
                    prompt = task.prompt_for_candidate(candidate)
                    request = DispatchRequest(
                        prompt=prompt,
                        model_ref=candidate.ref,
                        cwd=task.cwd,
                        read_only=task.read_only,
                        json_schema=task.json_schema,
                        timeout_seconds=task.timeout_seconds,
                    )
                    result = self._safe_backend_dispatch(backend, request, candidate.ref)

                    schema_errs: list[str] = []
                    first_schema_errs: tuple[str, ...] = ()
                    retried_for_schema = False

                    if task.json_schema is not None and result.ok:
                        schema_errs = _validate_schema(task.json_schema, result.structured_output)
                        if schema_errs:
                            if backend.capabilities.native_schema_output:
                                result = dataclasses.replace(result, status=DispatchStatus.SCHEMA_INVALID)
                            else:
                                # The first provider request already ran: record it as its own request and release its
                                # reservation before reserving a fresh budget slot for the schema retry (ADR 0015 §8).
                                first_schema_errs = tuple(schema_errs)
                                first_duration = max(0.0, self._clock() - attempt_start)
                                first_result = dataclasses.replace(result, status=DispatchStatus.SCHEMA_INVALID)
                                first_attempt = Attempt(
                                    ref=candidate.ref,
                                    status=DispatchStatus.SCHEMA_INVALID,
                                    schema_errors=first_schema_errs,
                                    first_schema_errors=first_schema_errs,
                                    retried_for_schema=False,
                                    duration_seconds=first_duration,
                                )
                                first_recorded = self._record(
                                    task, candidate, _scrub_for_record(first_result), first_attempt
                                )
                                if first_recorded:
                                    try:
                                        release_budget()
                                    except Exception:  # noqa: BLE001 - a failed release never blocks the pass
                                        pass
                                # A first request that could not be recorded keeps its reservation counted, so the
                                # retry is refused rather than overspending the pool (ADR 0015 §8).
                                release_budget = lambda: None
                                retry_refusal, retry_release = self._budget_reserve(task, candidate)
                                if retry_refusal is not None:
                                    retry_reason = str(getattr(retry_refusal, "reason", retry_refusal) or "")
                                    retry_details = (
                                        retry_refusal.to_dict()
                                        if hasattr(retry_refusal, "to_dict")
                                        else {"pool": pool, "reason": retry_reason}
                                    )
                                    exhausted_pools[pool] = retry_reason
                                    budget_result = DispatchResult(
                                        status=DispatchStatus.BUDGET_EXHAUSTED,
                                        requested_model=candidate.ref,
                                        error_message=retry_reason,
                                        details=retry_details,
                                    )
                                    retry_attempt = Attempt(
                                        ref=candidate.ref,
                                        status=DispatchStatus.BUDGET_EXHAUSTED,
                                        skipped_reason=retry_reason,
                                        independence=planned.independence,
                                    )
                                    attempts.append(retry_attempt)
                                    self._record(task, candidate, _scrub_for_record(budget_result), retry_attempt)
                                    last_result = budget_result
                                    continue
                                release_budget = retry_release
                                retried_for_schema = True
                                retry_request = DispatchRequest(
                                    prompt=_schema_retry_prompt(prompt, schema_errs),
                                    model_ref=candidate.ref,
                                    cwd=task.cwd,
                                    read_only=task.read_only,
                                    json_schema=task.json_schema,
                                    timeout_seconds=task.timeout_seconds,
                                )
                                result = self._safe_backend_dispatch(backend, retry_request, candidate.ref)
                                if result.ok:
                                    schema_errs = _validate_schema(task.json_schema, result.structured_output)
                                    if schema_errs:
                                        result = dataclasses.replace(result, status=DispatchStatus.SCHEMA_INVALID)
                                else:
                                    # The candidate produced an invalid answer; a transport failure on the
                                    # retry does not make it a fallback case (ADR 0011 §7). The retry's
                                    # error message is kept, and the first-pass errors stay the reason.
                                    schema_errs = list(first_schema_errs)
                                    result = dataclasses.replace(result, status=DispatchStatus.SCHEMA_INVALID)

                    observed_indep: IndependenceLevel | None = None
                    if result.ok:
                        if task.primary is not None:
                            observed_indep = independence(task.primary, result.observed)
                        substituted = False
                        observed_line = canonical_line(result.observed_line)
                        # An empty observed line is not a mismatch: the attestation level already reflects it.
                        # An unknown requested line fails closed, like ``independence`` does.
                        if observed_line and observed_line != canonical_line(candidate.info.line):
                            # Another line answered than the one requested: never accepted as this model.
                            substituted = True
                        if observed_indep is not None and _INDEPENDENCE_RANK[observed_indep] < required_rank:
                            substituted = True
                        if substituted:
                            result = dataclasses.replace(result, status=DispatchStatus.MODEL_SUBSTITUTED)

                    duration = max(0.0, self._clock() - attempt_start)
                    scrubbed = _scrub_result(result)
                    attempt = Attempt(
                        ref=candidate.ref,
                        status=scrubbed.status,
                        independence=observed_indep,
                        schema_errors=tuple(schema_errs),
                        first_schema_errors=first_schema_errs,
                        retried_for_schema=retried_for_schema,
                        duration_seconds=duration,
                    )
                    attempts.append(attempt)
                    if not self._record(task, candidate, _scrub_for_record(result), attempt):
                        # The dispatch ran but could not be recorded, so nothing counts it: keep the reservation
                        # counted until it expires instead of freeing the slot for another dispatch (ADR 0015 §8).
                        release_budget = lambda: None
                finally:
                    try:
                        release_budget()
                    except Exception:  # noqa: BLE001 - a failed release never blocks the pass
                        pass

                if scrubbed.ok:
                    return DispatchOutcome(
                        ok=True,
                        result=scrubbed,
                        ref=candidate.ref,
                        independence=observed_indep,
                        attempts=tuple(attempts),
                        reason=f"accepted {candidate.ref}",
                    )

                # A failure that is not a quota answer — an unavailable CLI, an auth error, a substitution, a
                # transport failure — is what makes a spillover candidate below it unnecessary (ADR 0023 §1).
                if not is_quota_status(scrubbed.status):
                    not_quota_above = True
                last_result = scrubbed
                if scrubbed.status.falls_back or (
                    scrubbed.status in _TRIAL_FALLBACK_STATUSES and self._is_on_trial(candidate)
                ):
                    continue

                return DispatchOutcome(
                    ok=False,
                    result=scrubbed,
                    ref=None,
                    independence=None,
                    attempts=tuple(attempts),
                    reason=f"stopped on {scrubbed.status.value} from {candidate.ref}",
                )

        if budget_result is not None:
            # A refusal is a policy answer, not a transient one: it wins over "no candidate left" and over a
            # quota fallback, because waiting will not lift it (ADR 0015 §8, §10b: exit 4).
            return DispatchOutcome(
                ok=False,
                result=budget_result,
                ref=None,
                independence=None,
                attempts=tuple(attempts),
                reason=f"budget exhausted: {budget_result.error_message}",
            )
        return DispatchOutcome(
            ok=False,
            result=last_result,
            ref=None,
            independence=None,
            attempts=tuple(attempts),
            reason="no candidate left",
        )
