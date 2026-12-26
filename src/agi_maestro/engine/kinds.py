"""The Engine's job kinds: a registry from a kind name to the handler that runs it (ADR 0015 §2).

A handler is ``handler(ctx) -> HandlerResult``. ``ctx`` gives the job row, ``set_step``, ``is_cancel_requested()``,
the database path and the data directory, plus the handler's ``sleep`` (injectable, so a test never waits). A handler
never writes the job's state itself: it returns one of the four results, and the ``_job`` child writes it with the
matching function of :mod:`agi_maestro.engine.jobs`. Work that must follow that write is returned as the result's
``follow_up``, which the child runs only after ``complete`` succeeded.

This step registers one internal kind, ``selftest``. It exists for the tests and for the phase 6 gate, and it is not
shown in normal help.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import redaction
from agi_maestro.telemetry import write_console

OUTCOME_SUCCEEDED = "succeeded"
OUTCOME_FAILED = "failed"
OUTCOME_WAITING = "waiting"
OUTCOME_NEEDS_ATTENTION = "needs_attention"
OUTCOMES: tuple[str, ...] = (OUTCOME_SUCCEEDED, OUTCOME_FAILED, OUTCOME_WAITING, OUTCOME_NEEDS_ATTENTION)


class Cancelled(Exception):
    """The handler noticed that its job was cancelled.

    It is not an error: the handler stops where it is, and the runner marks the job ``CANCELLED`` after it killed the
    process tree. The ``_job`` child writes nothing for it.
    """


@dataclass(frozen=True)
class HandlerResult:
    """What a handler returns: exactly one of the four outcomes of ADR 0015 §2.

    ``follow_up`` is work that must happen only once the job's own state is written: the ``_job`` child calls it after
    ``complete`` succeeded, so an attempt whose write was fenced, or a job the user cancelled, never leaves a
    follow-up job behind (ADR 0015 §4).
    """

    outcome: str
    result: dict[str, Any] | None = None
    error: str | None = None
    retry: bool = False
    not_before: str | None = None
    reason: str | None = None
    command: str | None = None
    follow_up: Callable[[], None] | None = None


def succeeded(
    result: Mapping[str, Any] | None = None, *, follow_up: Callable[[], None] | None = None
) -> HandlerResult:
    """The job did its work; ``result`` is stored on the row, and ``follow_up`` runs after that write succeeds."""
    return HandlerResult(outcome=OUTCOME_SUCCEEDED, result=dict(result or {}), follow_up=follow_up)


def failed(error: str, retry: bool = False) -> HandlerResult:
    """The job failed; ``retry`` queues it again with a backoff while attempts remain."""
    return HandlerResult(outcome=OUTCOME_FAILED, error=str(error), retry=bool(retry))


def waiting(not_before: Any, reason: str | None = None) -> HandlerResult:
    """The job is parked until ``not_before`` (a quota park, a retry backoff, a delivery waiting for CI)."""
    return HandlerResult(outcome=OUTCOME_WAITING, not_before=str(not_before), reason=reason)


def needs_attention(reason: str, command: str | None = None) -> HandlerResult:
    """The job waits for the user, with the reason and the command to run."""
    return HandlerResult(outcome=OUTCOME_NEEDS_ATTENTION, reason=str(reason), command=command)


@dataclass
class JobContext:
    """What a handler is given: the job row, the data directory, its own step recorder, its cancellation check and
    the database path.

    ``app_home`` is the data directory the Engine gave this child (``AGI_MAESTRO_HOME``), not something derived from
    ``db_path``: ``AGI_MAESTRO_DB`` may point anywhere, so ``db_path.parent.parent`` is not the data directory.

    ``attempt`` is the attempt this child was started for (``AGI_MAESTRO_JOB_ATTEMPT``), which is what fences its
    writes: a handler that writes the job's payload itself passes it on, so a late child cannot record work the row
    no longer accepts. It is ``None`` for a context built by hand (a test, a tool), and the row's own counter is the
    fallback then.
    """

    job: dict[str, Any]
    db_path: Path
    app_home: Path
    owner: str | None = None
    attempt: int | None = None
    set_step: Callable[[str], None] = lambda step: None
    is_cancel_requested: Callable[[], bool] = lambda: False
    sleep: Callable[[float], None] = time.sleep

    @property
    def job_id(self) -> str:
        return str(self.job.get("job_id") or "")

    @property
    def kind(self) -> str:
        return str(self.job.get("kind") or "")

    @property
    def payload(self) -> dict[str, Any]:
        """The job's payload, or ``{}`` when it is missing or not a JSON object."""
        raw = self.job.get("payload_json")
        if not raw:
            return {}
        try:
            loaded = json.loads(str(raw))
        except (TypeError, ValueError):
            return {}
        return loaded if isinstance(loaded, dict) else {}


@dataclass(frozen=True)
class Handler:
    """One registered kind: its handler, its concurrency limit and its cancellation hook.

    ``max_concurrent`` is ``None`` when the kind uses the Engine's ``max_jobs``. ``on_cancelled`` is called with the
    database path and the job row once the job is ``CANCELLED``, so the kind can close what the job owned: the runner
    calls it after it killed the child's process tree, the child calls it when its own terminal write found the job
    cancelled, and the CLI calls it for a job that had no child at all. It is never called for a job that was not
    cancelled, a hook that raises never stops its caller, and a hook must be idempotent: the same cancellation can
    reach it more than once (the child and the runner both see it), and a second call must change nothing.

    The mapping may carry the ``pid`` of the child the runner killed: ``jobs.request_cancel`` clears the row's
    ``pid`` when it marks the job ``CANCELLED``, so the runner hands it over for the hook to tell the cancelled
    child's own leases from another worker's.
    """

    kind: str
    run: Callable[[JobContext], HandlerResult]
    max_concurrent: int | None = None
    on_cancelled: Callable[[Path, Mapping[str, Any]], None] | None = None


_HANDLERS: dict[str, Handler] = {}


def register(
    kind: str,
    handler: Callable[[JobContext], HandlerResult],
    *,
    max_concurrent: int | None = None,
    on_cancelled: Callable[[Path, Mapping[str, Any]], None] | None = None,
) -> Handler:
    """Register the handler of one kind, replacing an earlier registration of the same kind."""
    name = str(kind or "").strip()
    if not name:
        raise ValueError("A kind needs a name.")
    if not callable(handler):
        raise ValueError(f"The handler of '{name}' is not callable.")
    if max_concurrent is not None and int(max_concurrent) < 1:
        raise ValueError(f"The max_concurrent of '{name}' must be at least 1.")
    if on_cancelled is not None and not callable(on_cancelled):
        raise ValueError(f"The on_cancelled hook of '{name}' is not callable.")
    entry = Handler(
        kind=name,
        run=handler,
        max_concurrent=int(max_concurrent) if max_concurrent else None,
        on_cancelled=on_cancelled,
    )
    _HANDLERS[name] = entry
    return entry


def unregister(kind: str) -> None:
    """Forget one kind (a test's own kind, or a kind this build no longer runs)."""
    _HANDLERS.pop(str(kind), None)


def get(kind: str) -> Handler | None:
    """The handler of a kind, or ``None`` when nothing can run it."""
    return _HANDLERS.get(str(kind))


def kinds() -> tuple[str, ...]:
    """Every registered kind, in registration order."""
    return tuple(_HANDLERS)


def max_concurrent(kind: str) -> int | None:
    """The concurrency limit of a kind, or ``None`` when it has none of its own."""
    entry = _HANDLERS.get(str(kind))
    return entry.max_concurrent if entry is not None else None


def snapshot() -> dict[str, Handler]:
    """A copy of the registry, so a test can restore it exactly."""
    return dict(_HANDLERS)


def restore(registry: Mapping[str, Handler]) -> None:
    """Replace the registry with a copy of ``registry`` (the counterpart of :func:`snapshot`)."""
    _HANDLERS.clear()
    _HANDLERS.update(registry)


def notify_cancelled(
    db_path: Path, job: Mapping[str, Any], *, log: Callable[[str], None] | None = None
) -> None:
    """Tell the kind of a cancelled job that its work is over, so it can close what the job owned (ADR 0015 §2).

    The job is ``CANCELLED`` when this runs: the runner calls it once the child's process tree is gone, the child
    calls it when its own terminal write found the job cancelled, and the CLI calls it for a job that had no child at
    all. A kind without a hook, or a job whose kind is no longer registered, is left alone. A hook that raises is
    logged and never stops the runner, the child or the CLI: the cancellation already happened, and the job row is
    the record of it. The same cancellation can reach the hook more than once, so every hook is idempotent.
    """
    entry = _HANDLERS.get(str(job.get("kind") or ""))
    hook = entry.on_cancelled if entry is not None else None
    if hook is None:
        return
    try:
        hook(db_path, job)
    except Exception as exc:  # noqa: BLE001 - a hook never stops the runner or the CLI
        message = (
            f"on_cancelled of '{job.get('kind')}' failed for {job.get('job_id')}: "
            f"{redaction.sanitize_exception(exc)}"
        )
        if log is not None:
            log(message)
        else:
            write_console(message, error=True)


# --- the internal `selftest` kind ------------------------------------------------------------------------------------

SELFTEST_KIND = "selftest"
SELFTEST_DEFAULT_SECONDS = 1.0
SELFTEST_MAX_SECONDS = 600.0
# How often a sleeping handler looks at its cancellation flag.
CANCEL_POLL_SECONDS = 0.1


def selftest_seconds(payload: Mapping[str, Any] | None) -> float:
    """``payload.seconds``: 1 by default, never negative, at most 600."""
    raw = (payload or {}).get("seconds", SELFTEST_DEFAULT_SECONDS)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return SELFTEST_DEFAULT_SECONDS
    if value != value or value < 0:  # NaN or negative
        return 0.0
    return min(value, SELFTEST_MAX_SECONDS)


def _sleep_cancellable(ctx: JobContext, seconds: float) -> None:
    """Sleep in short slices, so a cancellation is noticed while the handler waits."""
    remaining = float(seconds)
    while remaining > 0:
        if ctx.is_cancel_requested():
            raise Cancelled(f"{ctx.job_id} was cancelled")
        slice_seconds = min(remaining, CANCEL_POLL_SECONDS)
        ctx.sleep(slice_seconds)
        remaining -= slice_seconds
    if ctx.is_cancel_requested():
        raise Cancelled(f"{ctx.job_id} was cancelled")


def selftest_handler(ctx: JobContext) -> HandlerResult:
    """The internal ``selftest`` kind: the steps ``start``, ``middle`` and ``end``, with a cancellable sleep between.

    It exists for the tests and for the phase 6 gate: it proves the queue, the lease, the child process, the step
    recording and the cancellation path without spending model quota or touching a repository.
    """
    seconds = selftest_seconds(ctx.payload)
    ctx.set_step("start")
    _sleep_cancellable(ctx, seconds)
    ctx.set_step("middle")
    _sleep_cancellable(ctx, seconds)
    ctx.set_step("end")
    return succeeded({"steps": ["start", "middle", "end"], "seconds": seconds})


register(SELFTEST_KIND, selftest_handler)
