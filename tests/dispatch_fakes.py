"""Shared test fakes and dispatcher wiring for pipeline tests (ADR 0011 §7/§8).

Provides ``FakeBackend``, ``PromptBackend``, ``install_dispatcher``, ``add_routing_table`` and ``add_snapshot`` so
pipeline tests can exercise the backend-agnostic ``Dispatcher`` path without touching any real agent CLI. Every
pipeline step now runs on that path (ADR 0011 §8), so this is the one fake the pipeline tests share.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

from agi_maestro.backends import registry as backend_registry
from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AttestationLevel,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
    WriteMode,
    canonical_line,
)
from agi_maestro.db import connect, initialize
from agi_maestro.discovery import HostFacts, Snapshot, save_snapshot
from agi_maestro.model_registry import (
    RoutingTable,
    RoutingTier,
    current_host_app,
    model_family,
    model_line,
    qualify_model,
    validate_routing_table,
)

DEFAULT_ENTRY = "agy:gemini-4-hydrogen-medium"
DEFAULT_PRIMARY = "agy:gemini-4-hydrogen-high"
DEFAULT_CRITICAL = "agy:gemini-4-argon-medium"
DEFAULT_CATASTROPHIC = "agy:gemini-4-argon-high"
DEFAULT_VERIFIER = "vibe:glm-5-3"

# Default valid v2 routing table: a gemini-family primary and a glm-family verifier in every tier.
DEFAULT_V2_TABLE: dict[str, list[str]] = {
    "ENTRY": [DEFAULT_ENTRY, DEFAULT_VERIFIER],
    "STANDARD": [DEFAULT_PRIMARY, DEFAULT_VERIFIER],
    "CRITICAL": [DEFAULT_VERIFIER, DEFAULT_CRITICAL],
    "CATASTROPHIC": [DEFAULT_VERIFIER, DEFAULT_CATASTROPHIC],
}

DEFAULT_SESSION = "11111111-2222-4333-8444-555555555555"

ScriptedItem = DispatchResult | dict[str, Any] | Callable[[DispatchRequest], DispatchResult | dict[str, Any]]


def _default_attestation(name: str) -> AttestationLevel:
    return AttestationLevel.CLI_STREAM if name == "vibe" else AttestationLevel.RUNTIME_ATTESTED


def _default_read_only_search(name: str) -> bool:
    return name != "vibe"


def _default_native_schema_output(name: str) -> bool:
    return name != "vibe"


def make_result(
    ref: str,
    *,
    family: str | None = None,
    line: str | None = None,
    payload: dict[str, Any] | None = None,
    status: DispatchStatus = DispatchStatus.OK,
    attestation: AttestationLevel | None = None,
    session_id: str | None = DEFAULT_SESSION,
    error_message: str = "",
    retry_after_seconds: int | None = None,
) -> DispatchResult:
    """Build a ``DispatchResult`` with consistent observed-model metadata.

    A non-OK result reports no observed model, family or line: nothing answered, so nothing may look attested.
    """
    ok = status is DispatchStatus.OK
    backend_name = ref.partition(":")[0].strip().lower()
    resolved_family = family if family is not None else model_family(ref)
    resolved_line = line if line is not None else canonical_line(ref)
    resolved_attestation = attestation if attestation is not None else _default_attestation(backend_name)
    return DispatchResult(
        status=status,
        requested_model=ref,
        observed_model=ref if ok else None,
        observed_family=resolved_family if ok else UNKNOWN_FAMILY,
        observed_line=resolved_line if ok else "",
        attestation=resolved_attestation,
        text=json.dumps(payload) if payload is not None else "",
        structured_output=payload,
        input_tokens=10 if ok else 0,
        output_tokens=20 if ok else 0,
        session_id=session_id if ok else None,
        error_message=error_message,
        retry_after_seconds=retry_after_seconds,
    )


class FakeBackend(Backend):
    """Scripted ``Backend``: records every request and answers with the next scripted result.

    Each scripted item may be:
    - a ``DispatchResult`` (returned directly),
    - a ``dict`` payload (wrapped as ``DispatchStatus.OK`` with ``structured_output``, observed model/family/line
      derived from ``request.model_ref``, the backend's attestation level, and a distinct ``session_id`` per call), or
    - a callable ``(DispatchRequest) -> DispatchResult | dict``.
    """

    def __init__(
        self,
        name: str = "agy",
        results: Sequence[ScriptedItem] | None = None,
        *,
        read_only_mode: bool = True,
        read_only_search: bool | None = None,
        attestation: AttestationLevel | None = None,
        native_schema_output: bool | None = None,
        write_mode: WriteMode = WriteMode.NONE,
        repeat_last: bool = False,
        session_prefix: str | None = None,
        local: bool = False,
    ) -> None:
        self.name = name
        resolved_attestation = attestation if attestation is not None else _default_attestation(name)
        resolved_search = read_only_search if read_only_search is not None else _default_read_only_search(name)
        resolved_schema = (
            native_schema_output if native_schema_output is not None else _default_native_schema_output(name)
        )
        self._caps = Capabilities(
            read_only_mode=read_only_mode,
            native_schema_output=resolved_schema,
            read_only_search=resolved_search,
            attestation=resolved_attestation,
            write_mode=write_mode,
            local=local,
        )
        self._results: list[ScriptedItem] = list(results or [])
        self._repeat_last = repeat_last
        self._session_prefix = session_prefix or f"conv-{name}"
        self._counter = 0
        self._lock = threading.Lock()
        self.requests: list[DispatchRequest] = []

    @property
    def capabilities(self) -> Capabilities:
        return self._caps

    def discover(self) -> Discovery:
        return Discovery(backend=self.name, installed=True)

    def list_models(self) -> list[ModelInfo]:
        return []

    def read_quota(self) -> list[QuotaReading]:
        return []

    def _next_session_id(self) -> str:
        self._counter += 1
        return f"{self._session_prefix}-{self._counter:04d}"

    def _materialize(self, item: ScriptedItem, request: DispatchRequest, session_id: str) -> DispatchResult:
        value = item(request) if callable(item) else item
        if isinstance(value, DispatchResult):
            return value
        if isinstance(value, dict):
            return make_result(
                request.model_ref,
                payload=value,
                attestation=self._caps.attestation,
                session_id=session_id,
            )
        raise TypeError(f"FakeBackend {self.name!r} scripted item must produce DispatchResult or dict, got {type(value)!r}.")

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        with self._lock:
            self.requests.append(request)
            if not self._results:
                raise AssertionError(f"FakeBackend {self.name!r} has no scripted answer left.")
            item = self._results[0] if (self._repeat_last and len(self._results) == 1) else self._results.pop(0)
            session_id = self._next_session_id()
        return self._materialize(item, request, session_id)


class PromptBackend(FakeBackend):
    """Scripted backend that answers by prompt: the first marker found in the prompt picks the result.

    Lens passes run in parallel, so a queue hands answers out in completion order; keying the answer on the pass
    marker keeps each pass deterministic.
    """

    def __init__(self, name: str, answers: Mapping[str, ScriptedItem], **kwargs: Any) -> None:
        super().__init__(name, **kwargs)
        self._answers: dict[str, ScriptedItem] = dict(answers)

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        with self._lock:
            self.requests.append(request)
            session_id = self._next_session_id()
        for marker, item in self._answers.items():
            if marker in request.prompt:
                return self._materialize(item, request, session_id)
        raise AssertionError(f"PromptBackend {self.name!r} has no answer for this prompt.")


def vibe_backend(
    results: Sequence[ScriptedItem] | None = None,
    *,
    read_only_mode: bool = True,
    read_only_search: bool = False,
    native_schema_output: bool = False,
    write_mode: WriteMode = WriteMode.NONE,
    repeat_last: bool = False,
    session_prefix: str | None = None,
) -> FakeBackend:
    return FakeBackend(
        "vibe",
        results,
        read_only_mode=read_only_mode,
        read_only_search=read_only_search,
        attestation=AttestationLevel.CLI_STREAM,
        native_schema_output=native_schema_output,
        write_mode=write_mode,
        repeat_last=repeat_last,
        session_prefix=session_prefix,
    )


def agy_backend(
    results: Sequence[ScriptedItem] | None = None,
    *,
    read_only_mode: bool = True,
    read_only_search: bool = True,
    native_schema_output: bool = True,
    write_mode: WriteMode = WriteMode.NONE,
    repeat_last: bool = False,
    session_prefix: str | None = None,
) -> FakeBackend:
    return FakeBackend(
        "agy",
        results,
        read_only_mode=read_only_mode,
        read_only_search=read_only_search,
        attestation=AttestationLevel.RUNTIME_ATTESTED,
        native_schema_output=native_schema_output,
        write_mode=write_mode,
        repeat_last=repeat_last,
        session_prefix=session_prefix,
    )


def add_routing_table(
    db_path: Path,
    assignments: Mapping[str, Sequence[str]],
    *,
    engine: str | None = "v2",
    version_id: str = "RT-test-v2",
    replace: bool = True,
    validate: bool = True,
) -> None:
    """Store and activate a routing table in SQLite; validates v2 tables under ``validate_routing_table``.

    A fresh database is initialized first, so a test can install a table before anything else touched the file.
    """
    initialize(db_path)
    normalised = {str(tier): [qualify_model(ref) for ref in refs] for tier, refs in assignments.items()}
    if validate:
        rt = RoutingTable(
            host=current_host_app(),
            version=version_id,
            source="APPROVED",
            assignments={RoutingTier(tier): tuple(refs) for tier, refs in normalised.items()},
            engine=engine or "",
        )
        validate_routing_table(rt)
    evidence = {"engine": engine} if engine else {}
    with connect(db_path) as conn:
        if replace:
            conn.execute("DELETE FROM routing_table_versions")
        conn.execute(
            """INSERT INTO routing_table_versions(
                   version_id, host, status, assignments_json, evidence_json,
                   created_at, decided_at, decided_by
               ) VALUES(?, ?, 'ACTIVE', ?, ?, 't', 't', 'tester')""",
            (version_id, current_host_app(), json.dumps(normalised), json.dumps(evidence)),
        )
        conn.commit()


def add_snapshot(
    db_path: Path,
    models: Sequence[tuple[str, str, str]],
    *,
    reserve: Sequence[tuple[str, str, str]] | None = None,
    escalation: Sequence[tuple[str, str, str]] | None = None,
    quota: Sequence[tuple[str, QuotaReading]] | None = None,
) -> None:
    """Store one discovery snapshot of ``(ref, family, line)`` triples.

    ``models`` are ``ACTIVE``; ``reserve`` and ``escalation`` add ``RESERVE`` and ``ESCALATION`` rows (ADR 0011 §5,
    ADR 0012 §7).
    """
    active = [
        ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line)
        for ref, family, line in models
    ]
    reserved = [
        ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line)
        for ref, family, line in (reserve or [])
    ]
    escalated = [
        ModelInfo(ref=ref, provider_model_id=ref.partition(":")[2], family=family, line=line)
        for ref, family, line in (escalation or [])
    ]
    save_snapshot(
        db_path,
        Snapshot(
            taken_at="2026-11-27T00:00:00.000000Z",
            host=HostFacts(os="linux", cpu_count=1, memory_bytes=1),
            models=active + reserved + escalated,
            eligibility=[EligibilityRow(ref=info.ref, state=Eligibility.ACTIVE) for info in active]
            + [
                EligibilityRow(ref=info.ref, state=Eligibility.RESERVE, reason=EligibilityReason.QUOTA_TOO_SMALL)
                for info in reserved
            ]
            + [
                EligibilityRow(
                    ref=info.ref, state=Eligibility.ESCALATION, reason=EligibilityReason.ADVISOR_ESCALATION
                )
                for info in escalated
            ],
            quota=list(quota or []),
        ),
    )


def clear_snapshots(db_path: Path) -> None:
    """Remove every stored discovery snapshot, so a pipeline step sees "no snapshot" (ADR 0011 §8)."""
    initialize(db_path)
    with connect(db_path) as conn:
        for table in ("discovery_models", "discovery_quota", "model_eligibility", "discovery_backends",
                      "discovery_snapshots"):
            conn.execute(f"DELETE FROM {table}")
        conn.commit()


def _models_from_table(assignments: Mapping[str, Sequence[str]]) -> list[tuple[str, str, str]]:
    seen: set[str] = set()
    out: list[tuple[str, str, str]] = []
    for refs in assignments.values():
        for raw_ref in refs:
            ref = qualify_model(raw_ref)
            if ref in seen:
                continue
            seen.add(ref)
            out.append((ref, model_family(ref), model_line(ref)))
    return out


def proven_models(monkeypatch: Any) -> None:
    """No model is on trial: every one already did real work, so its failure stops the walk (ADR 0024 §4)."""
    from agi_maestro import model_outcomes

    monkeypatch.setattr(model_outcomes, "trial_checker", lambda *_args, **_kwargs: lambda _candidate: False)


def install_dispatcher(
    db_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    backends: Mapping[str, Backend] | Sequence[Backend],
    table: Mapping[str, Sequence[str]] | None = None,
    models: Sequence[tuple[str, str, str]] | None = None,
    reserve: Sequence[tuple[str, str, str]] | None = None,
    escalation: Sequence[tuple[str, str, str]] | None = None,
    quota: Sequence[tuple[str, QuotaReading]] | None = None,
    version_id: str = "RT-test-v2",
) -> dict[str, Backend]:
    """Install a discovery snapshot, an active valid v2 routing table, and fake backends in the registry."""
    backend_map: dict[str, Backend] = (
        dict(backends) if isinstance(backends, Mapping) else {b.name: b for b in backends}
    )
    assignments = dict(table) if table is not None else {k: list(v) for k, v in DEFAULT_V2_TABLE.items()}
    add_routing_table(db_path, assignments, engine="v2", version_id=version_id, replace=True, validate=True)
    snapshot_models = list(models) if models is not None else _models_from_table(assignments)
    add_snapshot(db_path, snapshot_models, reserve=reserve, escalation=escalation, quota=quota)
    monkeypatch.setattr(backend_registry, "default_backends", lambda config=None: list(backend_map.values()))
    monkeypatch.setattr(
        backend_registry,
        "backend_by_name",
        lambda name, config=None: backend_map.get((name or "").strip().lower()),
    )
    return backend_map
