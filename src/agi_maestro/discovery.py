"""What the machine and its agent CLIs offer right now (ADR 0011 §5).

``collect`` asks every backend what it has, reads the quota each CLI reports and turns those facts into the
eligibility table; ``save_snapshot``/``latest_snapshot`` keep the newest 20 snapshots in the database. Nothing here
runs a model: discovery is read-only, and a backend that fails or hangs is reported, never raised.
``refresh_eligibility`` recomputes that table from the latest snapshot's own facts, without asking a backend again:
the user policy and the measured pool capacities a run has just changed are what the new rows read.

A refresh writes a new row but copies facts somebody collected earlier, so each snapshot carries two times: the
moment its row was written (``taken_at``) and the moment its facts were collected (``collected_at``). Age is the second
one: a refreshed snapshot never makes a machine's changes — a CLI installed, removed, logged in or upgraded — look
fresh (ADR 0024 §1).

A pool whose backend has no quota reader of its own is read from the samples its own runs reported for free
(``model_quota.with_stored_fallback``): the newest sample of each window whose reset is still ahead is the reading, and
only when there is none does the "no reader" answer stand. An unknown reading therefore never hides a known one.

The one exception is the user's own configuration: a malformed ``[policy]``, ``[discovery]`` or ``[advisor]`` table
is a configuration error the user must see, so ``eligibility.PolicyError``, ``DiscoveryConfigError`` and
``AdvisorConfigError`` are not swallowed.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from contextlib import closing
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from agi_maestro import osplatform, paths, pool_history
from agi_maestro.advisor_settings import AdvisorSettings
from agi_maestro.backends.base import (
    AttestationLevel,
    Backend,
    Capabilities,
    Discovery,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
    WriteMode,
)
from agi_maestro.backends.registry import default_backends
from agi_maestro.eligibility import (
    PreviousListing,
    UserPolicy,
    evaluate,
    last_seen_from_detail,
)

MAX_SNAPSHOTS = 20
# A snapshot older than this is stale: the pipeline preflight takes a new one before a step runs on it (ADR 0011 §8).
# The age is configurable in config.toml as [discovery] max_age_hours; this is the default.
DEFAULT_MAX_SNAPSHOT_AGE_HOURS = 24
MAX_SNAPSHOT_AGE = timedelta(hours=DEFAULT_MAX_SNAPSHOT_AGE_HOURS)
# What a full collection reads. Raise it when a backend learns to report a fact it did not report before: a snapshot of
# the older kind is then stale (``is_stale``), so an update shows the new fact at once. 2: the plan and the login state
# of claude, vibe and agy.
FACTS_VERSION = 2
NVIDIA_SMI_COMMAND = ("nvidia-smi", "--query-gpu=name,memory.total", "--format=csv,noheader,nounits")
NVIDIA_SMI_TIMEOUT_SECONDS = 10

Runner = Callable[..., "subprocess.CompletedProcess[str]"]
WhichFn = Callable[[str], str | None]


@dataclass(frozen=True)
class HostFacts:
    """The machine a snapshot was taken on (read once per discovery, not per backend)."""

    os: str                                   # "windows", "linux" or "macos"
    cpu_count: int | None
    memory_bytes: int | None
    gpus: list[dict[str, Any]] = field(default_factory=list)   # [{"name": ..., "memory_mb": ...}]
    data_dir: str = ""
    data_dir_redirected_to: str | None = None  # where the OS really keeps the data directory, when it redirects it


@dataclass(frozen=True)
class Snapshot:
    """Everything one discovery run found, as it is stored.

    ``taken_at`` is when this row was written and ``collected_at`` is when the facts in it were collected: a full
    ``collect`` writes both at the same instant, and a metadata-only refresh (``refresh_eligibility``,
    ``refresh_versions``, ``refresh_models``) keeps the collection time of the snapshot it copied. The age of the facts
    — ``snapshot_age``/``is_stale`` — is ``collected_at``: a refreshed row does not make yesterday's discovery new, and
    a CLI installed or removed since then is noticed by the next full collection (ADR 0024 §1).
    """

    taken_at: str                              # ISO 8601 UTC, when this row was written
    host: HostFacts
    discoveries: list[Discovery] = field(default_factory=list)
    models: list[ModelInfo] = field(default_factory=list)
    quota: list[tuple[str, QuotaReading]] = field(default_factory=list)  # (backend, reading)
    eligibility: list[EligibilityRow] = field(default_factory=list)
    capabilities: dict[str, Capabilities] = field(default_factory=dict)  # backend -> what it reported
    collected_at: str | None = None            # ISO 8601 UTC, when these facts were collected; None: ``taken_at``
    facts_version: int = FACTS_VERSION         # what the program that collected them knew how to read


# --- settings and age ------------------------------------------------------------------------------------------

class DiscoveryConfigError(ValueError):
    """The [discovery] table of config.toml is malformed."""


@dataclass(frozen=True)
class DiscoverySettings:
    """The ``[discovery]`` table of config.toml. Unknown keys are an error, like ``[policy]``."""

    max_age_hours: float = DEFAULT_MAX_SNAPSHOT_AGE_HOURS

    @classmethod
    def from_config(cls, config: Mapping[str, Any] | None) -> "DiscoverySettings":
        table = (config or {}).get("discovery", {})
        if not isinstance(table, Mapping):
            raise DiscoveryConfigError("[discovery] must be a table.")
        unknown = set(table) - {"max_age_hours"}
        if unknown:
            raise DiscoveryConfigError(f"Unknown [discovery] keys: {sorted(unknown)}.")
        raw = table.get("max_age_hours", DEFAULT_MAX_SNAPSHOT_AGE_HOURS)
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) or float(raw) <= 0:
            raise DiscoveryConfigError(f"discovery.max_age_hours must be a positive number, not {raw!r}.")
        return cls(max_age_hours=float(raw))


def snapshot_age(snapshot: Snapshot | None, *, now: datetime | None = None) -> timedelta | None:
    """How old the facts of a snapshot are; ``None`` when the timestamp cannot be read (older than any threshold).

    The age is the collection time (``collected_at``), not the moment the row was written: a metadata-only refresh
    copies facts somebody collected earlier, and counting it as new would keep a machine's changes — a CLI installed,
    removed, logged in or upgraded — invisible for as long as the refreshes keep coming.
    """
    if snapshot is None:
        return None
    taken = _parse_taken_at(facts_collected_at(snapshot))
    if taken is None:
        return None
    return (now or datetime.now(timezone.utc)) - taken


def facts_collected_at(snapshot: Snapshot) -> str:
    """When the facts of a snapshot were collected: its ``collected_at``, else its ``taken_at``.

    A snapshot stored before the field existed has no ``collected_at``, and it was written by a full collection then:
    its ``taken_at`` is the collection time.
    """
    return str(snapshot.collected_at or snapshot.taken_at or "")


def is_stale(snapshot: Snapshot | None, max_age: timedelta = MAX_SNAPSHOT_AGE, *,
             now: datetime | None = None) -> bool:
    """Whether a snapshot's facts are older than ``max_age``; one without a readable timestamp is always stale.

    So is one an older version of the program collected when this version reads more (:data:`FACTS_VERSION`): after an
    update the new facts are there at the Engine's first check, not a week later.
    """
    if snapshot is not None and snapshot.facts_version < FACTS_VERSION:
        return True
    age = snapshot_age(snapshot, now=now)
    return True if age is None else age > max_age


def _parse_taken_at(taken_at: str) -> datetime | None:
    raw = str(taken_at or "").strip()
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def take_snapshot(
    db_path: Path | None,
    backends: Iterable[Backend] | None = None,
    *,
    config: Mapping[str, Any] | None = None,
    runner: Runner | None = None,
) -> Snapshot:
    """Collect one snapshot and store it. Raises like ``collect`` (a policy error is a configuration error the
    user must see), and ``RuntimeError`` when the collection could not even ask a backend: such an answer proves
    nothing and must not replace a stored snapshot (the pipeline preflight keeps the old one and warns)."""
    snapshot = collect(backends, db_path=db_path, config=config, runner=runner)
    if not snapshot.discoveries:
        raise RuntimeError("the discovery collection reported no backend at all")
    if db_path is not None:
        save_snapshot(Path(db_path), snapshot)
    return snapshot


def previous_listing(db_path: Path | None) -> PreviousListing | None:
    """What the previous snapshot listed, as ``eligibility.evaluate`` needs it: the models, and the date each
    vanished model was last seen (a ``NOT_OFFERED`` row carries it forward, so the 30-day retention survives
    chains of snapshots)."""
    snapshot = latest_snapshot(db_path)
    if snapshot is None:
        return None
    last_seen = {str(row.ref).strip().lower(): seen
                 for row in snapshot.eligibility
                 if row.reason is EligibilityReason.NOT_OFFERED
                 and (seen := last_seen_from_detail(str(row.detail or ""))) is not None}
    for model in snapshot.models:
        last_seen[str(model.ref).strip().lower()] = str(snapshot.taken_at)[:10]
    return PreviousListing(taken_at=str(snapshot.taken_at), models=tuple(snapshot.models),
                           last_seen=last_seen)


# --- host -----------------------------------------------------------------------------------------------------------

def os_label() -> str:
    """The platform in the words the snapshot uses."""
    if osplatform.IS_WINDOWS:
        return "windows"
    if osplatform.IS_MACOS:
        return "macos"
    return "linux"


def parse_gpus(text: str) -> list[dict[str, Any]]:
    """``nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits`` output as dictionaries."""
    gpus: list[dict[str, Any]] = []
    for line in (text or "").splitlines():
        name, _, memory = line.partition(",")
        name = name.strip()
        if not name:
            continue
        raw = memory.strip()
        gpus.append({"name": name, "memory_mb": int(raw) if raw.isdigit() else None})
    return gpus


def gpus(runner: Runner | None = None, which: WhichFn | None = None) -> list[dict[str, Any]]:
    """The NVIDIA GPUs of this machine; a missing or failing ``nvidia-smi`` is an empty list."""
    find = which or shutil.which
    try:
        if not find("nvidia-smi"):
            return []
    except Exception:  # noqa: BLE001 - a lookup failure is "no GPU information"
        return []
    run = runner or subprocess.run
    try:
        proc = run(list(NVIDIA_SMI_COMMAND), capture_output=True, text=True, encoding="utf-8", errors="replace",
                   timeout=NVIDIA_SMI_TIMEOUT_SECONDS, stdin=subprocess.DEVNULL, **osplatform.no_window_kwargs())
    except Exception:  # noqa: BLE001 - a hardware probe never fails discovery
        return []
    if proc.returncode != 0:
        return []
    return parse_gpus(proc.stdout or "")


def host_facts(runner: Runner | None = None, which: WhichFn | None = None) -> HostFacts:
    """The machine's facts, including whether the operating system redirects the data directory."""
    home = paths.app_home()
    redirected: str | None = None
    if home.is_dir():
        try:
            real = osplatform.redirected_path(home)
        except Exception:  # noqa: BLE001 - a redirect probe never fails discovery
            real = None
        redirected = str(real) if real is not None else None
    return HostFacts(
        os=os_label(),
        cpu_count=os.cpu_count(),
        memory_bytes=osplatform.total_memory_bytes(),
        gpus=gpus(runner, which),
        data_dir=str(home),
        data_dir_redirected_to=redirected,
    )


# --- measured models ------------------------------------------------------------------------------------------------

def pool_capacity(db_path: Path | None) -> dict[str, Any]:
    """Every quota pool's measured capacity, for the small-pool rule of ADR 0023 §3.

    The estimate is read from ``quota_samples`` and ``model_dispatches`` (``quota_capacity``). A database that cannot
    be read, or one with no samples yet, answers ``{}``: nothing is measured, so nothing is excluded.
    """
    from agi_maestro import quota_capacity

    try:
        return dict(quota_capacity.estimates(db_path))
    except Exception:  # noqa: BLE001 - an estimate that cannot be read excludes nothing
        return {}


def stored_quota(db_path: Path | None, snapshot: Snapshot) -> list[tuple[str, QuotaReading]]:
    """The newest stored reading of every window of the snapshot's pools, as ``(backend, reading)``.

    The Engine samples the quota every half hour, so the samples are newer than the snapshot; nothing is asked here.
    """
    from agi_maestro import model_quota

    pools = dict.fromkeys((str(model.backend).strip().lower(), str(model.quota_pool or "").strip())
                          for model in snapshot.models if str(model.quota_pool or "").strip())
    return [(backend, reading) for backend, pool in pools
            for reading in model_quota.stored_readings(db_path, pool)]


# --- collection -----------------------------------------------------------------------------------------------------

def collect(
    backends: Iterable[Backend] | None = None,
    *,
    db_path: Path | None = None,
    config: Mapping[str, Any] | None = None,
    timeout_seconds: float = 90,
    runner: Runner | None = None,
) -> Snapshot:
    """Ask every backend what it offers and compute the eligibility table.

    ``timeout_seconds`` is the budget for the whole run: the backends are asked in parallel, and one that raises or
    does not answer in time is reported as not installed with a note and contributes no models — unless the latest
    snapshot had it installed, where its earlier discovery, models and capabilities stand (``_carried_over``): a slow
    ``agy`` probe must not take its models out of the table for hours. ``runner`` is the subprocess runner of the host
    probes (``nvidia-smi``), injectable so tests never start it.

    A model the previous snapshot listed that the current listing does not keeps an ``EXCLUDED``/``NOT_OFFERED``
    row instead of silently disappearing; ``previous_listing`` reads the previous snapshot for that.
    """
    config = config if config is not None else paths.load_config()
    policy = UserPolicy.from_config(config)
    DiscoverySettings.from_config(config)  # a malformed [discovery] table is a configuration error, like [policy]
    advisor = AdvisorSettings.from_config(config)  # and so is a malformed [advisor] table (ADR 0012 §7)
    chosen = list(backends) if backends is not None else default_backends()
    previous = previous_listing(db_path)
    latest = latest_snapshot(db_path)
    discoveries: list[Discovery] = []
    models: list[ModelInfo] = []
    quota: list[tuple[str, QuotaReading]] = []
    capabilities: dict[str, Capabilities] = {}
    deadline = time.monotonic() + max(0.0, float(timeout_seconds))
    executor = ThreadPoolExecutor(max_workers=max(1, len(chosen)), thread_name_prefix="agi-maestro-discovery")
    try:
        futures = [(executor.submit(_ask, backend, db_path), backend) for backend in chosen]
        for future, backend in futures:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                discovery, found, readings, caps = future.result(timeout=remaining)
            except FutureTimeout:
                note = f"{TIMED_OUT_NOTE} {timeout_seconds:g} s"
                answer = _carried_over(latest, backend, note) or _failed(backend, note)
                discovery, found, readings, caps = answer
            except Exception as exc:  # noqa: BLE001 - discovery reports failures, it never raises
                note = f"{FAILED_NOTE} {type(exc).__name__}"
                answer = _carried_over(latest, backend, note) or _failed(backend, note)
                discovery, found, readings, caps = answer
            discoveries.append(discovery)
            models.extend(found)
            quota.extend((backend.name, reading) for reading in readings)
            if caps is not None:
                capabilities[backend.name] = caps
    finally:
        executor.shutdown(wait=False, cancel_futures=True)
    taken = datetime.now(timezone.utc)
    stamp = taken.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    # Before the eligibility is computed: how much the pools hold decides which models may work, on the first day too.
    pool_history.measure(db_path, chosen, quota, now=taken)
    return Snapshot(
        taken_at=stamp,
        host=host_facts(runner),
        discoveries=discoveries,
        models=models,
        quota=quota,
        eligibility=evaluate(
            discoveries,
            models,
            policy=policy,
            previous=previous,
            now=taken,
            advisor_backend=advisor.backend,
            write_modes={name: caps.write_mode for name, caps in capabilities.items()},
            capacity=pool_capacity(db_path),
        ),
        capabilities=capabilities,
        # A full collection: the facts were collected at this instant, and this row says so.
        collected_at=stamp,
    )


def refresh_eligibility(
    db_path: Path,
    *,
    config: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> Snapshot | None:
    """Recompute the eligibility table of the latest snapshot from its own facts, and store it as a new snapshot.

    Nothing is asked of a backend: the discoveries, models, quota and capabilities are the latest snapshot's, and only
    the facts that moved since it was taken are read again — the user policy, the [advisor] table and the measured
    pool capacities. That is what a sync needs after its probes and before its proposal: the rows it started from
    were computed from the policy and the quota of that moment (ADR 0011 §6, ADR 0024 §4).

    Returns the new snapshot, or ``None`` when there is no snapshot to refresh (nothing is invented: without a
    discovery the caller keeps its own answer). The quota readings are not sampled again — they were sampled when the
    snapshot they come from was collected.
    """
    latest = latest_snapshot(db_path)
    if latest is None:
        return None
    config = config if config is not None else paths.load_config()
    policy = UserPolicy.from_config(config)
    DiscoverySettings.from_config(config)  # a malformed [discovery] table is a configuration error, like [policy]
    advisor = AdvisorSettings.from_config(config)  # and so is a malformed [advisor] table (ADR 0012 §7)
    taken = now or datetime.now(timezone.utc)
    snapshot = Snapshot(
        taken_at=taken.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        host=latest.host,
        discoveries=list(latest.discoveries),
        models=list(latest.models),
        quota=list(latest.quota),
        eligibility=evaluate(
            latest.discoveries,
            latest.models,
            policy=policy,
            previous=previous_listing(db_path),
            now=taken,
            advisor_backend=advisor.backend,
            write_modes={name: caps.write_mode for name, caps in latest.capabilities.items()},
            capacity=pool_capacity(db_path),
        ),
        capabilities=dict(latest.capabilities),
        # A metadata-only refresh copies facts somebody collected earlier: the collection time travels with them,
        # so the next full collection is still due when they are old (``is_stale``).
        collected_at=facts_collected_at(latest),
        facts_version=latest.facts_version,
    )
    save_snapshot(Path(db_path), snapshot, record_quota_samples=False)
    return snapshot


def refresh_versions(
    db_path: Path,
    versions: Mapping[str, str | None],
    *,
    config: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> Snapshot | None:
    """Store a new snapshot from the latest one's facts with the given backends' versions replaced.

    This is what the Engine's version check does when an agent CLI updated itself (``cli_versions``, ADR 0016 §2):
    nothing is asked of a backend, so the check spends no quota and starts no CLI. The discoveries, models, quota and
    capabilities are the latest snapshot's, and only the version of the backends named in ``versions`` changes; the
    eligibility table is recomputed from those facts exactly as ``refresh_eligibility`` does, and the quota readings
    are not sampled again.

    Returns the new snapshot, or ``None`` when there is no snapshot to refresh (nothing is invented: without a
    discovery the caller keeps its own answer).
    """
    latest = latest_snapshot(db_path)
    if latest is None:
        return None
    config = config if config is not None else paths.load_config()
    policy = UserPolicy.from_config(config)
    DiscoverySettings.from_config(config)  # a malformed [discovery] table is a configuration error, like [policy]
    advisor = AdvisorSettings.from_config(config)  # and so is a malformed [advisor] table (ADR 0012 §7)
    taken = now or datetime.now(timezone.utc)
    # A backend whose version could not be read is left as the snapshot has it: a version nobody read is not a change.
    wanted = {str(name).strip().lower(): str(version).strip()
              for name, version in versions.items() if version is not None and str(version).strip()}
    discoveries = [
        replace(entry, version=wanted[str(entry.backend).strip().lower()])
        if str(entry.backend).strip().lower() in wanted
        else entry
        for entry in latest.discoveries
    ]
    snapshot = Snapshot(
        taken_at=taken.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        host=latest.host,
        discoveries=discoveries,
        models=list(latest.models),
        quota=list(latest.quota),
        eligibility=evaluate(
            discoveries,
            latest.models,
            policy=policy,
            previous=previous_listing(db_path),
            now=taken,
            advisor_backend=advisor.backend,
            write_modes={name: caps.write_mode for name, caps in latest.capabilities.items()},
            capacity=pool_capacity(db_path),
        ),
        capabilities=dict(latest.capabilities),
        # A metadata-only refresh copies facts somebody collected earlier: the collection time travels with them,
        # so the next full collection is still due when they are old (``is_stale``).
        collected_at=facts_collected_at(latest),
        facts_version=latest.facts_version,
    )
    save_snapshot(Path(db_path), snapshot, record_quota_samples=False)
    return snapshot


def refresh_models(
    db_path: Path,
    models: Mapping[str, list[ModelInfo]],
    *,
    config: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> Snapshot | None:
    """Store a new snapshot from the latest one's facts with the given backends' model lists replaced.

    This is what the Engine's periodic model-list check does when a backend's list changed (``model_watch``,
    ADR 0016 §2): ``models`` is one entry per backend whose list moved, and the models of every other backend, the
    discoveries, the quota and the capabilities stay the latest snapshot's. Computing a full ``collect`` instead would
    start every CLI and read every quota, which the check must never do.

    A model the earlier snapshot offered and the new list does not keeps a ``NOT_OFFERED`` row (the retention of
    ``eligibility.evaluate``), so the removal is a fact the table and the proposal can read - unless the ref was only
    one spelling of a model the new list still offers under another ref (vibe's built-in alias of the owner's own
    alias): that model was never withdrawn and gets no row. The eligibility table is recomputed from those facts
    exactly as ``refresh_eligibility`` does, and the quota readings are not sampled again.

    Returns the new snapshot, or ``None`` when there is no snapshot to refresh (nothing is invented: without a
    discovery the caller keeps its own answer).
    """
    latest = latest_snapshot(db_path)
    if latest is None:
        return None
    config = config if config is not None else paths.load_config()
    policy = UserPolicy.from_config(config)
    DiscoverySettings.from_config(config)  # a malformed [discovery] table is a configuration error, like [policy]
    advisor = AdvisorSettings.from_config(config)  # and so is a malformed [advisor] table (ADR 0012 §7)
    taken = now or datetime.now(timezone.utc)
    wanted = {str(name).strip().lower(): [model for model in found]
              for name, found in models.items() if str(name).strip()}
    # The replaced backends' models come from the new list; every other backend keeps the ones the snapshot has, in the
    # order it stored them.
    replaced = [model for model in latest.models if model.backend.strip().lower() not in wanted]
    fresh = replaced + [model for found in wanted.values() for model in found]
    snapshot = Snapshot(
        taken_at=taken.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        host=latest.host,
        discoveries=list(latest.discoveries),
        models=fresh,
        quota=list(latest.quota),
        eligibility=evaluate(
            latest.discoveries,
            fresh,
            policy=policy,
            previous=previous_listing(db_path),
            now=taken,
            advisor_backend=advisor.backend,
            write_modes={name: caps.write_mode for name, caps in latest.capabilities.items()},
            # The measured pool capacities of the moment, exactly as ``refresh_eligibility`` passes them: without them
            # a pool excluded as too small (ADR 0023 §3) would come back ACTIVE in this snapshot, and the model-list
            # check that wrote it would then look like a model added and ask the advisor for a review of nothing.
            capacity=pool_capacity(db_path),
        ),
        capabilities=dict(latest.capabilities),
        # A metadata-only refresh copies facts somebody collected earlier: the collection time travels with them,
        # so the next full collection is still due when they are old (``is_stale``).
        collected_at=facts_collected_at(latest),
        facts_version=latest.facts_version,
    )
    save_snapshot(Path(db_path), snapshot, record_quota_samples=False)
    return snapshot


def _ask(
    backend: Backend, db_path: Path | None = None
) -> tuple[Discovery, list[ModelInfo], list[QuotaReading], Capabilities | None]:
    """One backend's whole answer. Runs in a worker thread; an exception is the caller's to report.

    The quota readings pass through ``model_quota.with_stored_fallback``: a backend with no quota reader of its own
    (``claude``) reports what its runs already reported for free, as stored samples, and a reader that reported no
    percentage never hides a stored window that has not reset yet.
    """
    discovery = backend.discover()
    found = list(backend.list_models()) if discovery.installed else []
    readings = _with_stored_quota(db_path, list(backend.read_quota()))
    try:
        caps: Capabilities | None = backend.capabilities
    except Exception:  # noqa: BLE001 - capabilities are a fact like any other
        caps = None
    return discovery, found, readings, caps


def _with_stored_quota(db_path: Path | None, readings: list[QuotaReading]) -> list[QuotaReading]:
    """One backend's readings, with a pool's stored samples standing in where its reader knows nothing.

    A database without samples, or one that cannot be read, leaves the reader's own answer exactly as it came.
    """
    from agi_maestro import model_quota

    try:
        return model_quota.with_stored_fallback(db_path, readings)
    except Exception:  # noqa: BLE001 - stored samples never change what a discovery reports
        return readings


# How the note of a backend that did not answer begins.
TIMED_OUT_NOTE = "timed out after"
FAILED_NOTE = "discovery failed:"


def _failed(backend: Backend, note: str) -> tuple[Discovery, list[ModelInfo], list[QuotaReading], None]:
    return Discovery(backend=backend.name, installed=False, notes=(note,)), [], [], None


def _carried_over(
    latest: Snapshot | None, backend: Backend, note: str
) -> tuple[Discovery, list[ModelInfo], list[QuotaReading], Capabilities | None] | None:
    """The facts the latest snapshot recorded for ``backend``, when it had it installed, with ``note`` added.

    ``agy``'s own probes add up to more than the whole collection budget on a slow machine, so one timeout would
    report an installed CLI as missing until the Engine's six-hourly check recovered it. Its models, capabilities and
    discovery are the earlier facts, and no quota is sampled: a backend that did not answer reports nothing new.
    ``None`` when nothing earlier showed it installed, and the caller reports the failure.
    """
    if latest is None:
        return None
    name = str(backend.name).strip().lower()
    entry = next((item for item in latest.discoveries if str(item.backend).strip().lower() == name), None)
    if entry is None or not entry.installed:
        return None
    # The entry may itself be a carried one: the reason of the last failure stands, never a growing list of them.
    earlier = tuple(one for one in entry.notes if not str(one).startswith((TIMED_OUT_NOTE, FAILED_NOTE)))
    kept = replace(entry, notes=earlier + (note,))
    found = [model for model in latest.models if str(model.backend).strip().lower() == name]
    return kept, found, [], latest.capabilities.get(backend.name)


# --- storage --------------------------------------------------------------------------------------------------------

def save_snapshot(db_path: Path, snapshot: Snapshot, *, record_quota_samples: bool = True) -> int:
    """Store one snapshot, keep only the newest ``MAX_SNAPSHOTS`` and return the new snapshot id.

    ``record_quota_samples`` is off for a snapshot that only recomputes the eligibility table of an earlier one
    (``refresh_eligibility``): its quota readings were already sampled when that snapshot was collected, and a second
    sample of the same reading would only duplicate the dashboard's history.

    The collection time (``collected_at``) is stored inside ``host_json``: the facts of a metadata-only refresh are
    older than the row that carries them, and the age of the facts is what decides whether a full collection is due.
    A column would be a migration for one timestamp, so the document that already describes how the row was made
    carries it, and a row written before the field existed reads back with its ``taken_at`` as the collection time.
    """
    from agi_maestro.db import connect, initialize

    db_path = Path(db_path)
    initialize(db_path)
    host_doc = _host_dict(snapshot.host)
    collected = str(snapshot.collected_at or "").strip()
    if collected:
        host_doc["collected_at"] = collected
    host_doc["facts_version"] = int(snapshot.facts_version)
    with connect(db_path) as conn:
        cursor = conn.execute(
            "INSERT INTO discovery_snapshots(taken_at, host_json) VALUES(?, ?)",
            (snapshot.taken_at, json.dumps(host_doc, ensure_ascii=False)),
        )
        snapshot_id = int(cursor.lastrowid)
        conn.executemany(
            """INSERT INTO discovery_backends(snapshot_id, backend, installed, executable, version, logged_in, plan,
                   features_json, notes_json, capabilities_json)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    snapshot_id,
                    discovery.backend,
                    1 if discovery.installed else 0,
                    str(discovery.executable) if discovery.executable is not None else None,
                    discovery.version,
                    None if discovery.logged_in is None else (1 if discovery.logged_in else 0),
                    discovery.plan,
                    json.dumps(list(discovery.features), ensure_ascii=False),
                    json.dumps(list(discovery.notes), ensure_ascii=False),
                    json.dumps(_capabilities_dict(snapshot.capabilities.get(discovery.backend)), ensure_ascii=False),
                )
                for discovery in snapshot.discoveries
            ],
        )
        conn.executemany(
            """INSERT INTO discovery_models(snapshot_id, ref, backend, provider_model_id, family, line, effort,
                   context_tokens, price_in, price_out, quota_pool)
               VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    snapshot_id,
                    model.ref,
                    model.backend,
                    model.provider_model_id,
                    model.family,
                    model.line,
                    model.effort,
                    model.context_tokens,
                    model.price_usd_per_mtok_in,
                    model.price_usd_per_mtok_out,
                    model.quota_pool,
                )
                for model in snapshot.models
            ],
        )
        conn.executemany(
            """INSERT INTO discovery_quota(snapshot_id, backend, pool, percent_left, resets_at, source, window)
               VALUES(?, ?, ?, ?, ?, ?, ?)""",
            [
                (snapshot_id, backend, reading.pool, reading.percent_left, reading.resets_at, reading.source,
                 reading.window)
                for backend, reading in snapshot.quota
            ],
        )
        conn.executemany(
            """INSERT INTO model_eligibility(snapshot_id, ref, state, reason, detail) VALUES(?, ?, ?, ?, ?)""",
            [
                (snapshot_id, row.ref, row.state.value, row.reason.value if row.reason is not None else None, row.detail)
                for row in snapshot.eligibility
            ],
        )
        _prune(conn)
        conn.commit()
    if not record_quota_samples:
        return snapshot_id
    # Every quota read of the snapshot is a sample too (ADR 0016 §2): one row per (pool, window), so the dashboard
    # can follow a window between resets. A database that cannot take them never fails the snapshot.
    from agi_maestro.model_quota import record_samples

    record_samples(db_path, [reading for _backend, reading in snapshot.quota])
    return snapshot_id


def _prune(conn: sqlite3.Connection) -> None:
    """Delete every snapshot but the newest ``MAX_SNAPSHOTS``, with its rows, in the caller's transaction."""
    keep = [int(row[0]) for row in conn.execute(
        "SELECT id FROM discovery_snapshots ORDER BY id DESC LIMIT ?", (MAX_SNAPSHOTS,)).fetchall()]
    if not keep:
        return
    marks = ",".join("?" * len(keep))
    for table in ("discovery_backends", "discovery_models", "discovery_quota", "model_eligibility"):
        conn.execute(f"DELETE FROM {table} WHERE snapshot_id NOT IN ({marks})", keep)
    conn.execute(f"DELETE FROM discovery_snapshots WHERE id NOT IN ({marks})", keep)


def latest_snapshot(db_path: Path | None) -> Snapshot | None:
    """The newest stored snapshot, or ``None`` when there is none (or no database yet)."""
    if db_path is None or not Path(db_path).is_file():
        return None
    uri = f"file:{Path(db_path).resolve().as_posix()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            head = conn.execute("SELECT * FROM discovery_snapshots ORDER BY id DESC LIMIT 1").fetchone()
            if head is None:
                return None
            snapshot_id = int(head["id"])
            # rowid order is insertion order, so a snapshot reads back exactly as it was collected.
            backends = conn.execute("SELECT * FROM discovery_backends WHERE snapshot_id=? ORDER BY rowid",
                                    (snapshot_id,)).fetchall()
            models = conn.execute("SELECT * FROM discovery_models WHERE snapshot_id=? ORDER BY rowid",
                                  (snapshot_id,)).fetchall()
            quota = conn.execute("SELECT * FROM discovery_quota WHERE snapshot_id=? ORDER BY rowid",
                                 (snapshot_id,)).fetchall()
            eligibility = conn.execute("SELECT * FROM model_eligibility WHERE snapshot_id=? ORDER BY rowid",
                                       (snapshot_id,)).fetchall()
    except sqlite3.Error:  # no discovery tables yet
        return None
    return Snapshot(
        taken_at=str(head["taken_at"]),
        host=_host_from_json(str(head["host_json"])),
        discoveries=[_discovery_from_row(row) for row in backends],
        models=[_model_from_row(row) for row in models],
        quota=[(str(row["backend"]), _quota_from_row(row)) for row in quota],
        eligibility=[_eligibility_from_row(row) for row in eligibility],
        capabilities={str(row["backend"]): _capabilities_from_json(str(row["capabilities_json"]))
                      for row in backends if str(row["capabilities_json"] or "").strip() not in ("", "{}")},
        collected_at=_collected_at_from_json(str(head["host_json"])),
        facts_version=_optional_int(_json_mapping(str(head["host_json"])).get("facts_version")) or 1,
    )


# --- JSON -----------------------------------------------------------------------------------------------------------

def snapshot_to_dict(
    snapshot: Snapshot, *, versions: Mapping[str, Mapping[str, Any]] | None = None
) -> dict[str, Any]:
    """The snapshot as JSON-ready data with stable keys (``agimaestro agents --json``).

    ``versions`` is what the Engine's version check recorded per backend (``cli_versions.agents_versions``): when the
    CLI's version was last checked, and the version it was updated from when that happened in the last seven days.
    Without it the snapshot's own ``taken_at`` is the last check — discovery read the version then — and no update is
    named, so the document never claims a check that did not happen.
    """
    recorded = versions or {}
    return {
        "taken_at": snapshot.taken_at,
        "host": _host_dict(snapshot.host),
        "backends": [
            {
                "backend": discovery.backend,
                "installed": discovery.installed,
                "executable": str(discovery.executable) if discovery.executable is not None else None,
                "version": discovery.version,
                "logged_in": discovery.logged_in,
                "plan": discovery.plan,
                "features": list(discovery.features),
                "notes": list(discovery.notes),
                "capabilities": _capabilities_dict(snapshot.capabilities.get(discovery.backend)),
                "last_checked_at": (recorded.get(discovery.backend) or {}).get("last_checked_at")
                or snapshot.taken_at,
                "updated_from": (recorded.get(discovery.backend) or {}).get("updated_from"),
            }
            for discovery in snapshot.discoveries
        ],
        "models": [
            {
                "ref": model.ref,
                "backend": model.backend,
                "provider_model_id": model.provider_model_id,
                "family": model.family,
                "line": model.line,
                "effort": model.effort,
                "context_tokens": model.context_tokens,
                "price_usd_per_mtok_in": model.price_usd_per_mtok_in,
                "price_usd_per_mtok_out": model.price_usd_per_mtok_out,
                "quota_pool": model.quota_pool,
            }
            for model in snapshot.models
        ],
        "quota": [
            {
                "backend": backend,
                "pool": reading.pool,
                "window": reading.window,
                "percent_left": reading.percent_left,
                "resets_at": reading.resets_at,
                "source": reading.source,
            }
            for backend, reading in snapshot.quota
        ],
        "eligibility": [
            {
                "ref": row.ref,
                "state": row.state.value,
                "reason": row.reason.value if row.reason is not None else None,
                "detail": row.detail,
            }
            for row in snapshot.eligibility
        ],
    }


def _host_dict(host: HostFacts) -> dict[str, Any]:
    return {
        "os": host.os,
        "cpu_count": host.cpu_count,
        "memory_bytes": host.memory_bytes,
        "gpus": [dict(gpu) for gpu in host.gpus],
        "data_dir": host.data_dir,
        "data_dir_redirected_to": host.data_dir_redirected_to,
    }


def _collected_at_from_json(raw: str) -> str | None:
    """When the facts of a stored snapshot were collected: its ``collected_at``, or ``None`` (an older row)."""
    collected = str(_json_mapping(raw).get("collected_at") or "").strip()
    return collected or None


def _host_from_json(raw: str) -> HostFacts:
    data = _json_mapping(raw)
    raw_gpus = data.get("gpus")
    redirected = data.get("data_dir_redirected_to")
    return HostFacts(
        os=str(data.get("os") or ""),
        cpu_count=_optional_int(data.get("cpu_count")),
        memory_bytes=_optional_int(data.get("memory_bytes")),
        gpus=[dict(gpu) for gpu in raw_gpus if isinstance(gpu, Mapping)] if isinstance(raw_gpus, list) else [],
        data_dir=str(data.get("data_dir") or ""),
        data_dir_redirected_to=str(redirected) if redirected else None,
    )


def _capabilities_dict(caps: Capabilities | None) -> dict[str, Any]:
    if caps is None:
        return {}
    return {
        "read_only_mode": caps.read_only_mode,
        "native_schema_output": caps.native_schema_output,
        "read_only_search": caps.read_only_search,
        "attestation": caps.attestation.value,
        "session_resume": caps.session_resume,
        "web_access": caps.web_access,
        "reports_cost": caps.reports_cost,
        "reports_web_tool_calls": caps.reports_web_tool_calls,
        "write_mode": caps.write_mode.value,
    }


def _write_mode(raw: Any) -> WriteMode:
    """A stored write mode: a snapshot without the key, or an unknown value, is ``NONE`` (fail closed)."""
    try:
        return WriteMode(str(raw or "").strip().upper())
    except ValueError:
        return WriteMode.NONE


def _capabilities_from_json(raw: str) -> Capabilities:
    data = _json_mapping(raw)
    try:
        attestation = AttestationLevel(str(data.get("attestation") or AttestationLevel.REQUESTED_ONLY.value))
    except ValueError:
        attestation = AttestationLevel.REQUESTED_ONLY
    return Capabilities(
        read_only_mode=bool(data.get("read_only_mode")),
        native_schema_output=bool(data.get("native_schema_output")),
        read_only_search=bool(data.get("read_only_search")),
        attestation=attestation,
        session_resume=bool(data.get("session_resume")),
        web_access=bool(data.get("web_access")),
        reports_cost=bool(data.get("reports_cost")),
        reports_web_tool_calls=bool(data.get("reports_web_tool_calls")),
        write_mode=_write_mode(data.get("write_mode")),
    )


def _discovery_from_row(row: sqlite3.Row) -> Discovery:
    executable = row["executable"]
    logged_in = row["logged_in"]
    return Discovery(
        backend=str(row["backend"]),
        installed=bool(row["installed"]),
        executable=Path(str(executable)) if executable else None,
        version=row["version"],
        logged_in=None if logged_in is None else bool(logged_in),
        plan=row["plan"],
        features=tuple(_json_list(str(row["features_json"]))),
        notes=tuple(_json_list(str(row["notes_json"]))),
    )


def _model_from_row(row: sqlite3.Row) -> ModelInfo:
    return ModelInfo(
        ref=str(row["ref"]),
        provider_model_id=str(row["provider_model_id"]),
        family=str(row["family"]),
        line=str(row["line"]),
        effort=row["effort"],
        context_tokens=_optional_int(row["context_tokens"]),
        price_usd_per_mtok_in=_optional_float(row["price_in"]),
        price_usd_per_mtok_out=_optional_float(row["price_out"]),
        quota_pool=row["quota_pool"],
    )


def _quota_from_row(row: sqlite3.Row) -> QuotaReading:
    window = row["window"] if "window" in row.keys() else None
    return QuotaReading(
        pool=str(row["pool"]),
        percent_left=_optional_float(row["percent_left"]),
        resets_at=row["resets_at"],
        source=str(row["source"] or ""),
        window=str(window) if window else None,
    )


def _eligibility_from_row(row: sqlite3.Row) -> EligibilityRow:
    reason = row["reason"]
    return EligibilityRow(
        ref=str(row["ref"]),
        state=Eligibility(str(row["state"])),
        reason=EligibilityReason(str(reason)) if reason else None,
        detail=str(row["detail"] or ""),
    )


def _json_mapping(raw: str) -> Mapping[str, Any]:
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, Mapping) else {}


def _json_list(raw: str) -> list[str]:
    try:
        data = json.loads(raw or "[]")
    except ValueError:
        return []
    return [str(item) for item in data] if isinstance(data, list) else []


def _optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _optional_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
