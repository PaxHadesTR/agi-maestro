"""AGI Maestro — parallel lanes, the pre-spend estimate and the progress lines of model work.

Probing and gating a model line is slow (one CLI call per probe, two per gate) and the backends have separate
quotas and processes, so the work of one backend is one *lane*: the lanes run at the same time and the items of a
lane stay sequential. This module holds what every lane needs and what the CLI shows before and during a run:

* ``run_lanes`` — one worker per backend (``ThreadPoolExecutor``), sequential inside a backend;
* ``ProgressReporter`` — one line per probe and gate call, through a callback so tests capture it;
* ``estimate_for_run`` — how many probes and gate calls each backend will make and how long that takes, from the
  median latency of this database's past runs (60 s per call when there are none), divided by the lanes;
* ``setup_progress`` — whether the ``model_measure`` Engine job is running, its log and its last lines;
* ``measure_lock`` — the one exclusive lock the measuring ``models`` commands (``measure``, ``evidence`` and
  ``sync`` with a spending step) and that job hold while they run.

A model line is measured once before its other efforts (``representative_effort``): ``medium`` when the line offers
it, else the first effort by ``EFFORT_ORDER``. The same helpers order the probe candidates and group a lane's work.
"""

from __future__ import annotations

import json
import sqlite3
import statistics
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence

from agi_maestro import osplatform
from agi_maestro.model_registry import (
    ModelRefError,
    model_effort,
    model_line,
    normalize_backends,
    split_model_ref,
)

# Which unmeasured efforts are measured first (``model_benchmarks`` re-exports this name).
EFFORT_ORDER = ("high", "medium", "xhigh", "low")
# One call of a backend whose past latency this database does not know yet.
DEFAULT_CALL_SECONDS = 60.0
PROGRESS_TAIL_LINES = 8
# The one lock of the model measurements: a foreground `models` command and the `model_measure` job share it.
MODELS_MEASURE_LOCK = "models-measure.lock"

ProgressCallback = Callable[[str], None]


# --- lanes ------------------------------------------------------------------------------------------

def run_lanes(queues: Mapping[str, Callable[[], Any]]) -> dict[str, Any]:
    """Run one queue per backend at the same time: one worker per backend, sequential inside a backend.

    The result maps each backend to what its queue returned. A queue that raises does not stop the others: every
    lane runs to its end and the first error is raised afterwards, so one broken backend never leaves another
    backend's work half done.
    """
    if not queues:
        return {}
    if len(queues) == 1:
        name, work = next(iter(queues.items()))
        return {name: work()}
    results: dict[str, Any] = {}
    errors: list[BaseException] = []
    with ThreadPoolExecutor(max_workers=len(queues), thread_name_prefix="model-lane") as pool:
        futures = {name: pool.submit(work) for name, work in queues.items()}
        for name, future in futures.items():
            try:
                results[name] = future.result()
            except BaseException as exc:  # noqa: BLE001 - collected, re-raised after every lane finished
                errors.append(exc)
    if errors:
        raise errors[0]
    return results


# --- model lines ------------------------------------------------------------------------------------

def model_line_of(model_ref: str) -> str:
    """The backend and model line of a ref (``agy:claude-opus-5-5``), or its lower-case text when the ref cannot be
    parsed (it then groups alone).

    The backend is part of the key: two backends can offer the same line (agy's ``claude-opus-5-5`` and the ``claude``
    backend's), and a line-level failure of one (a substituted model, a missing login) says nothing about the other.
    """
    try:
        return f"{split_model_ref(model_ref)[0]}:{model_line(model_ref)}"
    except ModelRefError:
        return (model_ref or "").strip().lower()


def group_by_line(model_refs: Iterable[str]) -> list[tuple[str, list[str]]]:
    """The refs grouped by model line, in the order each line first appears (the order inside a line is kept)."""
    groups: dict[str, list[str]] = {}
    for ref in model_refs:
        groups.setdefault(model_line_of(ref), []).append(ref)
    return list(groups.items())


def representative_effort(model_refs: Sequence[str], effort_order: Sequence[str] = EFFORT_ORDER) -> str | None:
    """The effort a line is measured by first: ``medium`` when offered, else the first by ``effort_order``.

    A ref without an effort suffix (``vibe:glm-5-3``) is its own line's only effort, so it is the representative.
    """
    if not model_refs:
        return None
    by_effort = {model_effort(ref): ref for ref in model_refs}
    if "medium" in by_effort:
        return by_effort["medium"]
    for effort in effort_order:
        if effort in by_effort:
            return by_effort[effort]
    return model_refs[0]


def order_representatives_first(model_refs: Sequence[str],
                                effort_order: Sequence[str] = EFFORT_ORDER) -> list[str]:
    """The refs with each line's representative first, the lines in the order they first appear."""
    ordered: list[str] = []
    for _line, group in group_by_line(model_refs):
        representative = representative_effort(group, effort_order)
        if representative is None:  # an empty group cannot happen; never order a nameless model
            continue
        ordered.append(representative)
        ordered.extend(ref for ref in group if ref != representative)
    return ordered


# --- progress ---------------------------------------------------------------------------------------

def _seconds(value: float) -> str:
    return f"{max(0.0, float(value)):.0f}s"


def compact_refs(model_refs: Sequence[str]) -> str:
    """``claude-opus-5-5-high, -low``: the line is written once, the other efforts of it as ``-effort``."""
    if not model_refs:
        return ""
    line = model_line_of(model_refs[0])
    parts: list[str] = [model_refs[0]]
    for ref in model_refs[1:]:
        effort = model_effort(ref)
        parts.append(f"-{effort}" if effort and model_line_of(ref) == line else ref)
    return ", ".join(parts)


class ProgressReporter:
    """The one-line-per-call progress of model work: stderr in the CLI, a list in the tests.

    ``emit`` is the callback seam: every line is one string, so a test captures the run without a terminal.
    """

    def __init__(self, emit: ProgressCallback | None = None) -> None:
        self._emit = emit

    @property
    def enabled(self) -> bool:
        return self._emit is not None

    def line(self, message: str) -> None:
        if self._emit is not None:
            self._emit(message)

    def start(self, backend: str, index: int, total: int, model_ref: str, kind: str) -> None:
        self.line(f"[{backend} {index}/{total}] {model_ref} {kind} ...")

    def finish(self, backend: str, index: int, total: int, model_ref: str, kind: str, status: str,
               seconds: float, detail: str | None = None) -> None:
        self.line(f"[{backend} {index}/{total}] {model_ref} {kind} {detail or status} ({_seconds(seconds)})")

    def skipped(self, backend: str, model_refs: Sequence[str], reason: str) -> None:
        if model_refs:
            self.line(f"[{backend}] {compact_refs(model_refs)} skipped: {reason}")


def short_error(status: str | None, error: str | None) -> str | None:
    """The first word of an error that is not the status itself (``ATTESTATION_FAILED: MODEL_SUBSTITUTED: ...``
    becomes ``MODEL_SUBSTITUTED``), for the end line of a call."""
    parts = [part.strip() for part in (error or "").split(":") if part.strip()]
    for part in parts:
        if part != (status or ""):
            return part
    return None


# --- the estimate -----------------------------------------------------------------------------------

def _latency_rows(db_path: Path | None) -> list[tuple[str, str, list[float]]]:
    """(backend, kind, latencies) of this database's past probe and measurement runs; empty when unreadable."""
    path = Path(db_path) if db_path is not None else None
    if path is None or not path.is_file():
        return []
    uri = f"file:{path.resolve().as_posix()}?mode=ro"
    try:
        with closing(sqlite3.connect(uri, uri=True, timeout=30)) as conn:
            probes = conn.execute("SELECT backend, metrics_json FROM model_probe_runs").fetchall()
            gates = conn.execute("SELECT backend, latency_seconds FROM model_benchmark_runs").fetchall()
    except sqlite3.Error:  # no table yet, or not a database: no past latency, so the default applies
        return []
    by_backend: dict[str, dict[str, list[float]]] = {}
    for backend, metrics_json in probes:
        try:
            value = json.loads(metrics_json or "{}").get("latency_seconds")
        except (ValueError, AttributeError):
            value = None
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
            by_backend.setdefault(str(backend), {}).setdefault("probe", []).append(float(value))
    for backend, latency in gates:
        if isinstance(latency, (int, float)) and not isinstance(latency, bool) and latency > 0:
            by_backend.setdefault(str(backend), {}).setdefault("gate", []).append(float(latency))
    return [(backend, kind, values) for backend, kinds in by_backend.items() for kind, values in kinds.items()]


def past_latencies(db_path: Path | None) -> dict[str, dict[str, float]]:
    """Median latency of this database's past probe and measurement runs, per backend.

    ``{"agy": {"probe": 22.0, "gate": 180.0}}``. A backend without runs has no entry, so the estimate falls back to
    ``DEFAULT_CALL_SECONDS`` per call for it.
    """
    out: dict[str, dict[str, float]] = {}
    for backend, kind, values in _latency_rows(db_path):
        if values:
            out.setdefault(backend, {})[kind] = float(statistics.median(values))
    return out


def estimate_work(probes: Mapping[str, int], gate_calls: Mapping[str, int],
                  latencies: Mapping[str, Mapping[str, float]] | None = None) -> dict[str, Any]:
    """The work of one run per backend and its expected minutes (the lanes run at the same time).

    Each backend's seconds are its probes times the median probe latency plus its gate calls times the median gate
    latency (``DEFAULT_CALL_SECONDS`` per call when this database has no past run of that kind). The total is the
    sum over the backends divided by the number of lanes.
    """
    latencies = latencies or {}
    backends = sorted({*probes, *gate_calls})
    per_backend: dict[str, dict[str, Any]] = {}
    total_seconds = 0.0
    for backend in backends:
        probe_count = int(probes.get(backend) or 0)
        gate_count = int(gate_calls.get(backend) or 0)
        if not probe_count and not gate_count:
            continue
        probe_seconds = float(latencies.get(backend, {}).get("probe") or DEFAULT_CALL_SECONDS)
        gate_seconds = float(latencies.get(backend, {}).get("gate") or DEFAULT_CALL_SECONDS)
        seconds = probe_count * probe_seconds + gate_count * gate_seconds
        total_seconds += seconds
        per_backend[backend] = {
            "probes": probe_count,
            "gate_calls": gate_count,
            "probe_seconds": round(probe_seconds, 1),
            "gate_seconds": round(gate_seconds, 1),
            "expected_seconds": round(seconds, 1),
        }
    lanes = max(1, len(per_backend))
    expected = total_seconds / lanes
    return {"lanes": lanes, "spends_quota": True, "backends": per_backend,
            "expected_seconds": round(expected, 1), "expected_minutes": round(expected / 60.0, 1)}


def estimate_for_run(db_path: Path, *, probe_max: int = 0, measure_max: int = 0,
                     quota: Mapping[str, float] | None = None,
                     backends: Sequence[str] | None = None) -> dict[str, Any]:
    """The estimate of a `models setup` / `models sync --probe --measure` run, before it spends anything.

    Probes are the probe candidates the run will take: the first ``probe_max`` of them in the order the run uses
    them, shared across the backends (``model_probes.share_probe_cap``), so one backend's catalogue cannot fill the
    cap and hide the other backends' probes. Gate calls are the measurement plan's, plus one gate per probe
    candidate: a model that passes its probe is gated in the same run, and the plan cannot know it before the probe
    ran. Before the first catalogue sync there is nothing to select from, so the discovery snapshot's models stand
    in for the probes: a first install still gets a real estimate instead of a misleading zero.

    ``backends`` narrows the estimate to the backends a run was told to measure (``models setup --backend``): the
    probes, the gate calls and the ``backends`` block list only those, which is what the run will really spend.
    """
    from agi_maestro.model_benchmarks import GATE_SUITES, measurement_plan
    from agi_maestro.model_probes import _discovery_snapshot, probe_candidates, share_probe_cap

    wanted = normalize_backends(backends)
    candidates: list[str] = []
    probes: dict[str, int] = {}
    if probe_max > 0:
        candidates = probe_candidates(db_path, only_unprobed=True, backends=wanted)["candidates"]
        if not candidates:
            snapshot = _discovery_snapshot(db_path)
            candidates = [model.ref for model in (snapshot.models if snapshot else [])
                          if wanted is None or model.backend in wanted]
        # The same cap the run applies, shared across the backends, so the estimate and the run agree.
        candidates, _deferred = share_probe_cap(candidates, probe_max)
        for ref in candidates:
            backend = split_model_ref(ref)[0]
            probes[backend] = probes.get(backend, 0) + 1
    gate_calls: dict[str, int] = {}
    if measure_max > 0:
        plan = measurement_plan(db_path, quota=quota, max_models=measure_max, backends=wanted)
        planned = {item["model"] for item in plan["todo"]}
        for item in plan["todo"]:
            backend = split_model_ref(item["model"])[0]
            gate_calls[backend] = gate_calls.get(backend, 0) + len(item.get("suites") or GATE_SUITES)
        # The run gates at most measure_max models, one effort per line: the newly probed models fill what the plan
        # left of that cap.
        room = max(0, measure_max - len(planned))
        pending = [group[0] for _line, group in group_by_line(ref for ref in candidates if ref not in planned)][:room]
        for ref in pending:
            backend = split_model_ref(ref)[0]
            gate_calls[backend] = gate_calls.get(backend, 0) + len(GATE_SUITES)
    return estimate_work(probes, gate_calls, past_latencies(db_path))


def format_estimate(estimate: Mapping[str, Any]) -> str:
    """The pre-spend estimate as the lines the CLI prints on stderr."""
    lines = ["Model measurement estimate (this spends model quota):"]
    backends = estimate.get("backends") or {}
    if not backends:
        lines.append("  nothing to probe or gate in this run.")
        return "\n".join(lines)
    for backend, item in backends.items():
        lines.append(f"  {backend}: {item['probes']} probe(s), {item['gate_calls']} gate call(s), "
                     f"about {float(item['expected_seconds']) / 60.0:.1f} min")
    lines.append(f"  {int(estimate.get('lanes') or 1)} backend lane(s) in parallel: about "
                 f"{float(estimate.get('expected_minutes') or 0.0):.1f} minute(s) in total.")
    return "\n".join(lines)


# --- the background setup ---------------------------------------------------------------------------

def measure_lock_path(app_home: Path) -> Path:
    """``locks/models-measure.lock``: the file the measurement lock is taken on (ADR 0015 §3)."""
    return app_home / "locks" / MODELS_MEASURE_LOCK


@contextmanager
def measure_lock(app_home: Path) -> Iterator[bool]:
    """Hold the one measurement lock for the body, or yield ``False`` when another measurement holds it.

    The measuring ``models`` commands in the foreground (``measure``, ``evidence`` and ``sync`` with ``--probe``,
    ``--measure`` or ``--evidence``) and the ``model_measure`` Engine job take it for their whole run, so two
    measurements never spend the same quota at the same time (ADR 0015 §3). ``models probe`` and ``models research``
    spend quota but take no lock, exactly as the terminal runs them. It is an OS file lock: a process that dies
    releases it, and a second holder answers BUSY instead of waiting. A file system that cannot lock at all is not a
    reason to refuse the measurement, so that case proceeds without the lock.
    """
    path = measure_lock_path(app_home)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = open(path, "a+b")
    try:
        try:
            acquired = osplatform.lock_exclusive(handle)
        except osplatform.LockUnsupported:
            yield True
            return
        if not acquired:
            yield False
            return
        try:
            yield True
        finally:
            osplatform.unlock(handle)
    finally:
        handle.close()


def _measure_job(db_path: Path) -> dict[str, Any] | None:
    """The newest ``model_measure`` job, active or finished, or ``None`` when none was ever enqueued."""
    from agi_maestro.engine import jobs
    from agi_maestro.engine.models import MODEL_MEASURE_KIND

    try:
        found = jobs.list_jobs(db_path, kind=MODEL_MEASURE_KIND, limit=1)
    except Exception:  # noqa: BLE001 - a database that cannot be read is "no measurement", not an error
        return None
    return found[0] if found else None


def _measure_job_backends(job: Mapping[str, Any]) -> list[str] | None:
    """The ``--backend`` filter of a ``model_measure`` job, read from its payload, or ``None`` when it names none."""
    try:
        payload = json.loads(str(job.get("payload_json") or "{}"))
    except (TypeError, ValueError):
        return None
    names = payload.get("backends") if isinstance(payload, Mapping) else None
    return [str(name) for name in names] if isinstance(names, list) and names else None


def _tail(path: Path, lines: int) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line for line in text.splitlines() if line.strip()][-max(0, lines):]


def setup_progress(db_path: Path, app_home: Path, *, lines: int = PROGRESS_TAIL_LINES) -> dict[str, Any]:
    """Whether the ``model_measure`` job is running, its log path and its last progress lines (read-only).

    The job row is the record (ADR 0015 §3): there is no ``_models`` lock file any more. ``running`` is true while
    the job is ``QUEUED``, ``RUNNING`` or ``WAITING``; a job that waits for the user (``NEEDS_ATTENTION``) is reported
    with its state and reason, so the user can see why the measurement stopped. ``backends`` is the job's
    ``--backend`` filter (``None`` when it measures every backend), so the owner sees which backends a run spends.
    """
    from agi_maestro import paths
    from agi_maestro.engine import jobs

    job = _measure_job(db_path)
    if job is None:
        return {"running": False, "job_id": None, "state": None, "pid": None, "started_at": None,
                "log_path": None, "last_lines": [], "not_before": None, "reason": None, "backends": None}
    state = str(job.get("state") or "")
    log_path = paths.engine_logs_dir(app_home) / f"job-{job['job_id']}.log"
    return {
        "running": state in (jobs.QUEUED, jobs.RUNNING, jobs.WAITING),
        "job_id": job.get("job_id"),
        "state": state,
        "pid": job.get("pid"),
        "started_at": job.get("started_at") or job.get("created_at"),
        "log_path": str(log_path),
        "last_lines": _tail(log_path, lines),
        "not_before": job.get("not_before"),
        "reason": job.get("error"),
        "backends": _measure_job_backends(job),
    }


def format_setup_progress(block: Mapping[str, Any]) -> str:
    """The `models progress` text view: the state, the backends it measures, the log path and its last lines."""
    if block.get("running"):
        head = (f"MODEL SETUP: running (job {block.get('job_id')}, state {block.get('state')}, "
                f"started {block.get('started_at') or '-'})")
    elif block.get("job_id"):
        head = f"MODEL SETUP: not running (job {block.get('job_id')} is {block.get('state')})"
        if block.get("reason"):
            head += f": {block.get('reason')}"
    else:
        head = "MODEL SETUP: not running"
    lines = [head]
    if block.get("backends"):
        # A filtered run (`models setup --backend vibe`) measures only the backends it names.
        lines.append(f"Backends: {', '.join(str(name) for name in block['backends'])}")
    lines.append(f"Log: {block.get('log_path') or '-'}")
    tail = block.get("last_lines") or []
    if tail:
        lines.append("Last progress lines:")
        lines.extend(f"  {line}" for line in tail)
    elif block.get("log_path"):
        lines.append("The log is empty.")
    return "\n".join(lines)
