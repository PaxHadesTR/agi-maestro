"""The measurement in the sandbox (ADR 0017 §3, "Where a benchmark runs", "Measurement").

One benchmark's paired measurement, run in containers and recorded:

- **the image** is the context's pinned ID, re-checked live, never a tag and never pulled: against each side's
  exported snapshot (:func:`agi_maestro.runtime_context.store.check_pins`) when the benchmark needs the application,
  and as the stored image IDs alone (:func:`agi_maestro.runtime_context.store.check_image_pins`) when it does not;
- **the code** is an :func:`agi_maestro.runtime_context.snapshot.export_snapshot` of each side's commit, mounted
  read-only at ``/work``;
- **the network** is ``none`` unless the benchmark declares ``needs_app``, in which case each side's benchmark
  container joins the network of a :class:`agi_maestro.runtime_context.sandbox.Sandbox` started for that side;
- **each run** is a fresh container with a run-scoped output volume, prepared and read by the pinned ``http-probe``
  image, so the benchmark's own image never needs a shell or a writable layer;
- **the output** is read through :func:`bounded_run`, which stops at :data:`MAX_OUTPUT_BYTES` + 1 bytes and kills the
  program: an output over the bound is ``unmeasured`` with the reason, never truncated;
- **the order** is 2 warm-up runs per side, discarded, then 7 pairs whose order inside each pair comes from a seed the
  row records;
- **the verdict** is :func:`agi_maestro.benchmarks.stats.evaluate`, and the row is
  :func:`agi_maestro.benchmarks.store.save_measurement`'s.

Nothing here raises for a measurement problem: a benchmark that fails, times out or does not parse, and a sandbox
that cannot start, are all ``unmeasured`` with the reason. :func:`measure_project` is the whole of one project's
measurement, under the Engine's measurement lock.
"""

from __future__ import annotations

import hashlib
import secrets
import shutil
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import audit_scope, ci_check, osplatform, paths, recovery, redaction
from agi_maestro.benchmarks import declarations, lock, parsers, stats, store
from agi_maestro.benchmarks.base import COMMIT_RE, last_completed_audit_commit, select_base
from agi_maestro.benchmarks.declarations import EXPORT_FLAGS
from agi_maestro.benchmarks.settings import lock_wait_seconds
from agi_maestro.db import connect
from agi_maestro.runtime_context import sandbox as sandbox_module
from agi_maestro.runtime_context import store as context_store
from agi_maestro.runtime_context.compose import ComposeError, parse_compose, read_compose_bytes
from agi_maestro.runtime_context.declaration import (
    DEFAULT_CONTEXT_CPUS,
    DEFAULT_CONTEXT_MEMORY_MB,
    DeclarationError,
    declaration_from_context,
    divide_caps,
)
from agi_maestro.runtime_context.sandbox import (
    LABEL_CONTEXT,
    LABEL_KEEP,
    DockerRunner,
    Sandbox,
    SandboxUnavailable,
    container_user,
    context_label_matches,
    default_runner,
    docker_argv,
    docker_isolates_networks,
    failure_reason,
    hardening_args,
    inspect_image,
    json_lines,
    label_args,
    labels_of,
    mount_unsafe_reason,
    resolve_probe_image,
)
from agi_maestro.runtime_context.snapshot import SnapshotError, export_snapshot

# The runs of one measurement (ADR 0017 §3, "Runs"): 2 warm-ups per side, discarded, then 7 pairs.
WARMUP_RUNS = 2
PAIRS = stats.PAIRS
SIDES: tuple[str, ...] = ("base", "head")

# The label that finds every container and volume of one measurement, and the names it builds.
LABEL_MEASUREMENT = "agimaestro.measurement"
CONTAINER_PREFIX = "agimaestro-bench-"
VOLUME_PREFIX = "agimaestro-bench-"
CONTAINER_WORKDIR = "/work"
OUTPUT_DIR = "/out"
RESULT_PATH = "/out/result.json"
# A benchmark gets one size-capped writable tmpfs: its output goes to its own volume, never to the layer.
BENCH_TMPFS = "/tmp:rw,nosuid,nodev,size=256m,mode=1777"
# The bound on the program's output and on the result file, the same bound the parsers apply.
MAX_OUTPUT_BYTES = parsers.MAX_RESULT_BYTES
# The reason a run whose output passed the bound records: the run is unmeasured, never truncated.
OUTPUT_TOO_LARGE_REASON = "the benchmark's output is larger than 4 MB"
RESULT_TOO_LARGE_REASON = "the result file is larger than 4 MB"
# The bounded reader's own numbers: one chunk, the poll of the process, and how long a killed process is reaped.
READ_CHUNK_BYTES = 64 * 1024
READ_POLL_SECONDS = 0.05
READER_JOIN_SECONDS = 5.0
KILL_WAIT_SECONDS = 10.0
HELPER_TIMEOUT_SECONDS = 60
VOLUME_TIMEOUT_SECONDS = 60
TEARDOWN_TIMEOUT_SECONDS = sandbox_module.TEARDOWN_TIMEOUT_SECONDS


class MeasurementError(RuntimeError):
    """A measurement cannot be taken; the message is the reason the stored row records."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = str(reason)


class OutputTooLarge(RuntimeError):
    """A program's output passed :data:`MAX_OUTPUT_BYTES`: the process was killed and the run is unmeasured."""

    def __init__(self, reason: str = OUTPUT_TOO_LARGE_REASON) -> None:
        super().__init__(reason)
        self.reason = str(reason)


# How often a running measurement renews its lock lease (ADR 0017 §3): a third of the lease, so one slow write never
# lets it expire.
LEASE_RENEW_SECONDS = lock.DEFAULT_LEASE_SECONDS / 3


class _LeaseHeartbeat:
    """Keep one measurement's lock lease alive while the benchmark runs (ADR 0017 §3).

    A single run is bounded by the benchmark's own timeout (300 s by default), but a whole measurement is 2 warm-up
    runs per side and 7 pairs — 16 to 18 container runs — and the lease is :data:`agi_maestro.benchmarks.lock.
    DEFAULT_LEASE_SECONDS` (120 s). Without a renewal the Engine's recovery pass found an expired lease under a
    measurement that was still running, dropped the row, and let another job measure on the same host.

    The heartbeat renews on a thread of its own, so a run that outlives the lease cannot lose it. A renewal that fails
    means the lock is gone (a recovery pass took it, or the row is not this measurement's any more): the heartbeat
    stops, ``lost`` is true, and the caller records the measurement as not exclusive. A renewal never raises into the
    measurement, and the thread is a daemon, so it can never keep the process alive.
    """

    def __init__(self, renew: Callable[[], bool], *, interval: float = LEASE_RENEW_SECONDS) -> None:
        self._renew = renew
        self._interval = max(0.0, float(interval))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.lost = False
        self.beats = 0

    def start(self) -> None:
        """Begin renewing the lease in the background; ``stop`` is what ends it."""
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._beat_until_stopped, name="agi-maestro-measure-lease", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        """Stop renewing: the measurement is over (or its teardown is). Waits at most a few seconds for the thread."""
        self._stop.set()
        thread = self._thread
        self._thread = None
        if thread is not None:
            thread.join(timeout=READER_JOIN_SECONDS)

    def beat(self) -> bool:
        """Renew the lease once; ``False`` when the lock is gone, which stops the heartbeat for good."""
        if self.lost:
            return False
        try:
            renewed = bool(self._renew())
        except Exception:  # noqa: BLE001 - a renewal never crashes a measurement
            renewed = False
        if not renewed:
            self.lost = True
            return False
        self.beats += 1
        return True

    def _beat_until_stopped(self) -> None:
        """One renewal per interval until the measurement ends or the lock is lost."""
        while not self._stop.wait(self._interval):
            if not self.beat():
                return


# The bounded reader's seam: the arguments after the `docker` command, and a timeout in seconds. It answers like
# `subprocess.run`, and raises :class:`OutputTooLarge` when the output passes the bound.
BoundedRunner = Callable[[list[str], float], subprocess.CompletedProcess]


# --- the bounded reader -----------------------------------------------------------------------------------------------

def bounded_run(
    argv: Sequence[str],
    *,
    stdin_text: str | None = None,
    timeout: float,
    limit: int = MAX_OUTPUT_BYTES,
) -> subprocess.CompletedProcess:
    """Run one program and read its output in chunks, never holding more than ``limit + 1`` bytes of it.

    ``subprocess.run(capture_output=True)`` buffers the whole output before any bound can be applied, so a program
    that writes gigabytes exhausts the CLI's memory before the bound is ever checked. Here each stream is read by its
    own thread in chunks of at most :data:`READ_CHUNK_BYTES`, never past ``limit + 1`` bytes; the process is killed as
    soon as either stream passes the bound and the call raises :class:`OutputTooLarge`. The deadline is ``timeout``,
    the run's own, and a program that passes it is killed and reported as :class:`subprocess.TimeoutExpired`, exactly
    as ``subprocess.run``'s own timeout is.

    The answer is decoded like the sandbox's runner decodes it (UTF-8, ``errors="replace"``), and the text it returns
    never encodes to more than ``limit`` bytes, so a parser's own bound can never fire on a bounded read.
    """
    command = [str(token) for token in argv]
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **osplatform.no_window_kwargs(),
    )
    buffers: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    passed = threading.Event()
    guard = threading.Lock()

    def drain(stream: Any, name: str) -> None:
        """Read one stream in chunks, never past ``limit + 1`` bytes; passing the bound is the event."""
        while True:
            with guard:
                room = limit + 1 - len(buffers[name])
            if room <= 0:
                passed.set()
                return
            try:
                chunk = stream.read(min(READ_CHUNK_BYTES, room))
            except (OSError, ValueError):
                return
            if not chunk:
                return
            with guard:
                buffers[name].extend(chunk)
            if len(buffers[name]) > limit:
                passed.set()
                return

    threads = [
        threading.Thread(target=drain, args=(proc.stdout, "stdout"), daemon=True),
        threading.Thread(target=drain, args=(proc.stderr, "stderr"), daemon=True),
    ]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + float(timeout)
    try:
        if stdin_text is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_text.encode("utf-8"))
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass
        while proc.poll() is None:
            if passed.wait(READ_POLL_SECONDS):
                _kill(proc)
                break
            if time.monotonic() >= deadline:
                _kill(proc)
                raise subprocess.TimeoutExpired(command, timeout)
    finally:
        for thread in threads:
            thread.join(READER_JOIN_SECONDS)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is None:
                continue
            try:
                stream.close()
            except (OSError, ValueError):
                pass
    if passed.is_set():
        raise OutputTooLarge()
    stdout = buffers["stdout"].decode("utf-8", "replace")
    stderr = buffers["stderr"].decode("utf-8", "replace")
    if len(stdout.encode("utf-8", "replace")) > limit:
        # Only an output that is not UTF-8 can grow when it is decoded: it is over the bound all the same.
        raise OutputTooLarge()
    return subprocess.CompletedProcess(
        args=command, returncode=proc.returncode, stdout=stdout, stderr=stderr
    )


def bounded_runner(runtime: ci_check.DockerRuntime) -> BoundedRunner:
    """The real bounded runner: ``Popen`` with the runtime's command, never a shell (see ``sandbox.docker_argv``)."""

    def run(args: list[str], timeout: float) -> subprocess.CompletedProcess:
        argv, stdin_text = docker_argv(runtime.command, args)
        return bounded_run(argv, stdin_text=stdin_text, timeout=timeout)

    return run


def _kill(proc: subprocess.Popen) -> None:
    """Kill a program and reap it; one that already exited is only reaped."""
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=KILL_WAIT_SECONDS)
    except (subprocess.TimeoutExpired, OSError):
        pass


# --- one benchmark ----------------------------------------------------------------------------------------------------

def measure(
    db: Path | str,
    *,
    project_key: str,
    context: Mapping[str, Any],
    repo_path: Path | str,
    head_commit: str,
    base_commit: str | None,
    benchmark: Any,
    owner: Mapping[str, Any],
    home: Path | str,
    run_id: str | None = None,
    exclusive: bool,
    seed: int | None = None,
    runner: DockerRunner | None = None,
    bounded: BoundedRunner | None = None,
    runtime: ci_check.DockerRuntime | None = None,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    renew: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Measure one benchmark against ``base_commit`` and store the row; never raises for a measurement problem.

    ``db`` is the database path, ``context`` the stored row :func:`agi_maestro.runtime_context.store.load_context`
    returns, ``benchmark`` a :class:`agi_maestro.benchmarks.declarations.Benchmark` or its record, and ``owner``
    ``{"job_id": ...}`` or ``{"pid": int, "process_start": int}``. ``exclusive`` says whether the host was held by the
    measurement lock. ``renew`` is the holder's lease renewal (``benchmarks.lock.renewer``): while it is given, the
    measurement renews its lease on a heartbeat of its own, so it never outlives it (ADR 0017 §3). A renewal that fails
    means the lock was lost, and the row is then stored with ``exclusive = 0``: its numbers were taken while another
    job may have been running. ``runner`` is the one Docker seam; ``bounded`` is the bounded reader the benchmark's own
    output and the result file are read through, and the real one is built from the runtime when it is ``None``. The
    returned document is the stored row plus the verdict's ``head_stat``, ``severity`` and ``scope_note``, which the
    table does not keep.
    """
    declaration = _declaration(benchmark)
    measurement_id = uuid.uuid4().hex
    seed_value = int(seed) if seed is not None else secrets.randbelow(2**31)
    argv_to_run = run_argv(declaration["argv"], declaration["parser"])
    row: dict[str, Any] = {
        "measurement_id": measurement_id,
        "run_id": run_id,
        "project_key": str(project_key),
        "name": declaration["name"],
        "metric": declaration["metric"],
        "unit": declaration["unit"],
        "direction": declaration["direction"],
        "argv_sha256": _argv_sha256(argv_to_run),
        "base_commit": base_commit,
        "head_commit": str(head_commit),
        "seed": seed_value,
        "budget": declaration["budget"],
        "exclusive": bool(exclusive),
    }
    measurement = _Measurement(
        context=context,
        repo_path=Path(repo_path),
        head_commit=str(head_commit),
        base_commit=base_commit,
        declaration=declaration,
        run_argv=argv_to_run,
        owner=owner,
        home=Path(home),
        run_id=run_id,
        measurement_id=measurement_id,
        seed=seed_value,
        runner=runner,
        bounded=bounded,
        runtime=runtime,
        clock=clock,
        sleep=sleep,
    )
    # The lease is renewed while the runs go on (ADR 0017 §3): a measurement is 16 to 18 container runs, so it outlives
    # a lease nobody renews, and the Engine's recovery pass would drop the lock under it.
    heartbeat = _LeaseHeartbeat(renew) if (renew is not None and exclusive) else None
    if heartbeat is not None:
        heartbeat.start()
    try:
        verdict = measurement.run()
    except (MeasurementError, SandboxUnavailable) as exc:
        verdict = {
            "base_samples": None,
            "head_samples": None,
            "head_raw": None,
            **_unmeasured(getattr(exc, "reason", str(exc)), declaration),
        }
    finally:
        if heartbeat is not None:
            heartbeat.stop()
        measurement.teardown()
    row.update(
        {
            "base_samples": verdict["base_samples"],
            "head_samples": verdict["head_samples"],
            "head_raw": verdict["head_raw"],
            "base_median": verdict["base_median"],
            "head_median": verdict["head_median"],
            "ratio_median": verdict["ratio_median"],
            "ratio_mad": verdict["ratio_mad"],
            "budget": verdict["budget"],
            "status": verdict["status"],
            "reason": verdict["reason"],
        }
    )
    # A lease the heartbeat could not renew means the host was no longer held by this measurement (ADR 0017 §3): the
    # row says so, so numbers taken while another job ran are never read as exclusive evidence.
    row["exclusive"] = bool(exclusive) and not (heartbeat is not None and heartbeat.lost)
    with connect(Path(db)) as conn:
        stored = store.save_measurement(conn, row)
        conn.commit()
    # `head_stat` is the statistic a budget is compared against (the median, or the budget's p95/p99): the table does
    # not keep it, and `stats.fix_accepted` needs it to decide whether a budgeted fix meets its budget.
    return {
        **stored,
        "head_stat": verdict["head_stat"],
        "severity": verdict["severity"],
        "scope_note": verdict["scope_note"],
    }


class _Measurement:
    """One benchmark's paired measurement: the snapshots, the containers, the samples and the teardown."""

    def __init__(
        self,
        *,
        context: Mapping[str, Any],
        repo_path: Path,
        head_commit: str,
        base_commit: str | None,
        declaration: Mapping[str, Any],
        run_argv: Sequence[str],
        owner: Mapping[str, Any],
        home: Path,
        run_id: str | None,
        measurement_id: str,
        seed: int,
        runner: DockerRunner | None,
        bounded: BoundedRunner | None,
        runtime: ci_check.DockerRuntime | None,
        clock: Callable[[], float] | None,
        sleep: Callable[[float], None] | None,
    ) -> None:
        self.context = dict(context)
        self.project_key = str(context.get("project_key") or "")
        self.repo_path = Path(repo_path)
        self.commits: dict[str, str | None] = {"base": base_commit, "head": head_commit}
        self.declaration = dict(declaration)
        self.run_argv = [str(token) for token in run_argv]
        self.owner = dict(owner)
        self.home = Path(home)
        self.run_id = run_id
        self.measurement_id = measurement_id
        self.seed = int(seed)
        self._runner = runner
        self._bounded = bounded
        self._runtime = runtime
        self._clock = clock or _monotonic
        self._sleep = sleep or _sleep

        # The measurement's own context id: 12 lowercase hex digits, so the reaper reads it as a context and the
        # directory under `<home>/runtime-contexts` is one it already sweeps.
        self.context_id = uuid.uuid4().hex[: sandbox_module.CONTEXT_ID_HEX_DIGITS]
        self.directory = paths.runtime_contexts_dir(self.home) / self.context_id
        self.snapshots: dict[str, Path] = {}
        self.sandboxes: dict[str, Sandbox] = {}
        self.image_id: str | None = None
        self.probe_image: str | None = None
        self.user = sandbox_module.DEFAULT_CONTAINER_USER
        self.cap: tuple[float, int] = (0.1, 64)
        self.errors: list[str] = []
        self._plan: Any = None
        self._runs = 0
        self._teardown_result: dict[str, Any] | None = None

    # --- the whole measurement ---------------------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """Take the measurement: the image, the code, the network, the runs and the verdict."""
        self._start_runtime()
        self._export_snapshots()
        self._check_pins()
        self._resolve_image()
        self._resolve_probe()
        self._start_sandboxes()
        self._divide_caps()
        samples = self._samples()
        return {**samples, **self._evaluate(samples)}

    # --- the runtime, the snapshots and the pins ---------------------------------------------------------------------

    def _start_runtime(self) -> None:
        """The runtime, the Docker 28 check, the one runner and the bounded reader: before anything else."""
        runtime = self._runtime if self._runtime is not None else ci_check.docker_runtime()
        if runtime is None:
            raise MeasurementError(sandbox_module.REASON_DOCKER_UNREACHABLE)
        self._runtime = runtime
        if not docker_isolates_networks(runtime.server_version):
            raise MeasurementError(
                f"Docker {runtime.server_version or 'of an unknown version'} cannot isolate the sandbox's network "
                f"from the host; Docker {sandbox_module.MIN_DOCKER_MAJOR}.0 or newer is needed"
            )
        if self._runner is None:
            self._runner = default_runner(runtime)
        if self._bounded is None:
            self._bounded = bounded_runner(runtime)

    def _export_snapshots(self) -> None:
        """Each side's commit as an export under ``<home>/runtime-contexts/<id>/<side>``, never the working tree."""
        for side in SIDES:
            commit = self.commits.get(side)
            if commit is None:
                continue
            try:
                exported = export_snapshot(self.repo_path, commit, self.directory / side)
            except (SnapshotError, OSError) as exc:
                raise MeasurementError(
                    f"the snapshot of commit {commit} cannot be exported: {exc}"
                ) from exc
            self.snapshots[side] = Path(str(exported["dest"]))

    def _check_pins(self) -> None:
        """The pins, live: the image IDs always, the compose file only when the benchmark needs the application.

        With ``needs_app`` false the benchmark container runs with ``--network none`` and only the pinned image, so the
        compose file of either snapshot plays no part: a base commit that lacks or changes it cannot make the
        measurement unmeasured. With ``needs_app`` true both snapshots are checked, because both sandboxes start from
        them.
        """
        if not self.declaration["needs_app"]:
            reasons = context_store.check_image_pins(
                self.context, inspect=self._inspect, runtime=self._runtime
            )
            if reasons:
                raise MeasurementError(
                    context_store.stale_reason(self.project_key, "; ".join(reasons))
                )
            return
        for side in SIDES:
            snapshot = self.snapshots.get(side)
            if snapshot is None:
                continue
            reasons = context_store.check_pins(
                self.context, repo_root=snapshot, inspect=self._inspect, runtime=self._runtime
            )
            if reasons:
                raise MeasurementError(
                    context_store.stale_reason(self.project_key, "; ".join(reasons))
                )

    def _inspect(self, argv: list[str]) -> str | None:
        """The real ``docker image inspect`` through the one runner, as the sandbox does it."""
        return inspect_image(self._docker, self._runtime, argv)

    # --- the image, the probe and the user ---------------------------------------------------------------------------

    def _resolve_image(self) -> None:
        """The pinned local ID of the declared image, never a tag; a reference the pins do not cover is stale."""
        reference = self._image_reference()
        pinned = self.context.get("image_ids")
        if not isinstance(pinned, Mapping) or reference not in pinned:
            raise MeasurementError(
                context_store.stale_reason(self.project_key, f'image "{reference}" has no pinned ID')
            )
        self.image_id = str(pinned[reference])
        self.user = container_user(self._docker, self.image_id)

    def _image_reference(self) -> str:
        """The image the context declares: the image itself, or the declared compose service's image.

        With ``needs_app`` false the image comes from the stored declaration alone: the compose file of either
        snapshot plays no part, because the benchmark container never joins the application's network.
        """
        if not self.declaration["needs_app"]:
            return self._stored_image()
        spec = self.context.get("spec")
        spec = spec if isinstance(spec, Mapping) else {}
        if str(self.context.get("mode") or "") != "compose":
            image = spec.get("image")
            if not isinstance(image, str) or not image:
                raise MeasurementError(
                    context_store.stale_reason(self.project_key, "the declaration names no image")
                )
            return image
        snapshot = self.snapshots.get("head") or self.snapshots.get("base")
        if snapshot is None:
            raise MeasurementError(
                context_store.stale_reason(self.project_key, "the snapshot was not exported")
            )
        compose = spec.get("compose")
        compose = compose if isinstance(compose, Mapping) else {}
        path = str(compose.get("path") or "")
        service = str(compose.get("service") or "")
        if not path or not service:
            raise MeasurementError(
                context_store.stale_reason(self.project_key, "the declaration names no compose file")
            )
        port = spec.get("port")
        try:
            data = read_compose_bytes(snapshot, path)
            plan = parse_compose(
                data,
                service=service,
                port=port if isinstance(port, int) and not isinstance(port, bool) else None,
            )
        except ComposeError as exc:
            raise MeasurementError(context_store.stale_reason(self.project_key, str(exc))) from exc
        self._plan = plan
        for entry in plan.services:
            if entry.name == plan.service:
                return entry.image
        raise MeasurementError(
            context_store.stale_reason(self.project_key, f"the compose file names no service {service!r}")
        )

    def _stored_image(self) -> str:
        """The image the stored declaration names, rebuilt from the stored context and the live repository.

        The declaration is the one the owner approved, read the way ``bench run``'s plan reads it: the image itself in
        image mode, the declared compose service's image in compose mode. No snapshot is read, so a base commit that
        lacks or changes the compose file cannot make a benchmark that needs no application unmeasured.
        """
        declaration = declaration_from_context(self.context, repo_root=self.repo_path)
        if declaration.mode == "compose" and declaration.compose is not None:
            for service in declaration.compose.services:
                if service.name == declaration.compose.service:
                    return str(service.image)
        image = str(declaration.image or "")
        if not image:
            raise MeasurementError(
                context_store.stale_reason(self.project_key, "the declaration names no image")
            )
        return image

    def _resolve_probe(self) -> None:
        """The pinned ``http-probe`` image: it prepares and reads the output volume, so it is needed before a run."""
        self.probe_image = resolve_probe_image(self._inspect, self._runtime)

    # --- the sandboxes and the caps ----------------------------------------------------------------------------------

    def _start_sandboxes(self) -> None:
        """One sandbox per side when the benchmark needs the application; both stay up for the whole measurement."""
        if not self.declaration["needs_app"]:
            return
        for side in SIDES:
            commit = self.commits.get(side)
            if commit is None:
                continue
            sandbox = Sandbox(
                self.context,
                self.repo_path,
                commit,
                owner=self.owner,
                home=self.home,
                run_id=self.run_id,
                extra_containers=1,
                runner=self._runner,
                runtime=self._runtime,
                clock=self._clock,
                sleep=self._sleep,
            )
            # Registered before the start, so a start that fails half-way is still torn down by `teardown`.
            self.sandboxes[side] = sandbox
            sandbox.start()

    def _divide_caps(self) -> None:
        """The benchmark's share of the context's cap: one container, plus each started sandbox's set and probe."""
        spec = self.context.get("spec")
        spec = spec if isinstance(spec, Mapping) else {}
        caps = spec.get("caps")
        caps = caps if isinstance(caps, Mapping) else {}
        cpus = caps.get("cpus")
        memory = caps.get("memory_mb")
        alive = 1
        if self.declaration["needs_app"]:
            # Only the sandboxes that were actually started count: with no base the head's is the only one.
            alive += (self._started_containers() + 1) * len(self.sandboxes)
        try:
            shares = divide_caps(
                float(cpus) if cpus is not None else DEFAULT_CONTEXT_CPUS,
                int(memory) if memory is not None else DEFAULT_CONTEXT_MEMORY_MB,
                alive,
            )
        except (DeclarationError, TypeError, ValueError) as exc:
            raise MeasurementError(f"the context's caps cannot be divided: {exc}") from exc
        self.cap = shares[0]

    def _started_containers(self) -> int:
        """How many containers one side's sandbox starts: the declared set, or one in image mode."""
        if self._plan is not None:
            return max(1, len(self._plan.services))
        return 1

    # --- the runs ----------------------------------------------------------------------------------------------------

    def _samples(self) -> dict[str, Any]:
        """2 warm-up runs per side, discarded, then 7 pairs in the seed's order; the head's raw values are pooled."""
        base_samples: list[float] = []
        head_samples: list[float] = []
        head_raw: list[float] = []
        for side in SIDES:
            if self.commits.get(side) is None:
                continue
            for _ in range(WARMUP_RUNS):
                self._run_once(side)
        for pair in stats.pair_order(self.seed):
            for side in pair:
                if self.commits.get(side) is None:
                    continue
                sample = self._run_once(side)
                if side == "base":
                    base_samples.append(sample.value)
                else:
                    head_samples.append(sample.value)
                    head_raw.extend(sample.raw)
        return {"base_samples": base_samples, "head_samples": head_samples, "head_raw": head_raw}

    def _run_once(self, side: str) -> parsers.ParsedSample:
        """One fresh container, its own output volume, and the parsed sample; the volume goes in a ``finally``."""
        self._runs += 1
        index = self._runs
        volume = self._volume_name(side, index)
        self._create_volume(volume)
        try:
            self._prepare_volume(volume)
            completed = self._run_benchmark(side, volume, index)
            if completed.returncode != 0:
                raise MeasurementError(
                    f"the benchmark exited {completed.returncode}{_stderr_detail(completed)}"
                )
            stdout = _bounded_text(completed.stdout)
            result_file = (
                self._read_result(volume)
                if self.declaration["parser"] in EXPORT_FLAGS
                else None
            )
            try:
                return parsers.parse_result(
                    self.declaration["parser"],
                    metric=self.declaration["metric"],
                    unit=self.declaration["unit"],
                    stdout=stdout,
                    result_file=result_file,
                )
            except parsers.BenchmarkParseError as exc:
                raise MeasurementError(f"the result cannot be parsed: {exc}") from exc
        finally:
            self._remove_volume(volume)

    def _create_volume(self, volume: str) -> None:
        """The run-scoped output volume, labelled like every other resource of the measurement."""
        completed = self._docker(
            ["volume", "create", *self._label_args(), volume], VOLUME_TIMEOUT_SECONDS
        )
        if completed.returncode != 0:
            raise MeasurementError(
                f"the output volume could not be created: "
                f"{failure_reason('docker volume create', completed)}"
            )

    def _remove_volume(self, volume: str) -> None:
        """Remove one run's volume; a failure is recorded and left to the teardown's label filter."""
        try:
            completed = self._docker(["volume", "rm", "-f", volume], VOLUME_TIMEOUT_SECONDS)
        except MeasurementError as exc:
            self.errors.append(str(exc))
            return
        if completed.returncode != 0:
            self.errors.append(failure_reason("docker volume rm", completed))

    def _prepare_volume(self, volume: str) -> None:
        """Make the volume writable by the benchmark's user with the pinned probe image, as root, no capability."""
        completed = self._docker_bounded(
            [
                "run", "--rm", "--pull", "never",
                "--network", "none",
                "--cap-drop=ALL",
                "--security-opt", "no-new-privileges:true",
                "--user", "0",
                "--read-only",
                "--entrypoint", "chmod",
                "-v", f"{volume}:{OUTPUT_DIR}",
                str(self.probe_image),
                "1777", OUTPUT_DIR,
            ],
            HELPER_TIMEOUT_SECONDS,
            too_large=OUTPUT_TOO_LARGE_REASON,
        )
        if completed.returncode != 0:
            raise MeasurementError(
                f"the output volume could not be made writable: "
                f"{failure_reason('docker run chmod', completed)}"
            )

    def _run_benchmark(self, side: str, volume: str, index: int) -> subprocess.CompletedProcess:
        """The benchmark's own container: the pinned image, the snapshot read-only at ``/work``, the volume at ``/out``.

        Its output is read through the bounded reader, so a program that writes more than :data:`MAX_OUTPUT_BYTES`
        is killed at the bound and the run is unmeasured, never buffered whole.
        """
        name = f"{CONTAINER_PREFIX}{self.measurement_id}-{side}-{index}"
        args = [
            "run", "--rm", "--pull", "never",
            "--name", name,
            "--network", self._network(side),
            *hardening_args(self.cap, tmpfs=(BENCH_TMPFS,)),
            "--user", self.user,
            "--mount",
            f"type=bind,src={self._mount_source(self.snapshots[side])},dst={CONTAINER_WORKDIR},readonly",
            "-w", CONTAINER_WORKDIR,
            "--mount", f"type=volume,src={volume},dst={OUTPUT_DIR}",
            *self._label_args(),
            str(self.image_id),
            *self.run_argv,
        ]
        return self._docker_bounded(
            args, float(self.declaration["timeout"]), too_large=OUTPUT_TOO_LARGE_REASON
        )

    def _read_result(self, volume: str) -> bytes:
        """The result file, read by the pinned probe image from the volume mounted read-only, bounded to 4 MB."""
        completed = self._docker_bounded(
            [
                "run", "--rm", "--pull", "never",
                "--network", "none",
                "--cap-drop=ALL",
                "--security-opt", "no-new-privileges:true",
                "--read-only",
                "-v", f"{volume}:{OUTPUT_DIR}:ro",
                "--entrypoint", "cat",
                str(self.probe_image),
                RESULT_PATH,
            ],
            HELPER_TIMEOUT_SECONDS,
            too_large=RESULT_TOO_LARGE_REASON,
        )
        if completed.returncode != 0:
            raise MeasurementError(
                f"the result file could not be read: {failure_reason('docker run cat', completed)}"
            )
        data = str(completed.stdout or "").encode("utf-8", "replace")
        if len(data) > MAX_OUTPUT_BYTES:
            raise MeasurementError(RESULT_TOO_LARGE_REASON)
        return data

    def _network(self, side: str) -> str:
        """``none`` without ``needs_app``, else that side's sandbox network: never a published port, never the host."""
        if not self.declaration["needs_app"]:
            return "none"
        sandbox = self.sandboxes.get(side)
        if sandbox is None or not sandbox.network:
            raise MeasurementError(f"the {side} sandbox has no network")
        return str(sandbox.network)

    def _volume_name(self, side: str, index: int) -> str:
        """``agimaestro-bench-<measurement>-<side>-<n>``, asserted to be a name a ``--mount`` option can carry."""
        text = f"{VOLUME_PREFIX}{self.measurement_id}-{side}-{index}"
        reason = mount_unsafe_reason(text)
        if reason is not None:
            raise MeasurementError(f"the output volume cannot be mounted: {reason}")
        return text

    def _mount_source(self, path: Path) -> str:
        """A host path as the runtime's Docker CLI must receive it, and never a character ``--mount`` cannot carry."""
        text = self._runtime.path(path) if self._runtime is not None else str(path)
        reason = mount_unsafe_reason(text)
        if reason is not None:
            raise MeasurementError(f"the snapshot path cannot be mounted: {reason}")
        return text

    def _label_args(self) -> list[str]:
        """The sandbox's labels plus ``agimaestro.measurement=<id>``, so the teardown finds every resource."""
        return label_args(
            context_id=self.context_id,
            run_id=self.run_id,
            project_key=self.project_key,
            owner=self.owner,
            extra={LABEL_MEASUREMENT: self.measurement_id},
        )

    # --- the verdict -------------------------------------------------------------------------------------------------

    def _evaluate(self, samples: Mapping[str, Any]) -> dict[str, Any]:
        """The ADR's four rules, in order, over the paired samples and the head's pooled raw values."""
        try:
            return stats.evaluate(
                direction=self.declaration["direction"],
                unit=self.declaration["unit"],
                budget=self.declaration["budget"],
                base_samples=samples["base_samples"] or None,
                head_samples=samples["head_samples"] or [],
                head_raw=samples["head_raw"] or None,
            )
        except ValueError as exc:
            return _unmeasured(str(exc), self.declaration)

    # --- the runner --------------------------------------------------------------------------------------------------

    def _docker(self, args: list[str], timeout: float) -> subprocess.CompletedProcess:
        """One Docker call through the one runner; a runner that cannot run is a :class:`MeasurementError`."""
        runner = self._runner
        if runner is None:
            raise MeasurementError(sandbox_module.REASON_DOCKER_UNREACHABLE)
        try:
            return runner(list(args), float(timeout))
        except subprocess.TimeoutExpired as exc:
            raise MeasurementError(
                f"docker {args[0] if args else 'call'} timed out after {timeout} s"
            ) from exc
        except OSError as exc:
            raise MeasurementError(f"docker could not be run: {type(exc).__name__}: {exc}") from exc

    def _docker_bounded(
        self, args: list[str], timeout: float, *, too_large: str
    ) -> subprocess.CompletedProcess:
        """One Docker call whose output is read through the bounded reader; over the bound is a failure.

        ``too_large`` is the reason the run records when the program's output passes :data:`MAX_OUTPUT_BYTES`: the
        reader has already killed it, and the run is ``unmeasured`` with that reason.
        """
        run = self._bounded
        if run is None:
            raise MeasurementError(sandbox_module.REASON_DOCKER_UNREACHABLE)
        try:
            return run(list(args), float(timeout))
        except OutputTooLarge as exc:
            raise MeasurementError(too_large) from exc
        except subprocess.TimeoutExpired as exc:
            raise MeasurementError(
                f"docker {args[0] if args else 'call'} timed out after {timeout} s"
            ) from exc
        except OSError as exc:
            raise MeasurementError(f"docker could not be run: {type(exc).__name__}: {exc}") from exc

    # --- the teardown ------------------------------------------------------------------------------------------------

    def teardown(self) -> dict[str, Any]:
        """Remove both sandboxes, every labelled container and volume, and the measurement directory; never raises.

        Every resource is found by ``--filter label=agimaestro.measurement=<id>``, never by name alone, and a resource
        labelled ``agimaestro.keep=true`` is never touched. A failure is collected in the result and never raised.
        """
        if self._teardown_result is not None:
            return self._teardown_result
        result: dict[str, Any] = {
            "context_id": self.context_id,
            "containers": [],
            "volumes": [],
            "sandboxes": [],
            "directory": False,
            "errors": list(self.errors),
        }
        self._teardown_result = result
        for side in SIDES:
            sandbox = self.sandboxes.get(side)
            if sandbox is None:
                continue
            try:
                result["sandboxes"].append({"side": side, "teardown": sandbox.teardown()})
            except Exception as exc:  # noqa: BLE001 - a teardown never raises
                result["errors"].append(f"the {side} sandbox could not be torn down: {exc}")
        deadline = self._clock() + TEARDOWN_TIMEOUT_SECONDS

        def remaining() -> float:
            return max(1.0, deadline - self._clock())

        def expired() -> bool:
            return self._clock() >= deadline

        def listing(*args: str) -> list[dict[str, Any]]:
            if expired():
                result["errors"].append(
                    f"the teardown deadline passed before docker {' '.join(args)} could list the resources"
                )
                return []
            try:
                return self._labelled(*args, timeout=remaining())
            except MeasurementError as exc:
                result["errors"].append(str(exc))
                return []

        def remove(args: list[str], action: str) -> bool:
            if expired():
                result["errors"].append(f"the teardown deadline passed before {action}")
                return False
            try:
                completed = self._docker(args, remaining())
            except MeasurementError as exc:
                result["errors"].append(str(exc))
                return False
            if completed.returncode != 0:
                result["errors"].append(failure_reason(action, completed))
                return False
            return True

        for row in listing("ps", "-a"):
            labels = labels_of(row)
            if labels.get(LABEL_KEEP) == "true":
                continue
            if not context_label_matches(labels, self.context_id):
                result["errors"].append(
                    f"a container names the context {labels.get(LABEL_CONTEXT)!r}, which is not this context id; "
                    "it is left alone"
                )
                continue
            container_id = str(row.get("ID") or "").strip()
            if not container_id:
                continue
            if remove(["rm", "-f", container_id], "docker rm"):
                result["containers"].append(container_id)
        for row in listing("volume", "ls"):
            labels = labels_of(row)
            if labels.get(LABEL_KEEP) == "true":
                continue
            if not context_label_matches(labels, self.context_id):
                result["errors"].append(
                    f"a volume names the context {labels.get(LABEL_CONTEXT)!r}, which is not this context id; "
                    "it is left alone"
                )
                continue
            name = str(row.get("Name") or "").strip()
            if not name:
                continue
            if remove(["volume", "rm", "-f", name], "docker volume rm"):
                result["volumes"].append(name)
        shutil.rmtree(self.directory, ignore_errors=True)
        result["directory"] = not self.directory.exists()
        return result

    def _labelled(self, *args: str, timeout: float) -> list[dict[str, Any]]:
        """Every resource of this measurement, found by its label and answered as JSON lines."""
        completed = self._docker(
            [
                *args,
                "--filter", f"label={LABEL_MEASUREMENT}={self.measurement_id}",
                "--format", "json",
            ],
            timeout,
        )
        if completed.returncode != 0:
            raise MeasurementError(failure_reason(f"docker {' '.join(args)}", completed))
        return json_lines(completed.stdout or "")


# --- one project ------------------------------------------------------------------------------------------------------

def measure_project(
    db: Path | str,
    *,
    project_key: str,
    names: Sequence[str] | None = None,
    owner: Mapping[str, Any],
    home: Path | str,
    job_id: str | None = None,
    default_branch: str | None = None,
    config: Mapping[str, Any] | None = None,
    run_id: str | None = None,
    seed: int | None = None,
    runner: DockerRunner | None = None,
    bounded: BoundedRunner | None = None,
    runtime: ci_check.DockerRuntime | None = None,
    clock: Callable[[], float] | None = None,
    sleep: Callable[[float], None] | None = None,
    now_fn: Callable[[], datetime] | None = None,
    git: Callable[..., str] | None = None,
) -> dict[str, Any]:
    """Measure one project's declared benchmarks under the measurement lock, and return the document.

    A job (``job_id``) takes the lock with :func:`agi_maestro.benchmarks.lock.acquire_exclusive` and answers
    ``{"status": "parked", "reason": ...}`` when it cannot, so the caller parks it with
    :func:`agi_maestro.benchmarks.lock.park_waiting`. A foreground process takes it with
    :func:`agi_maestro.benchmarks.lock.try_acquire` and measures with ``exclusive = 0`` when it cannot. The lock is
    released in a ``finally``. The benchmarks are measured in declaration order
    (:func:`agi_maestro.benchmarks.declarations.resolve_benchmarks_ordered`). A project with no runtime context, or a
    stale one, measures nothing: every benchmark is ``unmeasured`` with the reason (``bench run`` refuses a missing
    context with exit 2 before it gets here).
    """
    key = str(project_key or "").strip()
    if not key:
        raise store.BenchmarksError("a project key is required")
    if config is None:
        try:
            config = paths.load_config()
        except paths.ConfigError as exc:
            raise store.BenchmarksError(f"the configuration file cannot be read: {exc}") from exc
    wait_seconds = lock_wait_seconds(config)
    with connect(Path(db)) as conn:
        row = conn.execute(
            "SELECT project_key, repo_path, repo_rubric_hash FROM projects WHERE project_key=?", (key,)
        ).fetchone()
        if row is None:
            raise store.BenchmarksError(f"project {key!r} is not registered")
        repo_text = str(row["repo_path"] or "").strip()
        approved = str(row["repo_rubric_hash"]) if row["repo_rubric_hash"] else None
        last_audit = last_completed_audit_commit(conn, key)
    repo_path = Path(repo_text) if repo_text else None
    resolved = declarations.resolve_benchmarks_ordered(
        key, config=config, repo_path=repo_path, approved_hash=approved
    )
    selected = _selected_benchmarks(resolved.get("benchmarks") or [], names)
    document: dict[str, Any] = {
        "project": key,
        "head": None,
        "base": None,
        "base_reason": None,
        "exclusive": False,
        "benchmarks": [],
    }
    if repo_path is None:
        return _nothing_measured(document, selected, "the project has no registered repository")
    context, reason = _ready_context(db, key)
    if context is None:
        return _nothing_measured(document, selected, reason)
    branch = str(default_branch or "").strip() or (audit_scope.default_branch(repo_path) or "")
    if branch:
        chosen = select_base(
            repo_path, default_branch=branch, last_audit_commit=last_audit, git=git
        )
    else:
        chosen = {
            "base": None,
            "head": _head_commit(repo_path, git),
            "reason": "the repository has no default branch",
        }
    head = chosen.get("head")
    base = chosen.get("base")
    document["head"] = head
    document["base"] = base
    document["base_reason"] = chosen.get("reason")
    if not head:
        return _nothing_measured(
            document, selected, str(chosen.get("reason") or "the repository has no commit")
        )
    now_fn = now_fn or (lambda: datetime.now(timezone.utc))
    sleep_fn = sleep or _sleep
    acquired = False
    renew: Callable[[], bool] | None = None
    if job_id:
        outcome = lock.acquire_exclusive(
            db,
            job_id=str(job_id),
            now_fn=now_fn,
            sleep_fn=sleep_fn,
            lock_wait_seconds=wait_seconds,
        )
        if outcome in (lock.BUSY, lock.TIMEOUT):
            return {"status": "parked", "reason": lock.LOCK_WAIT_REASON, "outcome": outcome}
        exclusive = True
        # The lock is this job's for the whole measurement, so it is renewed while every benchmark runs (ADR 0017 §3).
        renew = lock.renewer(db, job_id=str(job_id))
    else:
        pid = owner.get("pid")
        if pid is None:
            raise ValueError("a foreground measurement needs the pid of the process that runs it")
        acquired = lock.try_acquire(
            db, pid=pid, process_start=owner.get("process_start"), now=now_fn()
        )
        exclusive = bool(acquired)
        renew = lock.renewer(db, pid=pid) if acquired else None
    document["exclusive"] = bool(exclusive)
    try:
        for record in selected:
            stored = measure(
                db,
                project_key=key,
                context=context,
                repo_path=repo_path,
                head_commit=str(head),
                base_commit=str(base) if base else None,
                benchmark=record,
                owner=owner,
                home=home,
                run_id=run_id,
                exclusive=exclusive,
                seed=seed,
                runner=runner,
                bounded=bounded,
                runtime=runtime,
                clock=clock,
                sleep=sleep,
                renew=renew,
            )
            document["benchmarks"].append(
                _entry(record, stored, str(stored.get("measurement_id") or ""))
            )
    finally:
        if job_id:
            lock.release(db, job_id=str(job_id))
        elif acquired:
            lock.release(db, pid=owner.get("pid"))
    return document


def _ready_context(db: Path | str, project_key: str) -> tuple[dict[str, Any] | None, str]:
    """The stored context when its pins hold, or ``None`` and the reason every benchmark is unmeasured."""
    try:
        document = context_store.context_document(db, project_key)
    except context_store.ContextError as exc:
        raise store.BenchmarksError(str(exc)) from exc
    contexts = document.get("contexts") or []
    entry = contexts[0] if contexts else {}
    state = str(entry.get("state") or "none")
    if state == "ready":
        with connect(Path(db)) as conn:
            context = context_store.load_context(conn, project_key)
        if context is not None:
            return context, ""
    if state == "none":
        return None, (
            f"project {project_key!r} has no runtime context; "
            f"run `agimaestro context set --project {project_key}`"
        )
    reasons = [str(item) for item in entry.get("reasons") or [] if str(item).strip()]
    return None, "; ".join(reasons) or "the runtime context is stale"


def _nothing_measured(
    document: dict[str, Any], selected: Sequence[Mapping[str, Any]], reason: str
) -> dict[str, Any]:
    """The document of a measurement that started nothing: every benchmark ``unmeasured`` with the reason."""
    document["benchmarks"] = [
        _entry(record, _unmeasured(reason, _declaration(record))) for record in selected
    ]
    return document


def _selected_benchmarks(
    records: Sequence[Mapping[str, Any]], names: Sequence[str] | None
) -> list[dict[str, Any]]:
    """The declared benchmarks in declaration order, limited to ``names`` when it is given."""
    ordered = [dict(record) for record in records]
    if not names:
        return ordered
    wanted = [str(name).strip() for name in names if str(name).strip()]
    known = {str(record.get("name") or "") for record in ordered}
    unknown = [name for name in wanted if name not in known]
    if unknown:
        raise store.BenchmarksError(
            "the project declares no benchmark named "
            + ", ".join(repr(name) for name in unknown)
        )
    keep = set(wanted)
    return [record for record in ordered if str(record.get("name") or "") in keep]


def _entry(
    record: Mapping[str, Any],
    verdict: Mapping[str, Any],
    measurement_id: str | None = None,
) -> dict[str, Any]:
    """One benchmark's line of the document: what it is, what it measured and what the verdict says."""
    return {
        "name": str(record.get("name") or ""),
        "status": str(verdict.get("status") or stats.UNMEASURED),
        "reason": verdict.get("reason"),
        "severity": verdict.get("severity"),
        "base_median": verdict.get("base_median"),
        "head_median": verdict.get("head_median"),
        "ratio_median": verdict.get("ratio_median"),
        "measurement_id": measurement_id,
    }


# --- the declaration --------------------------------------------------------------------------------------------------

def _declaration(benchmark: Any) -> dict[str, Any]:
    """One benchmark's fields, from a :class:`Benchmark` or its record; a malformed one is the caller's error."""
    if isinstance(benchmark, Mapping):
        record = dict(benchmark)
    else:
        record = benchmark.as_record()
    name = str(record.get("name") or "").strip()
    metric = str(record.get("metric") or "").strip()
    if not name or not metric:
        raise ValueError("a benchmark needs a name and a metric")
    parser = str(record.get("parser") or "")
    if parser not in parsers.PARSERS:
        raise ValueError(f"unknown parser {parser!r}; known parsers: {', '.join(parsers.PARSERS)}")
    argv = [str(token) for token in record.get("argv") or []]
    if not argv:
        raise ValueError(f"the benchmark {name!r} has no argv")
    timeout = record.get("timeout")
    return {
        "name": name,
        "argv": argv,
        "parser": parser,
        "metric": metric,
        "unit": str(record.get("unit") or "s"),
        "direction": str(record.get("direction") or stats.LOWER),
        "timeout": (
            int(timeout)
            if isinstance(timeout, int) and not isinstance(timeout, bool)
            else declarations.DEFAULT_TIMEOUT_SECONDS
        ),
        "needs_app": bool(record.get("needs_app")),
        "budget": stats.budget_document(record.get("budget")),
    }


def run_argv(argv: Sequence[str], parser: str) -> list[str]:
    """The argv the container runs: the declaration's, with the program's export flag appended (ADR 0017 §3)."""
    flag = EXPORT_FLAGS.get(parser)
    if flag is None:
        return [str(token) for token in argv]
    if parser == "pytest-benchmark":
        return [*[str(token) for token in argv], f"{flag}={RESULT_PATH}"]
    return [*[str(token) for token in argv], flag, RESULT_PATH]


def _argv_sha256(argv: Sequence[str]) -> str:
    """The SHA-256 of the argv that ran: its tokens joined by a NUL, so no two argv can collide."""
    return hashlib.sha256("\0".join(str(token) for token in argv).encode("utf-8")).hexdigest()


def _unmeasured(reason: str, declaration: Mapping[str, Any]) -> dict[str, Any]:
    """The verdict of a measurement that produced nothing: ``unmeasured`` with the reason, and no medians."""
    return {
        "status": stats.UNMEASURED,
        "reason": str(reason),
        "base_median": None,
        "head_median": None,
        "ratio_median": None,
        "ratio_mad": None,
        "head_stat": None,
        "severity": None,
        "scope_note": None,
        "direction": str(declaration.get("direction") or stats.LOWER),
        "unit": str(declaration.get("unit") or "s"),
        "budget": declaration.get("budget"),
    }


def _head_commit(repo_path: Path, git: Callable[..., str] | None) -> str | None:
    """``HEAD`` as a commit id, or ``None`` when the repository has no commit."""
    run = git if git is not None else recovery.git_output
    text = str(run(repo_path, "rev-parse", "HEAD") or "").strip().lower()
    return text if COMMIT_RE.fullmatch(text) else None


def _bounded_text(text: Any) -> str:
    """The program's output as text, refused when it is over :data:`MAX_OUTPUT_BYTES`.

    The bounded reader already stops at the bound; this is the same rule for a runner that is not the reader, and it
    never cuts: an output over the bound is a failure, never a truncated string, so a multi-byte character is never
    split and no replacement character can push the text back over the bound.
    """
    value = str(text or "")
    if len(value.encode("utf-8", "replace")) > MAX_OUTPUT_BYTES:
        raise MeasurementError(OUTPUT_TOO_LARGE_REASON)
    return value


def _stderr_detail(completed: subprocess.CompletedProcess) -> str:
    """The first stderr line of a failed run, redacted, or nothing."""
    stderr = str(completed.stderr or "").strip()
    first = stderr.splitlines()[0] if stderr else ""
    return f": {redaction.redact_text(first)[:200]}" if first else ""


def _monotonic() -> float:
    return time.monotonic()


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


__all__ = [
    "BENCH_TMPFS",
    "BoundedRunner",
    "CONTAINER_PREFIX",
    "CONTAINER_WORKDIR",
    "HELPER_TIMEOUT_SECONDS",
    "KILL_WAIT_SECONDS",
    "LABEL_MEASUREMENT",
    "MAX_OUTPUT_BYTES",
    "MeasurementError",
    "OUTPUT_DIR",
    "OUTPUT_TOO_LARGE_REASON",
    "OutputTooLarge",
    "PAIRS",
    "READER_JOIN_SECONDS",
    "READ_CHUNK_BYTES",
    "READ_POLL_SECONDS",
    "RESULT_PATH",
    "RESULT_TOO_LARGE_REASON",
    "SIDES",
    "TEARDOWN_TIMEOUT_SECONDS",
    "VOLUME_PREFIX",
    "VOLUME_TIMEOUT_SECONDS",
    "WARMUP_RUNS",
    "bounded_run",
    "bounded_runner",
    "measure",
    "measure_project",
    "run_argv",
]
