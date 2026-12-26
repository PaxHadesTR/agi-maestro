"""The sandboxed start (ADR 0017 §1, "Where it runs", "Labels, teardown and orphans", "The application's own logs").

The program starts the repository's application itself, inside a hardened container sandbox, and never against an
application already running on the machine. :class:`Sandbox` is the whole of it:

- **the pins** are checked first (:func:`agi_maestro.runtime_context.store.check_pins`), with the real
  ``docker image inspect`` through the one runner, and a stale declaration is a :class:`SandboxUnavailable` before any
  container is started. A compose context re-parses the compose file of the *exported snapshot*, never the live
  repository, and its SHA-256 must equal the pin;
- **the snapshot** is an export of the audited commit (:mod:`agi_maestro.runtime_context.snapshot`), mounted read-only
  into the declared service only;
- **the network** is one ``--internal`` network per start, and every container, network and volume carries the context
  labels: ``agimaestro.context``, ``agimaestro.run_id``, the owner (``agimaestro.job_id`` or ``agimaestro.pid`` and
  ``agimaestro.process_start``) and ``agimaestro.project``;
- **every container** is started with ``--cap-drop=ALL``, ``--security-opt=no-new-privileges:true``, ``--read-only``,
  size-capped ``tmpfs`` at ``/tmp`` and ``/run``, ``HOME=/tmp``, ``--pids-limit 512``, the log options, and a CPU and
  memory share of the context's cap that never adds up to more than the cap. No port is ever published, no host path
  is mounted writable and the Docker socket is never mounted;
- **readiness** is one ``curl`` probe every two seconds from the pinned ``http-probe`` image, on the same network with
  the same hardening. Redirects are never followed and only a 2xx answer is ready;
- **the logs** are read with ``docker logs``, bounded, and fed line by line to the in-memory pipeline; nothing raw is
  ever written to disk;
- **teardown** is bounded and idempotent, finds every resource by its context label (never by name alone), never
  touches a holder container (``agimaestro.keep=true``), and deletes the snapshot directory.

Every Docker call goes through one injectable runner, :data:`DockerRunner`: the arguments after the ``docker``
command, and a timeout in seconds. It is never a shell.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import ci_check, osplatform, paths, redaction, tool_runner
from agi_maestro.runtime_context import store
from agi_maestro.runtime_context.compose import (
    ComposeError,
    ComposePlan,
    compose_digest,
    ServicePlan,
    parse_compose,
    read_compose_bytes,
)
from agi_maestro.runtime_context.declaration import (
    DEFAULT_CONTEXT_CPUS,
    DEFAULT_CONTEXT_MEMORY_MB,
    DEFAULT_START_TIMEOUT_SECONDS,
    DeclarationError,
    Inspect,
    divide_caps,
    resolve_image_id,
)
from agi_maestro.runtime_context.snapshot import SnapshotError, export_snapshot
from agi_maestro.runtime_signals.pipeline import ExtractedSignature, process_log_lines

# The one Docker seam: the arguments after the `docker` command, and a timeout in seconds.
DockerRunner = Callable[[list[str], float], subprocess.CompletedProcess]

# The readiness probe's entry in `tools.json` (ADR 0017 §1).
PROBE_TOOL = "http-probe"
PROBE_INTERVAL_SECONDS = 2
PROBE_TIMEOUT_SECONDS = 5
PROBE_COMMAND_TIMEOUT_SECONDS = 30
INSPECT_TIMEOUT_SECONDS = 30
LIST_TIMEOUT_SECONDS = 30
START_TIMEOUT_SECONDS = 120
LOGS_TIMEOUT_SECONDS = 60
TEARDOWN_TIMEOUT_SECONDS = 60
# The logs of one container are bounded before they reach the pipeline: 4 MB, and the last 20,000 lines.
MAX_LOG_BYTES = 4 * 1024 * 1024
LOG_TAIL_LINES = 20000

# The container name prefix and the network name prefix: `agimaestro-ctx-<context_id>`.
CONTAINER_PREFIX = "agimaestro-ctx-"
NETWORK_PREFIX = "agimaestro-ctx-"
CONTAINER_WORKDIR = "/work"
IMAGE_MODE_SERVICE = "app"
# The declared service also answers to this name on the sandbox's network. A browser reaches the application by it,
# never by the service's own name: a single-label name that is a top-level domain on the HSTS preload list (`app`,
# `dev`, `page`, ...) makes Chromium upgrade `http://app:8080` to HTTPS and fail (found live). A name with a hyphen
# is never a top-level domain.
TARGET_ALIAS = "agimaestro-target"

# The network gives the host no address in it (Docker's gateway mode "isolated", Docker 28.0+). `--internal` alone
# still puts the gateway address on the host's bridge, and a host service listening on any address (`0.0.0.0`, `::`)
# answers the containers there: found live, a WSL host's port 80 was reachable from an `--internal` network. Docker
# refuses "isolated" without `--internal`; an older Docker could ignore the option, so the start refuses it instead.
ISOLATED_NETWORK_OPTIONS: tuple[str, ...] = (
    "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
    "-o", "com.docker.network.bridge.gateway_mode_ipv6=isolated",
)
MIN_DOCKER_MAJOR = 28


def docker_isolates_networks(server_version: str | None) -> bool:
    """Whether the Docker server can give an internal network no host address (gateway mode "isolated", 28.0+).

    An unknown or unreadable version cannot be shown to isolate, so it answers ``False``.
    """
    match = re.match(r"\s*v?(\d+)\.", str(server_version or ""))
    return bool(match) and int(match.group(1)) >= MIN_DOCKER_MAJOR


def docker_isolation_reason(server_version: str | None) -> str:
    """Why this Docker cannot run the sandbox: the one sentence the start, the checks and the plan's warning use."""
    return (
        f"Docker {server_version or 'of an unknown version'} cannot isolate the sandbox's network from the host; "
        f"Docker {MIN_DOCKER_MAJOR}.0 or newer is needed"
    )

# A context id: 12 lowercase hex digits. It is generated here, and every place that reads one back from a Docker
# label checks it against this pattern before it is used to build a path or a name.
CONTEXT_ID_RE = re.compile(r"^[0-9a-f]{12}$")
CONTEXT_ID_HEX_DIGITS = 12

# The labels every container, network and volume of a context carries (ADR 0017 §1).
LABEL_CONTEXT = "agimaestro.context"
LABEL_RUN_ID = "agimaestro.run_id"
LABEL_JOB_ID = "agimaestro.job_id"
LABEL_PID = "agimaestro.pid"
LABEL_PROCESS_START = "agimaestro.process_start"
LABEL_PROJECT = "agimaestro.project"
LABEL_KEEP = "agimaestro.keep"
# The file one start writes into its context directory before it exports the snapshot: the owner's pid and process
# start time, so the reaper's age sweep can tell a start in progress from an orphan of a start that died.
OWNER_FILE_NAME = "owner.json"

# The hardening every container gets, the probe included.
TMPFS_TMP = "/tmp:rw,nosuid,nodev,size=64m,mode=1777"
TMPFS_RUN = "/run:rw,nosuid,nodev,size=16m,mode=1777"
PIDS_LIMIT = "512"
LOG_OPT_SIZE = "max-size=10m"
LOG_OPT_FILE = "max-file=2"
DEFAULT_CONTAINER_USER = "1000:1000"
# The characters a Docker `--mount` option cannot carry: the option is a CSV, so a comma, an `=`, a quote, a
# whitespace or a control character would add an option of its own.
MOUNT_UNSAFE_CHARS: frozenset[str] = frozenset(",=\"'")

# The reasons a check puts in the report's scope (ADR 0017 §1, "When the context cannot run").
REASON_DOCKER_UNREACHABLE = "Docker is not reachable on this host"
REASON_PROBE_IMAGE_MISSING = (
    "the http-probe image is not present; run agimaestro tools pull --tool http-probe"
)


class SandboxUnavailable(RuntimeError):
    """The sandbox cannot start, with the reason a check puts in the report's scope."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = str(reason)


# ``wsl.exe -e`` refuses an empty argument (``E_INVALIDARG``, found live), and a compose command often has one
# (``redis-server --save ""``). Through WSL such a call reads its arguments NUL-separated from stdin and ``exec``s
# Docker with them: no shell parses an argument, the exit code is Docker's own, and the call is never split in two.
WSL_ARGV_FROM_STDIN = 'args=(); while IFS= read -r -d "" a; do args+=("$a"); done; exec docker "${args[@]}"'


def _through_wsl(command: Sequence[str]) -> bool:
    """Whether the runtime's command is ``wsl.exe -e docker``."""
    return (
        len(command) >= 3
        and Path(str(command[0])).name.lower() == "wsl.exe"
        and str(command[-1]) == "docker"
    )


def docker_argv(command: Sequence[str], args: Sequence[str]) -> tuple[list[str], str | None]:
    """The process argv and its stdin for one Docker call: argv only, or, through WSL with an empty argument, stdin."""
    if _through_wsl(command) and any(arg == "" for arg in args):
        if any("\0" in str(arg) for arg in args):
            raise SandboxUnavailable("an argument holds a NUL character and cannot be passed to Docker")
        return [*command[:-1], "bash", "-c", WSL_ARGV_FROM_STDIN], "".join(f"{arg}\0" for arg in args)
    return [*command, *args], None


def default_runner(runtime: ci_check.DockerRuntime) -> DockerRunner:
    """The real runner: ``subprocess.run`` with the runtime's command, never a shell (see :func:`docker_argv`)."""

    def run(args: list[str], timeout: float) -> subprocess.CompletedProcess:
        argv, stdin_text = docker_argv(runtime.command, args)
        options: dict[str, Any] = {"input": stdin_text} if stdin_text is not None else {"stdin": subprocess.DEVNULL}
        return subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            **options,
            **osplatform.no_window_kwargs(),
        )

    return run


# --- the helpers the benchmark runner shares ---------------------------------------------------------------------------

def label_args(
    *,
    context_id: str | None,
    run_id: str | None,
    project_key: str,
    owner: Mapping[str, Any],
    extra: Mapping[str, str] | None = None,
) -> list[str]:
    """``--label`` for every label of a context, in a stable order (ADR 0017 §1).

    ``extra`` adds the labels a later part needs on its own resources; the benchmark runner adds
    ``agimaestro.measurement=<id>`` so its containers and volumes are found by that filter alone.
    """
    labels: dict[str, str] = {
        LABEL_CONTEXT: str(context_id or ""),
        LABEL_RUN_ID: str(run_id or ""),
        LABEL_PROJECT: project_key,
    }
    job_id = owner.get("job_id")
    if job_id:
        labels[LABEL_JOB_ID] = str(job_id)
    else:
        labels[LABEL_PID] = str(owner.get("pid") or "")
        labels[LABEL_PROCESS_START] = (
            "" if owner.get("process_start") is None else str(owner.get("process_start"))
        )
    for key, value in (extra or {}).items():
        labels[str(key)] = str(value)
    out: list[str] = []
    for key in sorted(labels):
        out += ["--label", f"{key}={labels[key]}"]
    return out


def hardening_args(
    caps: tuple[float, int], *, tmpfs: Sequence[str] = (TMPFS_TMP, TMPFS_RUN)
) -> list[str]:
    """The hardening every container gets, the probe and the benchmark included (ADR 0017 §1, §3).

    ``tmpfs`` is the size-capped writable set: ``/tmp`` and ``/run`` for the application and the probe, ``/tmp`` alone
    for a benchmark, whose output goes to its own volume.
    """
    args = [
        "--cap-drop=ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
    ]
    for mount in tmpfs:
        args += ["--tmpfs", mount]
    args += [
        "-e", "HOME=/tmp",
        "--pids-limit", PIDS_LIMIT,
        "--log-opt", LOG_OPT_SIZE,
        "--log-opt", LOG_OPT_FILE,
        "--cpus", cpus_text(caps[0]),
        "--memory", f"{caps[1]}m",
        "--memory-swap", f"{caps[1]}m",
    ]
    return args


def inspect_image(
    run: Callable[[list[str], float], subprocess.CompletedProcess],
    runtime: ci_check.DockerRuntime | None,
    argv: list[str],
) -> str | None:
    """The real ``docker image inspect`` through one runner (see :meth:`Sandbox._inspect`).

    ``resolve_image_id`` builds the argv from the runtime it was given; that prefix is dropped here so the call goes
    through the runner like every other one. A non-zero exit whose stderr says the image does not exist is a missing
    image; any other failure is a :class:`DeclarationError`, so a daemon outage is never reported as a missing image.
    """
    command = list(runtime.command) if runtime is not None else []
    args = list(argv)
    if command and args[: len(command)] == command:
        args = args[len(command):]
    completed = run(args, INSPECT_TIMEOUT_SECONDS)
    if completed.returncode != 0:
        stderr = str(completed.stderr or "")
        lowered = stderr.lower()
        if "no such image" in lowered or "no such object" in lowered:
            return None
        first = stderr.strip().splitlines()[0] if stderr.strip() else ""
        detail = redaction.redact_text(first)[:200] or f"exit code {completed.returncode}"
        raise DeclarationError(f"Docker could not inspect the image: {detail}")
    return (completed.stdout or "").strip() or None


def resolve_probe_image(inspect: Inspect | None, runtime: ci_check.DockerRuntime | None) -> str:
    """The local ID of the pinned ``http-probe`` image; a missing one is a :class:`SandboxUnavailable`."""
    try:
        spec = tool_runner.load_tools().get(PROBE_TOOL)
    except tool_runner.ToolConfigError as exc:
        raise SandboxUnavailable(f"the http-probe image is not pinned: {exc}") from exc
    if spec is None:
        raise SandboxUnavailable(REASON_PROBE_IMAGE_MISSING)
    try:
        image_id = resolve_image_id(spec.image, inspect=inspect, runtime=runtime)
    except DeclarationError as exc:
        raise SandboxUnavailable(f"the http-probe image cannot be inspected: {exc}") from exc
    if image_id is None:
        raise SandboxUnavailable(REASON_PROBE_IMAGE_MISSING)
    return image_id


def container_user(
    run: Callable[[list[str], float], subprocess.CompletedProcess], image_id: str
) -> str:
    """The image's configured user when it is set and not root, else :data:`DEFAULT_CONTAINER_USER`."""
    completed = run(
        ["image", "inspect", "--format", "{{.Config.User}}", "--", image_id], INSPECT_TIMEOUT_SECONDS
    )
    if completed.returncode != 0:
        return DEFAULT_CONTAINER_USER
    return non_root_user((completed.stdout or "").strip())


class Sandbox:
    """One start of a project's declared application, in the hardened sandbox.

    ``context`` is the stored row :func:`agi_maestro.runtime_context.store.load_context` returns, ``repo_path`` the
    project's registered repository, ``commit`` the audited commit and ``home`` the program's data directory (the
    snapshot lives under :func:`agi_maestro.paths.runtime_contexts_dir`). ``owner`` is ``{"job_id": ...}`` for an
    Engine job or ``{"pid": int, "process_start": int}`` for a foreground command. ``run_id`` is ``None`` for
    ``context check``, which stores nothing. ``extra_containers`` reserves the slots later parts use for the browser
    and the benchmark runner, so the caps already account for them.
    """

    def __init__(
        self,
        context: Mapping[str, Any],
        repo_path: Path,
        commit: str,
        *,
        owner: Mapping[str, Any],
        home: Path,
        run_id: str | None = None,
        extra_containers: int = 0,
        runner: DockerRunner | None = None,
        runtime: ci_check.DockerRuntime | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        if not isinstance(context, Mapping):
            raise ValueError("the sandbox needs a stored runtime context")
        if not isinstance(owner, Mapping) or not (owner.get("job_id") or owner.get("pid")):
            raise ValueError("the sandbox needs an owner: a job id, or a pid and its process start time")
        if isinstance(extra_containers, bool) or not isinstance(extra_containers, int) or extra_containers < 0:
            raise ValueError(f"extra_containers must be a non-negative whole number, not {extra_containers!r}")
        self.context = dict(context)
        self.project_key = str(context.get("project_key") or "")
        self.mode = str(context.get("mode") or "")
        spec = context.get("spec")
        self.spec: Mapping[str, Any] = spec if isinstance(spec, Mapping) else {}
        self.repo_path = Path(repo_path)
        self.commit = str(commit or "").strip()
        self.owner = dict(owner)
        self.home = Path(home)
        self.run_id = run_id
        self.extra_containers = int(extra_containers)
        self._runner = runner
        self._runtime = runtime
        self._clock = clock or _monotonic
        self._sleep = sleep or _sleep

        self.context_id: str | None = None
        self.network: str | None = None
        self.snapshot: dict[str, Any] | None = None
        self.seconds_to_ready: float | None = None
        self.ready = False
        self.log_errors: list[str] = []
        self._context_dir: Path | None = None
        self._snapshot_dir: Path | None = None
        self._containers: list[str] = []
        self._probe_image: str | None = None
        self._probe_caps: tuple[float, int] = (0.1, 64)
        self._plan: ComposePlan | None = None
        self._teardown_result: dict[str, Any] | None = None

    # --- the context manager -----------------------------------------------------------------------------------------

    def __enter__(self) -> "Sandbox":
        try:
            self.start()
        except BaseException:
            # A start that failed half-way still leaves labelled resources behind: they are removed here, and the
            # reason is what the caller sees.
            try:
                self.teardown()
            except Exception:  # noqa: BLE001 - the start's own reason is what the caller must see
                pass
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        self.teardown()
        return False

    # --- the start ---------------------------------------------------------------------------------------------------

    def start(self) -> dict[str, Any]:
        """Start the sandbox and wait for readiness; returns the start document.

        Raises :class:`SandboxUnavailable` with the reason a check puts in the report's scope: Docker unreachable, a
        stale declaration, a missing image, a missing probe image, an application that crashed or never became ready.
        """
        runtime = self._resolve_runtime()
        if runtime is None:
            raise SandboxUnavailable(REASON_DOCKER_UNREACHABLE)
        self._runtime = runtime
        if not docker_isolates_networks(runtime.server_version):
            raise SandboxUnavailable(docker_isolation_reason(runtime.server_version))
        if self._runner is None:
            self._runner = default_runner(runtime)
        # 1. The identity and the labels.
        self.context_id = uuid.uuid4().hex[:CONTEXT_ID_HEX_DIGITS]
        self._context_dir = paths.runtime_contexts_dir(self.home) / self.context_id
        self._snapshot_dir = self._context_dir / "snapshot"
        self._write_owner_file()
        # 2. The snapshot: an export of the audited commit, never the live working tree. A failure here is a reason,
        #    never an exception the caller does not catch. The export keeps its own GIT_TIMEOUT_SECONDS bound, and the
        #    start's deadline begins after it: a slow export must not eat the readiness budget (see step 8).
        try:
            self.snapshot = export_snapshot(self.repo_path, self.commit, self._snapshot_dir)
        except (SnapshotError, OSError) as exc:
            raise SandboxUnavailable(
                f"the snapshot of commit {self.commit} cannot be exported: {exc}"
            ) from exc
        # 3. The pins: the compose file of the *exported snapshot*, and every image's live ID through the one runner.
        #    A stale declaration is refused before any container runs, and the snapshot this call exported goes with
        #    it: a start() called directly must not leave it for the reaper's 60 s sweep.
        try:
            reasons = store.check_pins(
                self.context, repo_root=self._snapshot_dir, inspect=self._inspect, runtime=runtime
            )
            if reasons:
                raise SandboxUnavailable(store.stale_reason(self.project_key, "; ".join(reasons)))
            self._plan = self._plan_from_snapshot()
        except SandboxUnavailable:
            self._discard_snapshot()
            raise
        services = self._services()
        # 4. The probe image, before anything is started: a missing one is a reason, never a half-started context.
        self._probe_image = self._resolve_probe_image()
        # 5. The internal network, recorded only once Docker created it.
        network = f"{NETWORK_PREFIX}{self.context_id}"
        self._create(
            ["network", "create", "--internal", *ISOLATED_NETWORK_OPTIONS, *self._label_args(), network],
            "the internal network",
        )
        self.network = network
        # 6. The named volumes of the started set, created fresh for this run.
        for volume in self._volumes_in_use():
            self._create(
                ["volume", "create", *self._label_args(), self._volume_source(volume)],
                f"the volume {volume!r}",
            )
        # 7. The caps: every started container, the probe, and the slots later parts reserve.
        caps = self._divide_caps(len(services) + 1 + self.extra_containers)
        self._probe_caps = caps[-1]
        # 8. Every service, in dependency order. The readiness deadline starts here: the export and the pin checks
        #    above are bounded by their own timeouts, and a slow one must not leave the probe a single attempt.
        deadline = self._clock() + self._start_timeout()
        for index, service in enumerate(services):
            self._wait_for_dependencies(service, deadline)
            self._start_service(service, caps[index])
        # 9. Readiness, from the pinned probe image.
        self.seconds_to_ready = self._wait_until_ready(deadline)
        self.ready = True
        return self.document()

    def _write_owner_file(self) -> None:
        """Record the owning process in the context directory, before the export that can outlive the age sweep.

        The first labelled resource exists only after the export and the pin checks, and the export writes under
        ``snapshot/``, so the context directory's own mtime is the start's: a start whose export takes more than
        :data:`agi_maestro.runtime_context.reaper.ORPHAN_DIRECTORY_SECONDS` looked like an orphan of a dead start and
        was swept mid-export (found in the release audit). The file names the process doing the export, so the sweep
        can tell the two apart. A start is never failed by its own bookkeeping.
        """
        if self._context_dir is None:
            return
        pid = os.getpid()
        try:
            self._context_dir.mkdir(parents=True, exist_ok=True)
            (self._context_dir / OWNER_FILE_NAME).write_text(
                json.dumps({"pid": int(pid), "process_start": osplatform.process_start(pid)}),
                encoding="utf-8",
            )
        except OSError:
            return

    def _discard_snapshot(self) -> None:
        """Remove the snapshot directory this start created, so a refused start leaves nothing on disk."""
        if self._context_dir is not None:
            shutil.rmtree(self._context_dir, ignore_errors=True)
        self.snapshot = None

    def document(self) -> dict[str, Any]:
        """What the start produced: the identity, the network, the containers and the snapshot's counts."""
        return {
            "context_id": self.context_id,
            "project_key": self.project_key,
            "commit": self.commit,
            "network": self.network,
            "containers": list(self._containers),
            "ready": self.ready,
            "seconds_to_ready": self.seconds_to_ready,
            "snapshot": self.snapshot,
            "log_errors": list(self.log_errors),
        }

    # --- the logs ----------------------------------------------------------------------------------------------------

    def logs(self) -> list[ExtractedSignature]:
        """The application's logs, scrubbed and mined in memory; nothing raw is ever written to disk.

        ``docker logs --timestamps --tail 20000`` for each started container, bounded to
        :data:`MAX_LOG_BYTES` per container, fed line by line to
        :func:`agi_maestro.runtime_signals.pipeline.process_log_lines` with the snapshot as the repository the frames
        are mapped against. A ``docker logs`` that fails is recorded in :attr:`log_errors` and its output is never fed
        to the pipeline: Docker's own error text is not the application's log.
        """
        if not self._containers or self._snapshot_dir is None:
            return []
        lines: list[str] = []
        for name in self._containers:
            completed = self._run(
                ["logs", "--timestamps", "--tail", str(LOG_TAIL_LINES), name], LOGS_TIMEOUT_SECONDS
            )
            if completed.returncode != 0:
                self.log_errors.append(failure_reason("docker logs", completed))
                continue
            # The two streams are split into lines separately: a stdout without a trailing newline must not glue its
            # last line to the first line of stderr. The bound is per container, not per stream: one container never
            # contributes more than MAX_LOG_BYTES, whichever stream the bytes came from.
            remaining = MAX_LOG_BYTES
            for stream in (completed.stdout, completed.stderr):
                if remaining <= 0:
                    break
                data = str(stream or "").encode("utf-8", "replace")[:remaining]
                remaining -= len(data)
                lines.extend(data.decode("utf-8", "replace").splitlines())
        return mine_timestamped_lines(lines, repo_path=self._snapshot_dir)

    # --- teardown ----------------------------------------------------------------------------------------------------

    def teardown(self) -> dict[str, Any]:
        """Remove every labelled resource and the snapshot directory; bounded, idempotent, never raising.

        Every resource is found by ``--filter label=agimaestro.context=<id>``, never by name alone, and a resource
        labelled ``agimaestro.keep=true`` (a holder container) is never touched. Every call uses the remaining time of
        the :data:`TEARDOWN_TIMEOUT_SECONDS` budget, a listing that fails is recorded in ``errors``, and no removal is
        issued once the deadline has passed. A failure is collected in the result and never raised.
        """
        if self._teardown_result is not None:
            return self._teardown_result
        result: dict[str, Any] = {
            "context_id": self.context_id,
            "containers": [],
            "network": None,
            "volumes": [],
            "snapshot": False,
            "errors": [],
        }
        self._teardown_result = result
        if self.context_id is None:
            return result
        deadline = self._clock() + TEARDOWN_TIMEOUT_SECONDS

        def remaining() -> float:
            return max(1.0, deadline - self._clock())

        def expired() -> bool:
            return self._clock() >= deadline

        def listing(*args: str) -> list[dict[str, Any]]:
            """The labelled rows of one kind; a failure is recorded and that kind is left alone."""
            if expired():
                result["errors"].append(
                    f"the teardown deadline passed before docker {' '.join(args)} could list the resources"
                )
                return []
            try:
                return self._labelled(*args, timeout=remaining())
            except SandboxUnavailable as exc:
                result["errors"].append(str(exc))
                return []

        def remove(args: list[str], action: str) -> bool:
            """One removal within the budget; ``False`` when it failed or the deadline had passed."""
            if expired():
                result["errors"].append(f"the teardown deadline passed before {action}")
                return False
            try:
                completed = self._run(args, remaining())
            except SandboxUnavailable as exc:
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
        for row in listing("network", "ls"):
            labels = labels_of(row)
            if labels.get(LABEL_KEEP) == "true":
                continue
            if not context_label_matches(labels, self.context_id):
                result["errors"].append(
                    f"a network names the context {labels.get(LABEL_CONTEXT)!r}, which is not this context id; "
                    "it is left alone"
                )
                continue
            name = str(row.get("Name") or row.get("ID") or "").strip()
            if not name:
                continue
            if remove(["network", "rm", name], "docker network rm"):
                result["network"] = name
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
        if self._context_dir is not None:
            shutil.rmtree(self._context_dir, ignore_errors=True)
            result["snapshot"] = not self._context_dir.exists()
        return result

    # --- the runner and the runtime ----------------------------------------------------------------------------------

    def _resolve_runtime(self) -> ci_check.DockerRuntime | None:
        if self._runtime is not None:
            return self._runtime
        return ci_check.docker_runtime()

    def _run(self, args: list[str], timeout: float) -> subprocess.CompletedProcess:
        """One Docker call through the one runner; a runner that cannot run is a :class:`SandboxUnavailable`."""
        runner = self._runner
        if runner is None:
            raise SandboxUnavailable(REASON_DOCKER_UNREACHABLE)
        try:
            return runner(list(args), float(timeout))
        except subprocess.TimeoutExpired as exc:
            raise SandboxUnavailable(f"docker {args[0] if args else 'call'} timed out after {timeout} s") from exc
        except OSError as exc:
            raise SandboxUnavailable(f"docker could not be run: {type(exc).__name__}: {exc}") from exc

    def _inspect(self, argv: list[str]) -> str | None:
        """The real ``docker image inspect`` through the sandbox's one runner.

        ``resolve_image_id`` builds the argv from the runtime it was given; that prefix is dropped here so the call
        goes through the runner like every other one. A non-zero exit whose stderr says the image does not exist is a
        missing image; any other failure is a :class:`DeclarationError`, so a daemon outage is never reported as a
        missing image.
        """
        return inspect_image(self._run, self._runtime, argv)

    def _create(self, args: list[str], what: str) -> None:
        """One Docker create call: a non-zero exit is a :class:`SandboxUnavailable` with the first stderr line."""
        completed = self._run(args, LIST_TIMEOUT_SECONDS)
        if completed.returncode != 0:
            raise SandboxUnavailable(
                f"{what} could not be created: {failure_reason('docker ' + ' '.join(args[:2]), completed)}"
            )

    # --- the labels --------------------------------------------------------------------------------------------------

    def _label_args(self) -> list[str]:
        """``--label`` for every label of the context, in a stable order."""
        return label_args(
            context_id=self.context_id,
            run_id=self.run_id,
            project_key=self.project_key,
            owner=self.owner,
        )

    # --- the plan ----------------------------------------------------------------------------------------------------

    def _plan_from_snapshot(self) -> ComposePlan | None:
        """The compose plan of the *exported* file, whose SHA-256 must equal the pin; ``None`` in image mode."""
        if self.mode != "compose":
            return None
        compose = self.spec.get("compose")
        path = compose.get("path") if isinstance(compose, Mapping) else None
        service = compose.get("service") if isinstance(compose, Mapping) else None
        if not path or not service:
            raise SandboxUnavailable(
                store.stale_reason(self.project_key, "the declaration names no compose file")
            )
        if self._snapshot_dir is None:  # pragma: no cover - the snapshot is exported before this is called
            raise SandboxUnavailable(store.stale_reason(self.project_key, "the snapshot was not exported"))
        try:
            data = read_compose_bytes(self._snapshot_dir, str(path))
        except ComposeError as exc:
            raise SandboxUnavailable(store.stale_reason(self.project_key, str(exc))) from exc
        pinned = self.context.get("compose_sha256")
        digest = compose_digest(data)
        if not pinned or digest != str(pinned):
            raise SandboxUnavailable(
                store.stale_reason(
                    self.project_key,
                    f"the exported compose file {path} does not match the pin (sha256 {digest})",
                )
            )
        port = self.spec.get("port")
        try:
            return parse_compose(
                data,
                service=str(service),
                port=port if isinstance(port, int) and not isinstance(port, bool) else None,
            )
        except ComposeError as exc:
            raise SandboxUnavailable(store.stale_reason(self.project_key, str(exc))) from exc

    def _services(self) -> list[ServicePlan]:
        """The started set in dependency order; image mode is one service named ``app``."""
        if self.mode == "compose":
            return list(self._plan.services) if self._plan is not None else []
        image = str(self.spec.get("image") or "")
        argv = [str(token) for token in self.spec.get("argv") or []]
        environment = self.spec.get("environment")
        port = self.spec.get("port")
        return [
            ServicePlan(
                name=IMAGE_MODE_SERVICE,
                image=image,
                command=argv,
                environment=dict(environment) if isinstance(environment, Mapping) else {},
                ports=[port] if isinstance(port, int) and not isinstance(port, bool) else [],
            )
        ]

    def _declared_service_name(self) -> str:
        """The service the snapshot is mounted into: the declared one, or ``app`` in image mode."""
        if self.mode == "compose" and self._plan is not None:
            return self._plan.service
        return IMAGE_MODE_SERVICE

    def _volumes_in_use(self) -> list[str]:
        """Every declared volume the started set mounts, in the order it first appears."""
        used: list[str] = []
        for service in self._services():
            for mount in service.volumes:
                if mount.name not in used:
                    used.append(mount.name)
        return used

    def _volume_name(self, volume: str) -> str:
        """``agimaestro-ctx-<context_id>-<volume>``: the run-scoped name of one declared volume."""
        return f"{NETWORK_PREFIX}{self.context_id}-{volume}"

    def _volume_source(self, volume: str) -> str:
        """The run-scoped name of one declared volume, asserted to be a name a ``--mount`` option can carry.

        The name is one this module built, so the check is an assertion, not a filter: a comma, an ``=``, a quote, a
        whitespace or a control character would add an option of its own to the ``type=volume,src=...`` CSV.
        """
        text = self._volume_name(volume)
        reason = mount_unsafe_reason(text)
        if reason is not None:
            raise SandboxUnavailable(f"the volume {volume!r} cannot be mounted: {reason}")
        return text

    def _container_name(self, service: str) -> str:
        """``agimaestro-ctx-<context_id>-<service>``: the run-scoped name of one container."""
        return f"{CONTAINER_PREFIX}{self.context_id}-{service}"

    # --- the caps ----------------------------------------------------------------------------------------------------

    def _divide_caps(self, n_containers: int) -> list[tuple[float, int]]:
        """The context's cap divided over every container, the probe and the reserved slots included."""
        caps = self.spec.get("caps")
        cpus = caps.get("cpus") if isinstance(caps, Mapping) else None
        memory = caps.get("memory_mb") if isinstance(caps, Mapping) else None
        try:
            return divide_caps(
                float(cpus) if cpus is not None else DEFAULT_CONTEXT_CPUS,
                int(memory) if memory is not None else DEFAULT_CONTEXT_MEMORY_MB,
                n_containers,
            )
        except (DeclarationError, TypeError, ValueError) as exc:
            raise SandboxUnavailable(f"the context's caps cannot be divided: {exc}") from exc

    def _start_timeout(self) -> int:
        """The declared start timeout, in seconds."""
        readiness = self.spec.get("readiness")
        value = readiness.get("start_timeout_seconds") if isinstance(readiness, Mapping) else None
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return int(value)
        return DEFAULT_START_TIMEOUT_SECONDS

    # --- starting one service ----------------------------------------------------------------------------------------

    def _wait_for_dependencies(self, service: ServicePlan, deadline: float) -> None:
        """Wait for every ``depends_on`` condition of one service, within the start timeout.

        A dependency that exits ends the wait at once with its exit code, whatever its condition: a container that
        crashed under ``service_started`` or ``service_healthy`` never comes back, so waiting for the full start
        timeout would only delay the reason. ``service_completed_successfully`` with code 0 is the one exit that is
        the condition itself.
        """
        for name, condition in service.depends_on.items():
            container = self._container_name(name)
            while True:
                state = self._container_state(container)
                if state is None:
                    raise SandboxUnavailable(
                        f"the container of service {name!r} is gone before {service.name!r} started"
                    )
                if _condition_met(condition, state):
                    break
                if state["exited"]:
                    raise SandboxUnavailable(
                        f"service {name!r} exited with code {state['exit_code']} before {service.name!r} started"
                    )
                if self._clock() >= deadline:
                    raise SandboxUnavailable(
                        f"service {name!r} did not reach {condition} within the start timeout"
                    )
                self._sleep(PROBE_INTERVAL_SECONDS)

    def _start_service(self, service: ServicePlan, caps: tuple[float, int]) -> None:
        """Start one service with the full hardening, by its pinned image ID, and record its container."""
        name = self._container_name(service.name)
        image_id = self._image_id(service.image)
        args = [
            "run", "-d", "--pull", "never",
            "--name", name,
            "--network", str(self.network),
            "--network-alias", service.name,
            *(
                ["--network-alias", TARGET_ALIAS]
                if service.name == self._declared_service_name()
                else []
            ),
            *hardening_args(caps),
            *self._label_args(),
            "--user", self._container_user(image_id),
        ]
        for key, value in service.environment.items():
            args += ["-e", f"{key}={value}"]
        for mount in service.volumes:
            spec = f"type=volume,src={self._volume_source(mount.name)},dst={mount.target}"
            if mount.read_only:
                spec += ",readonly"
            args += ["--mount", spec]
        args += _healthcheck_args(service.healthcheck)
        entrypoint = list(service.entrypoint)
        if entrypoint:
            args += ["--entrypoint", entrypoint[0]]
        workdir = service.working_dir
        if service.name == self._declared_service_name():
            # The snapshot is mounted read-only, and only into the declared service (ADR 0017 §1).
            target = workdir or CONTAINER_WORKDIR
            args += [
                "--mount",
                f"type=bind,src={self._mount_source(self._snapshot_dir)},dst={target},readonly",
            ]
            workdir = target
        if workdir:
            # `-w` applies to every service that declares one, the dependencies included.
            args += ["-w", workdir]
        args.append(image_id)
        args += [*entrypoint[1:], *service.command]
        completed = self._run(args, START_TIMEOUT_SECONDS)
        if completed.returncode != 0:
            raise SandboxUnavailable(
                f"the container of service {service.name!r} could not start: {failure_reason('docker run', completed)}"
            )
        self._containers.append(name)

    def _mount_source(self, path: Path | None) -> str:
        """A host path as a ``--mount`` source: the runtime's own form, and never a character the option cannot carry.

        The path is one this module built, so the check is an assertion, not a filter: a path that holds a comma, an
        ``=``, a quote, a whitespace or a control character would add an option of its own to the CSV.
        """
        text = self._runtime_path(path)
        reason = mount_unsafe_reason(text)
        if reason is not None:
            raise SandboxUnavailable(f"the snapshot path cannot be mounted: {reason}")
        return text

    def _runtime_path(self, path: Path | None) -> str:
        """A host path as the runtime's Docker CLI must receive it (WSL conversion on Windows)."""
        target = Path(path) if path is not None else Path(".")
        runtime = self._runtime
        return runtime.path(target) if runtime is not None else str(target)

    def _image_id(self, reference: str) -> str:
        """The pinned local ID of one image; a reference the pins do not cover is a stale declaration."""
        pinned = self.context.get("image_ids")
        if isinstance(pinned, Mapping) and reference in pinned:
            return str(pinned[reference])
        raise SandboxUnavailable(
            store.stale_reason(self.project_key, f'image "{reference}" has no pinned ID')
        )

    def _container_user(self, image_id: str) -> str:
        """The image's configured user when it is set and not root, else :data:`DEFAULT_CONTAINER_USER`."""
        return container_user(self._run, image_id)

    def _container_state(self, name: str) -> dict[str, Any] | None:
        """One container's state, or ``None`` when Docker cannot describe it."""
        completed = self._run(["inspect", "--format", "{{json .State}}", name], INSPECT_TIMEOUT_SECONDS)
        if completed.returncode != 0:
            return None
        try:
            state = json.loads((completed.stdout or "").strip() or "{}")
        except ValueError:
            return None
        if not isinstance(state, Mapping):
            return None
        health = state.get("Health")
        status = str(state.get("Status") or "")
        return {
            "running": bool(state.get("Running")),
            "status": status,
            "exit_code": int(state.get("ExitCode") or 0),
            "health": str(health.get("Status") or "") if isinstance(health, Mapping) else "",
            "exited": status in ("exited", "dead"),
        }

    # --- readiness ---------------------------------------------------------------------------------------------------

    def _resolve_probe_image(self) -> str:
        """The local ID of the pinned ``http-probe`` image; a missing one is a :class:`SandboxUnavailable`."""
        return resolve_probe_image(self._inspect, self._runtime)

    def _wait_until_ready(self, deadline: float) -> float:
        """Probe the declared service every two seconds until a 2xx answer or the start timeout."""
        started = self._clock()
        service = self._declared_service_name()
        port = self.spec.get("port")
        readiness = self.spec.get("readiness")
        path = str(readiness.get("path") or "/") if isinstance(readiness, Mapping) else "/"
        url = f"http://{service}:{port}{path}"
        last = "no answer"
        while True:
            state = self._container_state(self._container_name(service))
            if state is not None and state["exited"]:
                raise SandboxUnavailable(
                    f"the application exited with code {state['exit_code']} before it became ready"
                )
            completed = self._run(self._probe_args(url), PROBE_COMMAND_TIMEOUT_SECONDS)
            status = (completed.stdout or "").strip()
            if completed.returncode == 0 and len(status) == 3 and status.startswith("2"):
                return round(self._clock() - started, 3)
            last = status or f"curl exited {completed.returncode}"
            if self._clock() >= deadline:
                raise SandboxUnavailable(
                    f"the application did not become ready within {self._start_timeout()} s "
                    f"(last probe: {last})"
                )
            self._sleep(PROBE_INTERVAL_SECONDS)

    def _probe_args(self, url: str) -> list[str]:
        """The ``docker run --rm`` of one readiness probe: the same hardening, the same labels, no ``-L``.

        ``curlimages/curl`` declares ``curl`` as its entrypoint, so the image's own entrypoint is named explicitly and
        the arguments after the image are curl's own: passing ``curl`` as the first CMD token would run
        ``curl curl -sS ...``.
        """
        return [
            "run", "--rm", "--pull", "never",
            "--name", f"{NETWORK_PREFIX}{self.context_id}-probe-{uuid.uuid4().hex[:6]}",
            "--network", str(self.network),
            *hardening_args(self._probe_caps),
            *self._label_args(),
            "--user", DEFAULT_CONTAINER_USER,
            "--entrypoint", "curl",
            str(self._probe_image),
            "-sS", "-o", "/dev/null", "-w", "%{http_code}",
            "--max-time", str(PROBE_TIMEOUT_SECONDS), "--proto", "=http", url,
        ]

    # --- the labelled resources --------------------------------------------------------------------------------------

    def _labelled(self, *args: str, timeout: float) -> list[dict[str, Any]]:
        """Every resource of this context, found by its label and answered as JSON lines.

        A listing that fails is a :class:`SandboxUnavailable`, never an empty answer: an empty answer would read as
        "this context has no resource" and the caller would remove what it cannot see.
        """
        completed = self._run(
            [*args, "--filter", f"label={LABEL_CONTEXT}={self.context_id}", "--format", "json"],
            timeout,
        )
        if completed.returncode != 0:
            raise SandboxUnavailable(failure_reason(f"docker {' '.join(args)}", completed))
        return json_lines(completed.stdout or "")


# --- the sandbox's own log signatures ---------------------------------------------------------------------------------

def store_sandbox_signatures(
    conn: Any, run_id: str, signatures: Sequence[ExtractedSignature]
) -> int:
    """Upsert the sandbox's scrubbed signatures into ``sandbox_log_signatures``, keyed by ``(run_id, hash)``.

    They are evidence for that run's findings only: they never enter ``runtime_signatures``, so ``runtime_seen``, the
    audit's focus, the after-deploy watches and the model exposure never read them. ``count`` is cumulative, like the
    runtime signatures', and a new non-NULL mapping replaces the stored one: ``mapped_file`` and ``mapped_line`` move
    together, so a new file is never paired with the line of the file it replaced.
    """
    written = 0
    for signature in signatures:
        mapped_file, mapped_line = split_location(signature.mapped_location)
        conn.execute(
            """INSERT INTO sandbox_log_signatures(
                   run_id, signature_hash, template, level, count,
                   first_seen_at, last_seen_at, mapped_file, mapped_line
               )
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(run_id, signature_hash) DO UPDATE SET
                   template = excluded.template,
                   level = excluded.level,
                   count = sandbox_log_signatures.count + excluded.count,
                   first_seen_at = CASE
                       WHEN datetime(excluded.first_seen_at) < datetime(sandbox_log_signatures.first_seen_at)
                       THEN excluded.first_seen_at
                       ELSE sandbox_log_signatures.first_seen_at
                   END,
                   last_seen_at = CASE
                       WHEN datetime(excluded.last_seen_at) > datetime(sandbox_log_signatures.last_seen_at)
                       THEN excluded.last_seen_at
                       ELSE sandbox_log_signatures.last_seen_at
                   END,
                   mapped_file = CASE
                       WHEN excluded.mapped_file IS NOT NULL THEN excluded.mapped_file
                       ELSE sandbox_log_signatures.mapped_file
                   END,
                   mapped_line = CASE
                       WHEN excluded.mapped_file IS NOT NULL THEN excluded.mapped_line
                       ELSE sandbox_log_signatures.mapped_line
                   END""",
            (
                str(run_id),
                signature.signature_hash,
                signature.template,
                signature.level,
                int(signature.count),
                signature.first_seen_at,
                signature.last_seen_at,
                mapped_file,
                mapped_line,
            ),
        )
        written += 1
    return written


def split_location(location: str | None) -> tuple[str | None, int | None]:
    """``path/to/file.py:42`` as ``(path, 42)``; a location without a line keeps the whole text as its file."""
    text = str(location or "").strip()
    if not text:
        return None, None
    head, separator, tail = text.rpartition(":")
    if separator and head and tail.isdigit():
        return head, int(tail)
    return text, None


# --- small helpers ----------------------------------------------------------------------------------------------------

def _monotonic() -> float:
    import time

    return time.monotonic()


def _sleep(seconds: float) -> None:
    import time

    time.sleep(seconds)


def cpus_text(cpus: float) -> str:
    """A CPU share as Docker takes it: ``0.1``, ``2``, never ``0.10000000000000001``."""
    text = f"{float(cpus):.3f}".rstrip("0").rstrip(".")
    return text or "0"


def _duration_text(seconds: Any) -> str:
    """A compose duration in seconds as Docker takes it: ``10s``, ``0.5s``."""
    value = float(seconds)
    if value == int(value):
        return f"{int(value)}s"
    return f"{value}s"


def _healthcheck_args(healthcheck: Mapping[str, Any] | None) -> list[str]:
    """The ``--health-*`` flags of one declared healthcheck, or none.

    A ``CMD-SHELL`` test is the shell string as it is; a ``CMD`` list is ``shlex.join``ed, so Docker runs exactly the
    argv the compose file declared. ``test: ["NONE"]`` disables the healthcheck, as compose does, so the image's own
    ``HEALTHCHECK`` is turned off with ``--no-healthcheck``.
    """
    if not healthcheck:
        return []
    test = [str(token) for token in healthcheck.get("test") or []]
    if not test:
        return []
    kind = test[0].upper()
    if kind == "NONE":
        return ["--no-healthcheck"]
    if kind == "CMD-SHELL":
        command = " ".join(test[1:])
    elif kind == "CMD":
        command = shlex.join(test[1:])
    else:
        command = shlex.join(test)
    if not command:
        return []
    args = ["--health-cmd", command]
    for key, flag in (
        ("interval", "--health-interval"),
        ("timeout", "--health-timeout"),
        ("start_period", "--health-start-period"),
    ):
        if key in healthcheck:
            args += [flag, _duration_text(healthcheck[key])]
    if "retries" in healthcheck:
        args += ["--health-retries", str(int(healthcheck["retries"]))]
    return args


def _condition_met(condition: str, state: Mapping[str, Any]) -> bool:
    """Whether one ``depends_on`` condition holds for a container's state."""
    if condition == "service_started":
        return bool(state.get("running"))
    if condition == "service_healthy":
        return str(state.get("health") or "") == "healthy"
    if condition == "service_completed_successfully":
        return bool(state.get("exited")) and int(state.get("exit_code") or 0) == 0
    return False


def json_lines(text: str) -> list[dict[str, Any]]:
    """The JSON objects of a ``--format json`` answer, one per line; a line that is not one is skipped."""
    out: list[dict[str, Any]] = []
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(row, dict):
            out.append(row)
    return out


def labels_of(row: Mapping[str, Any]) -> dict[str, str]:
    """The labels of one ``--format json`` row: a mapping, or Docker's comma-separated string."""
    raw = row.get("Labels")
    if isinstance(raw, Mapping):
        return {str(key): str(value) for key, value in raw.items()}
    if not isinstance(raw, str):
        return {}
    out: dict[str, str] = {}
    for part in raw.split(","):
        key, _, value = part.partition("=")
        if key.strip():
            out[key.strip()] = value.strip()
    return out


# `docker logs --timestamps` puts an RFC 3339 stamp and one space before every line.
_DOCKER_TIMESTAMP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}) ")


def mine_timestamped_lines(lines: Sequence[str], *, repo_path: Path | None) -> list[ExtractedSignature]:
    """Mine ``docker logs --timestamps`` output: the stamp is taken off every line before the pipeline sees it.

    Found live: with the stamp in front, a traceback's indented frame lines are no longer frame lines, so one traceback
    became several records and no frame was mapped to a file. Each line is stripped of its stamp, the lines are fed in
    groups of one second (a traceback is printed within one), and each group is mined with that second as its time, so
    a signature's ``first_seen_at``/``last_seen_at`` are the application's own times, which the UI check correlates its
    hits with. Signatures that recur across seconds are merged (count summed, the window widened).
    """
    groups: list[tuple[datetime | None, list[str]]] = []
    current: datetime | None = None
    for line in lines:
        match = _DOCKER_TIMESTAMP_RE.match(line)
        if match:
            second = datetime.fromisoformat(match.group(1)).replace(tzinfo=timezone.utc)
            line = line[match.end():]
            if not groups or second != current:
                current = second
                groups.append((second, []))
        elif not groups:
            groups.append((None, []))
        groups[-1][1].append(line)
    merged: dict[str, ExtractedSignature] = {}
    for moment, block in groups:
        for signature in process_log_lines(block, repo_path=repo_path, now=moment):
            existing = merged.get(signature.signature_hash)
            if existing is None:
                merged[signature.signature_hash] = signature
                continue
            existing.count += signature.count
            existing.first_seen_at = min(existing.first_seen_at, signature.first_seen_at)
            existing.last_seen_at = max(existing.last_seen_at, signature.last_seen_at)
            if existing.mapped_location is None and signature.mapped_location is not None:
                existing.mapped_location = signature.mapped_location
    return sorted(merged.values(), key=lambda s: (-s.count, s.signature_hash))


def failure_reason(action: str, completed: subprocess.CompletedProcess) -> str:
    """A short reason for a failed Docker call: the action, its exit code and the first stderr line, redacted."""
    stderr = str(completed.stderr or "").strip()
    first = stderr.splitlines()[0] if stderr else ""
    detail = f": {redaction.redact_text(first)[:200]}" if first else ""
    return f"{action} exited {completed.returncode}{detail}"


def non_root_user(answer: str) -> str:
    """The user Docker runs a container as: the image's own, unless it is empty, ``root`` or UID 0.

    Only the part before the first ``:`` names the user; the group after it never makes a root user safe. ``0``,
    ``00``, ``0:1000`` and ``root:app`` all run as root, so they fall back to :data:`DEFAULT_CONTAINER_USER`.
    """
    text = str(answer or "").strip()
    if not text:
        return DEFAULT_CONTAINER_USER
    user = text.split(":", 1)[0].strip()
    if not user or user == "root":
        return DEFAULT_CONTAINER_USER
    if user.isdigit() and int(user) == 0:
        return DEFAULT_CONTAINER_USER
    return text


def mount_unsafe_reason(text: str) -> str | None:
    """Why a path cannot be a ``--mount`` source, or ``None`` when it can.

    The option is a CSV: a comma, an ``=``, a quote, a whitespace or a control character would add an option of its
    own (``volume-driver``, ``volume-opt``, a bind source).
    """
    for char in str(text):
        if char in MOUNT_UNSAFE_CHARS:
            return f"it holds {char!r}, which a Docker --mount option cannot carry"
        if char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F:
            return "it holds a whitespace or control character"
    return None


def context_label_matches(labels: Mapping[str, str], context_id: str | None) -> bool:
    """Whether a resource's ``agimaestro.context`` label is this context's id, and a well-formed id at all."""
    value = str(labels.get(LABEL_CONTEXT) or "").strip()
    if not CONTEXT_ID_RE.fullmatch(value):
        return False
    return context_id is not None and value == str(context_id)


__all__ = [
    "CONTAINER_PREFIX",
    "CONTEXT_ID_RE",
    "DEFAULT_CONTAINER_USER",
    "DockerRunner",
    "LABEL_CONTEXT",
    "LABEL_JOB_ID",
    "LABEL_KEEP",
    "LABEL_PID",
    "LABEL_PROCESS_START",
    "LABEL_PROJECT",
    "LABEL_RUN_ID",
    "LOG_OPT_FILE",
    "LOG_OPT_SIZE",
    "LOG_TAIL_LINES",
    "MAX_LOG_BYTES",
    "MIN_DOCKER_MAJOR",
    "NETWORK_PREFIX",
    "OWNER_FILE_NAME",
    "PIDS_LIMIT",
    "PROBE_INTERVAL_SECONDS",
    "PROBE_TIMEOUT_SECONDS",
    "PROBE_TOOL",
    "REASON_DOCKER_UNREACHABLE",
    "REASON_PROBE_IMAGE_MISSING",
    "Sandbox",
    "SandboxUnavailable",
    "TEARDOWN_TIMEOUT_SECONDS",
    "TMPFS_RUN",
    "TMPFS_TMP",
    "container_user",
    "context_label_matches",
    "cpus_text",
    "default_runner",
    "failure_reason",
    "hardening_args",
    "inspect_image",
    "json_lines",
    "label_args",
    "labels_of",
    "mount_unsafe_reason",
    "non_root_user",
    "resolve_probe_image",
    "split_location",
    "store_sandbox_signatures",
]
