"""The runtime context's declaration (ADR 0017 §1).

The human-only command ``agimaestro context set --project <key>`` declares how to start the application, in one of
two forms:

- **image**: an image reference (the project's ``project_settings.test_image`` by default), an argv, a port and
  explicit ``--env KEY=VALUE`` pairs. The ADR applies only the credential rules to the start argv, so no other
  command rule is applied here.
- **compose**: a compose file in the repository and the service to start, through
  :func:`agi_maestro.runtime_context.compose.load_compose`, with an optional port. ``--image``, ``--argv`` and
  ``--env`` are refused: the compose file names the images, the command and the environment.

**Readiness:** an HTTP path probed with ``GET``, one probe every :data:`PROBE_INTERVAL_SECONDS` seconds with a
:data:`PROBE_TIMEOUT_SECONDS` second timeout, and a start timeout of :data:`DEFAULT_START_TIMEOUT_SECONDS` seconds
(at most :data:`MAX_START_TIMEOUT_SECONDS`).

**Caps:** the context cap is :data:`DEFAULT_CONTEXT_CPUS` CPUs and :data:`DEFAULT_CONTEXT_MEMORY_MB` MB, and
:func:`divide_caps` gives each container an equal share of it, never more than :data:`MAX_CONTAINER_CPUS` CPUs and
:data:`MAX_CONTAINER_MEMORY_MB` MB, with the sum never above the cap.

**The pin:** the declaration stores the compose file's SHA-256 and the local image ID (``sha256:...``) of every
image. :func:`resolve_image_id` asks Docker for the ID with ``docker image inspect`` and never pulls: a missing image
refuses the declaration, and building or pulling stays the owner's own step. A non-zero exit whose stderr says the
image does not exist is a missing image; any other failure refuses the declaration, so a daemon outage is never
reported as a missing image.

Nothing here starts a container, creates a network or reaches the network: this module only builds and describes the
declaration. Part B starts the sandbox.
"""

from __future__ import annotations

import re
import shlex
import subprocess
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import ci_check, osplatform, redaction
from agi_maestro.runtime_context.compose import (
    ComposeError,
    ComposePlan,
    load_compose,
    validate_environment,
    validate_image_reference,
)
from agi_maestro.runtime_context.credentials import credential_reason

# The two modes a declaration has.
MODES: tuple[str, ...] = ("image", "compose")

# The readiness probe: one every 2 s, each with a 5 s timeout (ADR 0017 §1).
PROBE_INTERVAL_SECONDS = 2
PROBE_TIMEOUT_SECONDS = 5
DEFAULT_START_TIMEOUT_SECONDS = 120
MAX_START_TIMEOUT_SECONDS = 600
MAX_READY_PATH = 512

# The context cap and the per-container ceiling (ADR 0017 §1, "Every container").
DEFAULT_CONTEXT_CPUS = 4.0
DEFAULT_CONTEXT_MEMORY_MB = 4096
MAX_CONTAINER_CPUS = 2.0
MAX_CONTAINER_MEMORY_MB = 2048
MIN_CONTAINER_CPUS = 0.1
MIN_CONTAINER_MEMORY_MB = 64

# The sentence the consent shows, exactly as ADR 0017 §1 writes it.
SANDBOX_SENTENCE = (
    "The repository's code will run inside the container sandbox: an internal network with no internet or host "
    "access, no published port."
)

# The only answer ``docker image inspect`` may give: a full local image ID.
_IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_INSPECT_TIMEOUT_SECONDS = 30
# The phrases Docker writes when the image is simply not present locally.
_MISSING_IMAGE_PHRASES: tuple[str, ...] = ("no such image", "no such object")

# Test seam: callable(argv) -> the command's stdout, or None when the image is not present locally.
Inspect = Callable[[list[str]], str | None]


class DeclarationError(ValueError):
    """A runtime context declaration is invalid, or cannot be pinned."""


@dataclass(frozen=True)
class Declaration:
    """One project's declared runtime context, with its pins and its caps."""

    project_key: str
    mode: str
    image: str | None = None
    argv: list[str] = field(default_factory=list)
    port: int | None = None
    environment: dict[str, str] = field(default_factory=dict)
    ready_path: str = "/"
    start_timeout_seconds: int = DEFAULT_START_TIMEOUT_SECONDS
    probe_interval_seconds: int = PROBE_INTERVAL_SECONDS
    probe_timeout_seconds: int = PROBE_TIMEOUT_SECONDS
    context_cpus: float = DEFAULT_CONTEXT_CPUS
    context_memory_mb: int = DEFAULT_CONTEXT_MEMORY_MB
    compose: ComposePlan | None = None
    image_ids: dict[str, str] = field(default_factory=dict)

    def images(self) -> list[str]:
        """Every image reference the declaration pins, in the order it starts them."""
        if self.mode == "image":
            return [self.image] if self.image else []
        return self.compose.images() if self.compose is not None else []

    def spec(self) -> dict[str, Any]:
        """The canonical specification the ``spec_json`` column stores."""
        spec: dict[str, Any] = {
            "mode": self.mode,
            "port": self.port,
            "environment": dict(self.environment),
            "readiness": {
                "path": self.ready_path,
                "interval_seconds": self.probe_interval_seconds,
                "timeout_seconds": self.probe_timeout_seconds,
                "start_timeout_seconds": self.start_timeout_seconds,
            },
            "caps": {"cpus": self.context_cpus, "memory_mb": self.context_memory_mb},
        }
        if self.mode == "image":
            spec["image"] = self.image
            spec["argv"] = list(self.argv)
        else:
            plan = self.compose
            spec["compose"] = {
                "path": plan.path if plan is not None else None,
                "service": plan.service if plan is not None else None,
                "sha256": plan.sha256 if plan is not None else None,
            }
        return spec


# --- the declaration -------------------------------------------------------------------------------------------------

def build_declaration(
    *,
    project_key: str,
    mode: str,
    image: str | None = None,
    argv: Sequence[str] | None = None,
    port: int | None = None,
    environment: Mapping[str, str] | Sequence[str] | None = None,
    ready_path: str | None = None,
    start_timeout_seconds: int | None = None,
    compose_path: str | None = None,
    compose_service: str | None = None,
    repo_root: Path | None = None,
    default_image: str | None = None,
    inspect: Inspect | None = None,
) -> Declaration:
    """Build and pin one project's declaration. Nothing is started and nothing is pulled.

    ``mode`` is ``image`` or ``compose``. In image mode ``image`` (or ``default_image``, the project's
    ``test_image``) and a non-empty ``argv`` are required, and ``port`` is required. In compose mode
    ``compose_path``, ``compose_service`` and ``repo_root`` are required, ``port`` may be left out when the service
    declares exactly one container port, and ``image``, ``argv`` and ``environment`` are refused. ``inspect`` is the
    Docker seam of :func:`resolve_image_id`.
    """
    if mode not in MODES:
        raise DeclarationError(f"the mode must be one of {', '.join(MODES)}, not {mode!r}")
    key = str(project_key or "").strip()
    if not key:
        raise DeclarationError("a project key is required")
    ready = _ready_path(ready_path)
    timeout = _start_timeout(start_timeout_seconds)
    if mode == "image":
        return _image_declaration(
            project_key=key,
            image=image,
            default_image=default_image,
            argv=argv,
            port=port,
            environment=environment,
            ready_path=ready,
            start_timeout_seconds=timeout,
            inspect=inspect,
        )
    return _compose_declaration(
        project_key=key,
        image=image,
        argv=argv,
        compose_path=compose_path,
        compose_service=compose_service,
        repo_root=repo_root,
        port=port,
        environment=environment,
        ready_path=ready,
        start_timeout_seconds=timeout,
        inspect=inspect,
    )


def _image_declaration(
    *,
    project_key: str,
    image: str | None,
    default_image: str | None,
    argv: Sequence[str] | None,
    port: int | None,
    environment: Mapping[str, str] | Sequence[str] | None,
    ready_path: str,
    start_timeout_seconds: int,
    inspect: Inspect | None,
) -> Declaration:
    """The image form: an image reference, an argv, a port and explicit ``KEY=VALUE`` pairs."""
    reference = str(image or default_image or "").strip()
    if not reference:
        raise DeclarationError(
            "an image is required: pass --image, or set the project's test_image with "
            "`agimaestro project-settings set --project <key> --test-image <image>`"
        )
    try:
        reference = validate_image_reference(reference)
    except ComposeError as exc:
        raise DeclarationError(str(exc)) from exc
    tokens = _argv(argv)
    if not tokens:
        raise DeclarationError("an argv is required in image mode: pass --argv <tokens>")
    for index, token in enumerate(tokens, start=1):
        reason = credential_reason(token)
        if reason is not None:
            raise DeclarationError(f"argv token {index} is refused: {reason}")
    if port is None:
        raise DeclarationError("a port is required in image mode: pass --port <number>")
    resolved_port = _port(port)
    env = _environment(environment)
    image_id = resolve_image_id(reference, inspect=inspect)
    if image_id is None:
        raise DeclarationError(
            f'image "{reference}" is not present locally; build or pull it yourself first, nothing is pulled'
        )
    return Declaration(
        project_key=project_key,
        mode="image",
        image=reference,
        argv=tokens,
        port=resolved_port,
        environment=env,
        ready_path=ready_path,
        start_timeout_seconds=start_timeout_seconds,
        compose=None,
        image_ids={reference: image_id},
    )


def _compose_declaration(
    *,
    project_key: str,
    image: str | None,
    argv: Sequence[str] | None,
    compose_path: str | None,
    compose_service: str | None,
    repo_root: Path | None,
    port: int | None,
    environment: Mapping[str, str] | Sequence[str] | None,
    ready_path: str,
    start_timeout_seconds: int,
    inspect: Inspect | None,
) -> Declaration:
    """The compose form: a file in the repository and the service to start."""
    path = str(compose_path or "").strip()
    if not path:
        raise DeclarationError("a compose path is required in compose mode: pass --compose <file>")
    service = str(compose_service or "").strip()
    if not service:
        raise DeclarationError("a compose service is required in compose mode: pass --service <name>")
    if repo_root is None:
        raise DeclarationError("the project has no registered repository, so a compose file cannot be read")
    if image:
        raise DeclarationError(
            "an image is refused in compose mode: the compose file names the images"
        )
    if argv:
        raise DeclarationError(
            "an argv is refused in compose mode: the compose file names the command"
        )
    if environment:
        raise DeclarationError(
            "an environment is refused in compose mode: the services' environment comes from the compose file"
        )
    try:
        plan = load_compose(repo_root, path, service=service, port=port)
    except ComposeError as exc:
        raise DeclarationError(str(exc)) from exc
    image_ids: dict[str, str] = {}
    for reference in plan.images():
        image_id = resolve_image_id(reference, inspect=inspect)
        if image_id is None:
            raise DeclarationError(
                f'image "{reference}" is not present locally; build or pull it yourself first, nothing is pulled'
            )
        image_ids[reference] = image_id
    return Declaration(
        project_key=project_key,
        mode="compose",
        image=None,
        argv=[],
        port=plan.port,
        environment={},
        ready_path=ready_path,
        start_timeout_seconds=start_timeout_seconds,
        compose=plan,
        image_ids=image_ids,
    )


def _argv(value: Sequence[str] | None) -> list[str]:
    """The start argv as a list of strings; a token that is not a string is refused."""
    if value is None:
        return []
    if isinstance(value, (str, bytes, bytearray)):
        raise DeclarationError("the argv must be a list of tokens, not one string")
    out: list[str] = []
    for token in value:
        if not isinstance(token, str):
            raise DeclarationError(f"an argv token must be a string, not {type(token).__name__}")
        out.append(token)
    return out


def _environment(value: Mapping[str, str] | Sequence[str] | None) -> dict[str, str]:
    """``--env KEY=VALUE`` pairs, checked exactly like a compose service's environment."""
    if value is None:
        return {}
    entries: dict[str, str] = {}
    if isinstance(value, Mapping):
        for key, raw in value.items():
            entries[str(key)] = str(raw)
    else:
        for item in value:
            if not isinstance(item, str) or "=" not in item:
                raise DeclarationError("an environment pair must be KEY=VALUE")
            key, _, raw = item.partition("=")
            if key in entries:
                raise DeclarationError(f"the environment names {key!r} twice")
            entries[key] = raw
    try:
        return validate_environment(entries, where="the declaration")
    except ComposeError as exc:
        raise DeclarationError(str(exc)) from exc


def _ready_path(value: str | None) -> str:
    """The readiness path: an absolute path with no scheme, no ``//``, no whitespace and no control character."""
    text = "/" if value is None else str(value).strip()
    if not text:
        text = "/"
    if not text.startswith("/"):
        raise DeclarationError(f"the readiness path must start with '/', not {text!r}")
    if text.startswith("//"):
        raise DeclarationError(f"the readiness path must not start with '//', not {text!r}")
    if "://" in text:
        raise DeclarationError(f"the readiness path must be a path, not a URL: {text!r}")
    if any(char.isspace() for char in text):
        raise DeclarationError(f"the readiness path must not hold whitespace: {text!r}")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        raise DeclarationError(f"the readiness path must not hold a control character: {text!r}")
    if len(text) > MAX_READY_PATH:
        raise DeclarationError(f"the readiness path is longer than {MAX_READY_PATH} characters")
    return text


def _start_timeout(value: int | None) -> int:
    """The start timeout: 1 to :data:`MAX_START_TIMEOUT_SECONDS` seconds, 120 by default."""
    if value is None:
        return DEFAULT_START_TIMEOUT_SECONDS
    if isinstance(value, bool) or not isinstance(value, int):
        raise DeclarationError(f"the start timeout must be a whole number of seconds, not {value!r}")
    if not 1 <= int(value) <= MAX_START_TIMEOUT_SECONDS:
        raise DeclarationError(
            f"the start timeout must be between 1 and {MAX_START_TIMEOUT_SECONDS} seconds, not {value}"
        )
    return int(value)


def _port(value: int) -> int:
    """One container port, 1 to 65535."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise DeclarationError(f"the port must be a whole number, not {value!r}")
    if not 1 <= int(value) <= 65535:
        raise DeclarationError(f"the port {value} is not between 1 and 65535")
    return int(value)


def declaration_from_context(
    context: Mapping[str, Any], *, repo_root: Path | None = None
) -> Declaration:
    """Rebuild the declaration a stored context holds, so its plan can be shown again.

    ``context`` is the row :func:`agi_maestro.runtime_context.store.load_context` returns. In compose mode the plan is
    read from ``repo_root`` when it is given and the file still reads; a file that cannot be read leaves the plan
    without its services, and the caller's own pin check is what refuses the start. Nothing is started and nothing is
    pulled: this is the consent's text, not a start.
    """
    spec = context.get("spec")
    spec = spec if isinstance(spec, Mapping) else {}
    mode = str(context.get("mode") or spec.get("mode") or "")
    readiness = spec.get("readiness")
    readiness = readiness if isinstance(readiness, Mapping) else {}
    caps = spec.get("caps")
    caps = caps if isinstance(caps, Mapping) else {}
    environment = spec.get("environment")
    environment = environment if isinstance(environment, Mapping) else {}
    image_ids = context.get("image_ids")
    image_ids = image_ids if isinstance(image_ids, Mapping) else {}
    port = spec.get("port")
    resolved_port = int(port) if isinstance(port, int) and not isinstance(port, bool) else None
    compose_plan: ComposePlan | None = None
    if mode == "compose":
        compose = spec.get("compose")
        compose = compose if isinstance(compose, Mapping) else {}
        path = str(compose.get("path") or "")
        service = str(compose.get("service") or "")
        if repo_root is not None and path and service:
            try:
                compose_plan = load_compose(Path(repo_root), path, service=service, port=resolved_port)
            except ComposeError:
                compose_plan = None
        if compose_plan is None:
            compose_plan = ComposePlan(
                service=service,
                port=resolved_port or 0,
                services=[],
                volumes=[],
                path=path,
                sha256=str(compose.get("sha256") or ""),
            )
    return Declaration(
        project_key=str(context.get("project_key") or ""),
        mode=mode,
        image=str(spec.get("image") or "") or None,
        argv=[str(token) for token in spec.get("argv") or []],
        port=resolved_port,
        environment={str(key): str(value) for key, value in environment.items()},
        ready_path=str(readiness.get("path") or "/"),
        start_timeout_seconds=_stored_int(
            readiness.get("start_timeout_seconds"), DEFAULT_START_TIMEOUT_SECONDS
        ),
        probe_interval_seconds=_stored_int(readiness.get("interval_seconds"), PROBE_INTERVAL_SECONDS),
        probe_timeout_seconds=_stored_int(readiness.get("timeout_seconds"), PROBE_TIMEOUT_SECONDS),
        context_cpus=_stored_float(caps.get("cpus"), DEFAULT_CONTEXT_CPUS),
        context_memory_mb=_stored_int(caps.get("memory_mb"), DEFAULT_CONTEXT_MEMORY_MB),
        compose=compose_plan,
        image_ids={str(key): str(value) for key, value in image_ids.items()},
    )


def _stored_int(value: Any, fallback: int) -> int:
    """A stored whole number, or ``fallback`` when the column does not hold one."""
    if isinstance(value, bool) or not isinstance(value, int):
        return int(fallback)
    return int(value)


def _stored_float(value: Any, fallback: float) -> float:
    """A stored number, or ``fallback`` when the column does not hold one."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return float(fallback)
    return float(value)


# --- the caps --------------------------------------------------------------------------------------------------------

def divide_caps(
    context_cpus: float, context_memory_mb: int, n_containers: int
) -> list[tuple[float, int]]:
    """Give each container an equal share of the context's cap, rounded down.

    No container gets more than :data:`MAX_CONTAINER_CPUS` CPUs or :data:`MAX_CONTAINER_MEMORY_MB` MB, and the sum
    never exceeds the cap. Each container needs at least :data:`MIN_CONTAINER_CPUS` CPUs and
    :data:`MIN_CONTAINER_MEMORY_MB` MB; when the cap cannot give that, the context cannot fit and the call refuses.

    The arithmetic is integer arithmetic in milli-CPUs and MB, so an exact decimal such as ``0.3`` divided by three
    gives ``0.1`` and never a binary-float ``0.0999...`` that rounds down to zero.
    """
    if isinstance(n_containers, bool) or not isinstance(n_containers, int) or n_containers < 1:
        raise DeclarationError(f"a runtime context needs at least one container, not {n_containers!r}")
    try:
        cpus = Decimal(str(context_cpus))
    except (InvalidOperation, ValueError) as exc:
        raise DeclarationError(
            f"the context cap must be a positive number of CPUs, not {context_cpus!r}"
        ) from exc
    if not cpus.is_finite() or cpus <= 0:
        raise DeclarationError(
            f"the context cap must be a positive number of CPUs, not {context_cpus!r}"
        )
    try:
        memory = int(context_memory_mb)
    except (TypeError, ValueError, OverflowError) as exc:
        raise DeclarationError(
            f"the context cap must be a positive number of MB, not {context_memory_mb!r}"
        ) from exc
    if memory <= 0:
        raise DeclarationError(
            f"the context cap must be a positive number of MB, not {context_memory_mb!r}"
        )
    milli_cpus = int(cpus * 1000)
    max_milli = int(Decimal(str(MAX_CONTAINER_CPUS)) * 1000)
    min_milli = int(Decimal(str(MIN_CONTAINER_CPUS)) * 1000)
    share_milli = min(milli_cpus // n_containers, max_milli)
    share_milli = (share_milli // 100) * 100
    share_memory = min(memory // n_containers, MAX_CONTAINER_MEMORY_MB)
    if share_milli < min_milli or share_memory < MIN_CONTAINER_MEMORY_MB:
        raise DeclarationError(
            f"the context cannot fit {n_containers} containers: each would get {share_milli / 1000} CPUs and "
            f"{share_memory} MB, below the {MIN_CONTAINER_CPUS} CPU and {MIN_CONTAINER_MEMORY_MB} MB minimum"
        )
    share_cpus = share_milli / 1000
    return [(share_cpus, share_memory) for _ in range(n_containers)]


# --- the image IDs ----------------------------------------------------------------------------------------------------

def resolve_image_id(
    reference: str,
    *,
    inspect: Inspect | None = None,
    runtime: ci_check.DockerRuntime | None = None,
) -> str | None:
    """The local ``sha256:...`` ID of ``reference``, or ``None`` when the image is not present locally.

    It runs ``docker image inspect --format {{.Id}} -- <reference>`` through ``runtime``, the detected
    :func:`ci_check.docker_runtime` unless the caller injects its own, so ``wsl.exe -e docker`` works on Windows and
    the sandbox checks the images through the one runtime it was given. The ``--`` ends the options, so a reference
    can never be read as a flag, and the reference is validated first. It never pulls: a missing image is the owner's
    step to build or pull. Docker being unreachable refuses the declaration. ``inspect`` is the seam tests inject; it
    receives the argv.
    """
    text = str(reference or "").strip()
    if not text:
        raise DeclarationError("an image reference is required")
    try:
        validate_image_reference(text)
    except ComposeError as exc:
        raise DeclarationError(str(exc)) from exc
    resolved = runtime if runtime is not None else ci_check.docker_runtime()
    if resolved is None:
        raise DeclarationError(
            "Docker is not reachable on this host; the runtime context cannot be declared"
        )
    argv = [*resolved.command, "image", "inspect", "--format", "{{.Id}}", "--", text]
    output = inspect(argv) if inspect is not None else _run_inspect(argv)
    if output is None:
        return None
    answer = str(output).strip()
    if not answer:
        return None
    if not _IMAGE_ID_RE.fullmatch(answer):
        raise DeclarationError(
            f'Docker answered {answer[:80]!r} for image "{text}", not a sha256: ID'
        )
    return answer


def _run_inspect(argv: list[str]) -> str | None:
    """Run ``docker image inspect``: its stdout, or ``None`` when Docker says the image is not present.

    A non-zero exit whose stderr says the image does not exist is a missing image. Any other failure is a
    :class:`DeclarationError`, so a daemon outage or a permission error is never reported as a missing image.
    """
    try:
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=_INSPECT_TIMEOUT_SECONDS,
            **osplatform.no_window_kwargs(),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeclarationError(f"Docker could not be asked for the image ID: {exc}") from exc
    if completed.returncode != 0:
        stderr = str(completed.stderr or "")
        lowered = stderr.lower()
        if any(phrase in lowered for phrase in _MISSING_IMAGE_PHRASES):
            return None
        first = stderr.strip().splitlines()[0] if stderr.strip() else ""
        detail = redaction.redact_text(first)[:200] or f"exit code {completed.returncode}"
        raise DeclarationError(f"Docker could not inspect the image: {detail}")
    return (completed.stdout or "").strip() or None


# --- the consent ------------------------------------------------------------------------------------------------------

def declaration_lines(decl: Declaration) -> list[str]:
    """The human-readable plan the consent shows, one line per fact (ADR 0017 §1, "The consent")."""
    lines: list[str] = [f"Project: {decl.project_key}", f"Mode: {decl.mode}"]
    if decl.mode == "image":
        lines.append(f"Image: {decl.image} ({decl.image_ids.get(decl.image or '', 'unknown ID')})")
        lines.append("Command: " + " ".join(shlex.quote(token) for token in decl.argv))
    else:
        plan = decl.compose
        if plan is not None:
            lines.append(f"Compose file: {plan.path} (sha256 {plan.sha256})")
            lines.append(f"Service: {plan.service}")
            for service in plan.services:
                lines.append(
                    f"  service {service.name}: image {service.image} "
                    f"({decl.image_ids.get(service.image, 'unknown ID')})"
                )
                if service.entrypoint:
                    lines.append("    entrypoint: " + " ".join(shlex.quote(t) for t in service.entrypoint))
                if service.command:
                    lines.append("    command: " + " ".join(shlex.quote(t) for t in service.command))
                if service.working_dir:
                    lines.append(f"    working_dir: {service.working_dir}")
                if service.environment:
                    lines.append("    environment: " + _environment_text(service.environment))
                if service.volumes:
                    mounts = ", ".join(
                        f"{mount.name}:{mount.target}{':ro' if mount.read_only else ''}"
                        for mount in service.volumes
                    )
                    lines.append(f"    volumes: {mounts}")
                if service.depends_on:
                    waits = ", ".join(
                        f"{name} ({condition})" for name, condition in service.depends_on.items()
                    )
                    lines.append(f"    depends_on: {waits}")
                if service.healthcheck:
                    lines.append(f"    healthcheck: {_healthcheck_text(service.healthcheck)}")
            if plan.volumes:
                lines.append("Named volumes: " + ", ".join(plan.volumes))
    lines.append(f"Port: {decl.port} (inside the sandbox only; never published)")
    lines.append(
        f"Readiness: GET {decl.ready_path} every {decl.probe_interval_seconds} s, "
        f"{decl.probe_timeout_seconds} s timeout, start timeout {decl.start_timeout_seconds} s"
    )
    lines.append("Environment: " + (_environment_text(decl.environment) or "none"))
    lines.append(
        f"Caps: {decl.context_cpus} CPUs and {decl.context_memory_mb} MB for the context, "
        f"at most {MAX_CONTAINER_CPUS} CPUs and {MAX_CONTAINER_MEMORY_MB} MB per container"
    )
    lines.append(SANDBOX_SENTENCE)
    lines.extend(_docker_requirement_lines())
    return lines


def _docker_requirement_lines() -> list[str]:
    """The Docker requirement the start would refuse, when this host's server cannot meet it.

    The sandbox checks it only when it starts, long after the owner's consent, and refuses with that sentence; the plan
    says it before the owner agrees. It never blocks saving: an old daemon is a reason a later check reports, not a
    declaration this command refuses. Docker being unreachable says nothing here.
    """
    from agi_maestro.runtime_context.sandbox import docker_isolation_reason, docker_isolates_networks

    runtime = ci_check.docker_runtime()
    if runtime is None or docker_isolates_networks(runtime.server_version):
        return []
    return [docker_isolation_reason(runtime.server_version)]


def _environment_text(environment: Mapping[str, str]) -> str:
    """``KEY=VALUE`` pairs, comma separated, in the order the declaration stores them."""
    return ", ".join(f"{key}={value}" for key, value in environment.items())


def _healthcheck_text(healthcheck: Mapping[str, Any]) -> str:
    """One healthcheck as ``test=[...], interval=10.0s, ...``."""
    parts: list[str] = []
    if healthcheck.get("test"):
        parts.append("test=[" + ", ".join(shlex.quote(str(t)) for t in healthcheck["test"]) + "]")
    for key in ("interval", "timeout", "start_period"):
        if key in healthcheck:
            parts.append(f"{key}={healthcheck[key]}s")
    if "retries" in healthcheck:
        parts.append(f"retries={healthcheck['retries']}")
    return ", ".join(parts)


__all__ = [
    "DEFAULT_CONTEXT_CPUS",
    "DEFAULT_CONTEXT_MEMORY_MB",
    "DEFAULT_START_TIMEOUT_SECONDS",
    "MAX_CONTAINER_CPUS",
    "MAX_CONTAINER_MEMORY_MB",
    "MAX_READY_PATH",
    "MAX_START_TIMEOUT_SECONDS",
    "MIN_CONTAINER_CPUS",
    "MIN_CONTAINER_MEMORY_MB",
    "MODES",
    "PROBE_INTERVAL_SECONDS",
    "PROBE_TIMEOUT_SECONDS",
    "SANDBOX_SENTENCE",
    "Declaration",
    "DeclarationError",
    "build_declaration",
    "declaration_from_context",
    "declaration_lines",
    "divide_caps",
    "resolve_image_id",
]
