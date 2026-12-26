"""The compose file is an allowlist (ADR 0017 §1).

The program parses the compose file itself and never hands it to ``docker compose``. :func:`parse_compose` is pure:
no file system, no Docker. :func:`load_compose` reads the file safely and hands the exact bytes to it.

**Top level:** only ``services`` and ``volumes``. A top-level ``version`` and ``name`` key is accepted and ignored:
compose itself ignores ``version`` since the Compose Specification, and ``name`` only names the project, which the
program never uses (every container, network and volume gets a run-scoped name and the context labels). A top-level
volume entry must be empty (``None`` or ``{}``): ``driver``, ``driver_opts``, ``external``, ``name`` and any other key
are refused, because every named volume is created fresh for the run.

**Service keys:** only ``image``, ``command``, ``entrypoint``, ``working_dir``, ``environment``, ``depends_on``,
``healthcheck``, ``expose``, ``ports`` and ``volumes``. Every other key refuses the declaration and names the key and
its service (``service "web": key "build" is not allowed``), including ``build``, ``user``, ``privileged``,
``cap_add``, ``devices``, ``security_opt``, ``network_mode``, ``pid``, ``ipc``, ``uts``, ``cgroup``,
``cgroup_parent``, ``userns_mode``, ``sysctls``, ``volumes_from``, ``include``, ``extends``, ``env_file``,
``secrets`` and ``configs``. The keys of every service in the file are validated, not only the started ones.

**Interpolation:** any ``$`` in any string scalar (a key or a value) refuses the declaration, because there is no
``${VAR}`` interpolation from the host and no implicit ``.env``; the escape ``$$`` becomes a literal ``$``.

**Credentials** are refused, never rewritten: for every service in the file, the ``environment`` names and values,
the ``command`` and ``entrypoint`` tokens and the ``healthcheck.test`` tokens go through the credential rules of
ADR 0016 §3. A ``CMD-SHELL`` test is split with ``shlex`` first, so a flag inside the shell string is seen. A refusal
names the field and the reason, never the token: the token is the secret.

**Identifiers:** a service name and a volume name match ``^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$``, and an image
reference matches ``^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$``, so none of them starts with ``-`` or holds whitespace,
a newline or a control character. A single-line field (``image``, ``working_dir``, a port string) holds no newline
or tab either, so it cannot spoof a line of the consent.

**The started set** is the declared service plus its transitive ``depends_on`` dependencies, in dependency order
(dependencies first), and it holds at most :data:`MAX_SERVICES` services. An unknown service and a cycle are refused.

**Ports** are read for the container port only and never published. When no port is given, the declared service must
declare exactly one distinct container port across ``ports`` and ``expose``.

**Volumes** (service) may only mount a named volume declared at the top level. A bind mount (a source that is a path:
it starts with ``.``, ``/`` or ``~``, it starts with a drive letter, or it contains a slash or a backslash, or
``type: bind``), an anonymous volume (``/path`` alone), the Docker socket, ``tmpfs`` and ``npipe`` are refused.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from agi_maestro.runtime_context.credentials import credential_name_reason, credential_reason
from agi_maestro.runtime_context.yaml_subset import (
    MAX_COMPOSE_BYTES,
    YamlSubsetError,
    parse_yaml,
)

# The started set holds at most this many services, the declared one included (ADR 0017 §1).
MAX_SERVICES = 5
# An environment block holds at most this many entries, and a value is at most this long.
MAX_ENV_ENTRIES = 50
MAX_ENV_VALUE = 4096

# The top-level keys the allowlist accepts. ``version`` and ``name`` are accepted and ignored.
TOP_LEVEL_KEYS: frozenset[str] = frozenset({"services", "volumes", "version", "name"})
IGNORED_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"version", "name"})

# The service keys the allowlist accepts.
SERVICE_KEYS: frozenset[str] = frozenset(
    {
        "image",
        "command",
        "entrypoint",
        "working_dir",
        "environment",
        "depends_on",
        "healthcheck",
        "expose",
        "ports",
        "volumes",
    }
)

# The ``depends_on`` conditions compose writes.
DEPENDS_ON_CONDITIONS: frozenset[str] = frozenset(
    {"service_started", "service_healthy", "service_completed_successfully"}
)

# The ``healthcheck`` keys the allowlist accepts.
HEALTHCHECK_KEYS: frozenset[str] = frozenset({"test", "interval", "timeout", "retries", "start_period"})
# The long-form port keys the allowlist accepts: the container port and its protocol, never a published port.
PORT_KEYS: frozenset[str] = frozenset({"target", "protocol"})
# The long-form volume keys the allowlist accepts.
VOLUME_KEYS: frozenset[str] = frozenset({"type", "source", "target", "read_only"})

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# A service name and a volume name: one identifier, at most 63 characters (ADR 0017 §1).
IDENTIFIER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
# An image reference: it never starts with ``-`` and holds no whitespace (ADR 0017 §1).
IMAGE_REFERENCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$")
# A duration: one or more ``<number><unit>`` parts. The two-letter units come first, or the alternation would match
# ``m`` in ``500ms`` and leave an ``s`` behind: every ``500ms`` would be refused as an unparsable duration.
_DURATION_PART_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)(h|ms|us|ns|m|s)")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
# A Windows path: a drive letter and a separator. It is a host path, so a bind mount.
_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_PATH_SPLIT_RE = re.compile(r"[\\/]+")


class ComposeError(ValueError):
    """A compose file is outside the allowlist, or cannot be read safely."""


def validate_service_name(name: str) -> str:
    """A service name: ``^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$``.

    The name becomes part of a container name in part B, so it is one identifier: no leading ``-``, no whitespace,
    no newline and no control character.
    """
    text = str(name)
    if not IDENTIFIER_RE.fullmatch(text):
        raise ComposeError(
            f"service name {text!r} must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{{0,62}}$"
        )
    return text


def validate_volume_name(name: str) -> str:
    """A volume name: ``^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$``, the same identifier a service name is."""
    text = str(name)
    if not IDENTIFIER_RE.fullmatch(text):
        raise ComposeError(
            f"volume name {text!r} must match ^[a-zA-Z0-9][a-zA-Z0-9_.-]{{0,62}}$"
        )
    return text


def validate_image_reference(reference: str) -> str:
    """An image reference: ``^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$``.

    It never starts with ``-`` (so it can never be read as a flag) and holds no whitespace, newline or control
    character.
    """
    text = str(reference)
    if not IMAGE_REFERENCE_RE.fullmatch(text):
        raise ComposeError(
            f"image reference {text!r} must match ^[A-Za-z0-9][A-Za-z0-9._/:@+-]{{0,254}}$"
        )
    return text


@dataclass(frozen=True)
class VolumeMount:
    """One named volume a service mounts: its name, its target and whether it is read-only."""

    name: str
    target: str
    read_only: bool = False


@dataclass(frozen=True)
class ServicePlan:
    """One service of the started set, as the declaration stores it."""

    name: str
    image: str
    command: list[str] = field(default_factory=list)
    entrypoint: list[str] = field(default_factory=list)
    working_dir: str | None = None
    environment: dict[str, str] = field(default_factory=dict)
    depends_on: dict[str, str] = field(default_factory=dict)
    healthcheck: dict[str, Any] | None = None
    volumes: list[VolumeMount] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)


@dataclass(frozen=True)
class ComposePlan:
    """The allowlist's answer: the declared service, the started set, the port and the pins."""

    service: str
    port: int
    services: list[ServicePlan]
    volumes: list[str]
    path: str = ""
    sha256: str = ""

    def images(self) -> list[str]:
        """Every image reference of the started set, in dependency order, without a duplicate."""
        seen: list[str] = []
        for service in self.services:
            if service.image not in seen:
                seen.append(service.image)
        return seen


# --- the entry points ------------------------------------------------------------------------------------------------

def compose_digest(data: bytes) -> str:
    """The pin of a compose file: the SHA-256 of its bytes with every CRLF read as LF.

    The pin is taken from the registered repository's working tree at ``context set`` and compared with the file of
    the exported snapshot (``git archive``) at the start. Git's end-of-line conversion (``core.autocrlf``, a
    ``.gitattributes`` ``eol``) can give the two different line endings for the same content, and a line ending never
    changes what the file declares, so it is not part of the pin. Any other byte is.
    """
    return hashlib.sha256(bytes(data).replace(b"\r\n", b"\n")).hexdigest()


def parse_compose(data: bytes, *, service: str, port: int | None = None) -> ComposePlan:
    """Parse and validate a compose file's bytes. Pure: no file system, no Docker.

    ``service`` names the service to start and ``port`` the container port to probe; when ``port`` is ``None`` the
    declared service must declare exactly one distinct container port across ``ports`` and ``expose``. The plan's
    ``sha256`` is :func:`compose_digest` of the bytes it was given.
    """
    raw = bytes(data)
    digest = compose_digest(raw)
    try:
        document = parse_yaml(raw)
    except YamlSubsetError as exc:
        raise ComposeError(f"the compose file is not in the supported YAML subset: {exc}") from exc
    if not isinstance(document, Mapping):
        raise ComposeError("the compose file must be a mapping at its top level")
    for key in document:
        if key not in TOP_LEVEL_KEYS:
            raise ComposeError(f"top-level key {key!r} is not allowed")
    services_node = document.get("services")
    if services_node is None:
        raise ComposeError("the compose file declares no services")
    if not isinstance(services_node, Mapping):
        raise ComposeError("services must be a mapping")
    if not services_node:
        raise ComposeError("the compose file declares no services")
    for name in services_node:
        if not isinstance(name, str) or not name:
            raise ComposeError("a service name must be a non-empty string")
        validate_service_name(name)

    resolved = _resolve_interpolation(document)
    services_node = resolved["services"]
    declared_volumes = _top_level_volumes(resolved.get("volumes"))

    parsed: dict[str, ServicePlan] = {}
    for name, body in services_node.items():
        parsed[str(name)] = _service_plan(str(name), body, declared_volumes)

    if service not in parsed:
        raise ComposeError(f'service "{service}" is not declared in the compose file')
    _validate_dependencies(parsed)
    order = _started_order(parsed, service)
    for name in order:
        if not parsed[name].image:
            raise ComposeError(f'service "{name}": image is required for every service in the started set')
    started = [parsed[name] for name in order]
    resolved_port = _resolve_port(parsed[service], port)
    return ComposePlan(
        service=service,
        port=resolved_port,
        services=started,
        volumes=sorted(declared_volumes),
        path="",
        sha256=digest,
    )


def load_compose(
    repo_root: Path,
    rel_path: str,
    *,
    service: str,
    port: int | None = None,
) -> ComposePlan:
    """Read ``rel_path`` under ``repo_root`` safely and return the plan with the file's SHA-256.

    ``rel_path`` is relative to the registered repository, every component must stay inside ``repo_root`` after
    resolution, no component may be a symlink or a junction, the file must be a regular file and at most
    :data:`MAX_COMPOSE_BYTES` bytes.
    """
    data = read_compose_bytes(repo_root, rel_path)
    plan = parse_compose(data, service=service, port=port)
    return ComposePlan(
        service=plan.service,
        port=plan.port,
        services=plan.services,
        volumes=plan.volumes,
        path=str(rel_path),
        sha256=plan.sha256,
    )


def read_compose_bytes(repo_root: Path, rel_path: str) -> bytes:
    """Read a compose file under ``repo_root``, refusing a link, a non-regular file and an oversized one."""
    root = Path(repo_root)
    text = str(rel_path or "").strip()
    if not text:
        raise ComposeError("a compose path is required")
    if "\x00" in text:
        raise ComposeError("a compose path cannot contain a NUL character")
    if text.startswith(("/", "\\")) or _DRIVE_RE.match(text) or Path(text).is_absolute():
        raise ComposeError(f"the compose path {text!r} must be relative to the repository")
    parts = [part for part in _PATH_SPLIT_RE.split(text) if part]
    if not parts:
        raise ComposeError(f"the compose path {text!r} must be relative to the repository")
    if any(part in (".", "..") for part in parts):
        raise ComposeError(f"the compose path {text!r} must not contain '.' or '..'")
    current = root
    for part in parts:
        current = current / part
        try:
            info = os.lstat(current)
        except OSError as exc:
            raise ComposeError(
                f"the compose file {text!r} cannot be read: {exc.strerror or type(exc).__name__}"
            ) from exc
        if stat.S_ISLNK(info.st_mode) or _is_junction(current):
            raise ComposeError(
                f"the compose path {text!r} goes through a link ({part!r}); a link is refused"
            )
    try:
        resolved = current.resolve(strict=True)
        root_resolved = root.resolve(strict=True)
    except OSError as exc:
        raise ComposeError(
            f"the compose file {text!r} cannot be resolved: {exc.strerror or type(exc).__name__}"
        ) from exc
    if not _is_within(resolved, root_resolved):
        raise ComposeError(f"the compose path {text!r} leaves the repository")
    try:
        info = os.lstat(current)
    except OSError as exc:
        raise ComposeError(
            f"the compose file {text!r} cannot be read: {exc.strerror or type(exc).__name__}"
        ) from exc
    if not stat.S_ISREG(info.st_mode):
        raise ComposeError(f"the compose path {text!r} is not a regular file")
    if info.st_size > MAX_COMPOSE_BYTES:
        raise ComposeError(f"the compose file {text!r} is larger than {MAX_COMPOSE_BYTES} bytes")
    try:
        with open(current, "rb") as handle:
            data = handle.read(MAX_COMPOSE_BYTES + 1)
    except OSError as exc:
        raise ComposeError(
            f"the compose file {text!r} cannot be read: {exc.strerror or type(exc).__name__}"
        ) from exc
    if len(data) > MAX_COMPOSE_BYTES:
        raise ComposeError(f"the compose file {text!r} is larger than {MAX_COMPOSE_BYTES} bytes")
    return data


def _is_junction(path: Path) -> bool:
    """Whether ``path`` is a Windows junction or another reparse point.

    ``os.path.isjunction`` exists from Python 3.12; on 3.11 the reparse-point attribute is the only way to see a
    junction, and ``checkpoint.py`` reads it the same way.
    """
    isjunction = getattr(os.path, "isjunction", None)
    if isjunction is not None:
        try:
            if isjunction(path):
                return True
        except OSError:
            pass
    try:
        info = os.lstat(path)
    except OSError:
        return False
    attributes = getattr(info, "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))


def _is_within(path: Path, root: Path) -> bool:
    """Whether ``path`` is ``root`` or below it."""
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


# --- interpolation ---------------------------------------------------------------------------------------------------

def _resolve_interpolation(node: Any, path: str = "") -> Any:
    """Replace ``$$`` with ``$`` and refuse any other ``$`` in a string scalar, key or value."""
    if isinstance(node, str):
        return _interpolate_free(node, path)
    if isinstance(node, Mapping):
        out: dict[str, Any] = {}
        for key, value in node.items():
            new_key = _interpolate_free(str(key), path)
            child = f"{path}.{new_key}" if path else new_key
            out[new_key] = _resolve_interpolation(value, child)
        return out
    if isinstance(node, list):
        return [_resolve_interpolation(item, f"{path}[{index}]") for index, item in enumerate(node)]
    return node


def _interpolate_free(text: str, path: str) -> str:
    """One string scalar: ``$$`` becomes ``$``, and a lone ``$`` refuses the declaration."""
    out: list[str] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "$":
            if index + 1 < len(text) and text[index + 1] == "$":
                out.append("$")
                index += 2
                continue
            where = f"{path}: " if path else ""
            raise ComposeError(f'{where}"${{VAR}}" interpolation is not supported')
        out.append(char)
        index += 1
    return "".join(out)


# --- the top level ---------------------------------------------------------------------------------------------------

def _top_level_volumes(node: Any) -> set[str]:
    """The declared top-level volume names; every entry must be empty."""
    if node is None:
        return set()
    if not isinstance(node, Mapping):
        raise ComposeError("volumes must be a mapping")
    names: set[str] = set()
    for name, entry in node.items():
        if not isinstance(name, str) or not name:
            raise ComposeError("a volume name must be a non-empty string")
        validate_volume_name(name)
        if entry is None:
            names.add(name)
            continue
        if isinstance(entry, Mapping):
            for key in entry:
                raise ComposeError(f'volume "{name}": key "{key}" is not allowed')
            names.add(name)
            continue
        raise ComposeError(f'volume "{name}" must be an empty mapping')
    return names


# --- one service -----------------------------------------------------------------------------------------------------

def _service_plan(name: str, body: Any, declared_volumes: set[str]) -> ServicePlan:
    """Validate one service's keys and fields, and build its plan."""
    if not isinstance(body, Mapping):
        raise ComposeError(f'service "{name}" must be a mapping')
    for key in body:
        if key not in SERVICE_KEYS:
            raise ComposeError(f'service "{name}": key "{key}" is not allowed')
    image = body.get("image")
    if image is not None:
        if not isinstance(image, str) or not image.strip():
            raise ComposeError(f'service "{name}": image must be a non-empty string')
        image = _single_line(image, service=name, key="image").strip()
        try:
            validate_image_reference(image)
        except ComposeError as exc:
            raise ComposeError(f'service "{name}": {exc}') from exc
    command = _argv(body.get("command"), service=name, key="command")
    entrypoint = _argv(body.get("entrypoint"), service=name, key="entrypoint")
    working_dir = body.get("working_dir")
    if working_dir is not None:
        working_dir = _absolute_posix_path(working_dir, service=name, key="working_dir")
    environment = _environment(body.get("environment"), service=name)
    depends_on = _depends_on(body.get("depends_on"), service=name)
    healthcheck = _healthcheck(body.get("healthcheck"), service=name)
    ports = _ports(body.get("ports"), service=name)
    ports.extend(_expose(body.get("expose"), service=name))
    volumes = _volumes(body.get("volumes"), service=name, declared_volumes=declared_volumes)
    _refuse_credentials(
        name,
        command=command,
        entrypoint=entrypoint,
        healthcheck=healthcheck,
    )
    return ServicePlan(
        name=name,
        image=image or "",
        command=command,
        entrypoint=entrypoint,
        working_dir=working_dir,
        environment=environment,
        depends_on=depends_on,
        healthcheck=healthcheck,
        volumes=volumes,
        ports=ports,
    )


def _is_list(value: Any) -> bool:
    """Whether ``value`` is a YAML sequence (a string is a ``Sequence`` too, and never one here)."""
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _stringify(value: Any, *, service: str, key: str) -> str:
    """A scalar as the string compose would pass: a boolean lower-case, a number as written, ``None`` refused."""
    if value is None:
        raise ComposeError(f'service "{service}": {key} has no value')
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    raise ComposeError(f'service "{service}": {key} must be a scalar')


def _single_line(text: str, *, service: str, key: str) -> str:
    """A single-line field: no newline, carriage return or tab, so it cannot spoof a consent line."""
    if any(char in text for char in "\n\r\t"):
        raise ComposeError(f'service "{service}": {key} holds a newline or a tab')
    return text


def _argv(value: Any, *, service: str, key: str) -> list[str]:
    """``command``/``entrypoint``: a string split with ``shlex`` or a list of scalars, as a list of strings."""
    if value is None:
        return []
    if isinstance(value, str):
        try:
            return shlex.split(value, posix=True)
        except ValueError as exc:
            raise ComposeError(f'service "{service}": {key} cannot be split: {exc}') from exc
    if _is_list(value):
        return [_stringify(item, service=service, key=key) for item in value]
    raise ComposeError(f'service "{service}": {key} must be a string or a list of scalars')


# The characters a Docker `--mount` option cannot carry: the CSV separator, the key/value separator, the quotes, and
# (with any whitespace or control character) everything that could split or re-quote the option.
_MOUNT_UNSAFE_CHARS = frozenset(",=\"'")


def _absolute_posix_path(value: Any, *, service: str, key: str) -> str:
    """An absolute POSIX path a Docker ``--mount`` option can carry.

    The option is a CSV: ``type=volume,src=...,dst=<target>``. A target that holds a comma, an ``=``, a quote, a
    whitespace or a control character would add an option of its own (``volume-driver``, ``volume-opt``, a bind
    source), so it is refused here, in the allowlist, and never reaches the sandbox.
    """
    text = _stringify(value, service=service, key=key)
    if not text.startswith("/"):
        raise ComposeError(f'service "{service}": {key} must be an absolute POSIX path, not {text!r}')
    if text.startswith("//"):
        raise ComposeError(f'service "{service}": {key} must be an absolute POSIX path, not {text!r}')
    if any(char in _MOUNT_UNSAFE_CHARS for char in text):
        raise ComposeError(
            f'service "{service}": {key} holds one of , = " \' which a Docker --mount option cannot carry'
        )
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        raise ComposeError(f'service "{service}": {key} holds a whitespace or control character')
    return text


def _environment(value: Any, *, service: str) -> dict[str, str]:
    """``environment``: a mapping of scalars or a list of ``KEY=VALUE`` strings; a valueless entry is refused."""
    if value is None:
        return {}
    out: dict[str, str] = {}
    if isinstance(value, Mapping):
        for name, raw in value.items():
            key = str(name)
            if raw is None:
                raise ComposeError(
                    f'service "{service}": environment entry "{key}" has no value; a valueless entry would pass '
                    "a host variable through"
                )
            out[key] = _stringify(raw, service=service, key=f"environment {key}")
    elif _is_list(value):
        for item in value:
            if not isinstance(item, str):
                raise ComposeError(f'service "{service}": an environment entry must be a string')
            if "=" not in item:
                raise ComposeError(
                    f'service "{service}": an environment entry has no value; a valueless entry would pass '
                    "a host variable through"
                )
            key, _, raw = item.partition("=")
            if key in out:
                raise ComposeError(f'service "{service}": the environment names {key!r} twice')
            out[key] = raw
    else:
        raise ComposeError(f'service "{service}": environment must be a mapping or a list of KEY=VALUE strings')
    return validate_environment(out, where=f'service "{service}"')


def validate_environment(entries: Mapping[str, str], *, where: str) -> dict[str, str]:
    """Check an environment block: the entry cap, the name pattern, the value rules and the credential rules.

    Shared with the declaration's ``--env KEY=VALUE`` pairs (ADR 0017 §1): both forms are the same environment, so
    both are checked the same way. ``where`` names the block in the error (``service "web"``, ``the declaration``).
    """
    if len(entries) > MAX_ENV_ENTRIES:
        raise ComposeError(
            f"{where}: environment has {len(entries)} entries; at most {MAX_ENV_ENTRIES} are allowed"
        )
    out: dict[str, str] = {}
    for key, raw in entries.items():
        name = str(key)
        value = str(raw)
        if not ENV_NAME_RE.match(name):
            raise ComposeError(f"{where}: environment name {name!r} must match ^[A-Za-z_][A-Za-z0-9_]*$")
        if any(char in value for char in "\x00\n\r"):
            raise ComposeError(f'{where}: environment value for "{name}" holds a NUL or a newline')
        if len(value) > MAX_ENV_VALUE:
            raise ComposeError(
                f'{where}: environment value for "{name}" is longer than {MAX_ENV_VALUE} characters'
            )
        reason = credential_name_reason(name)
        if reason is not None:
            raise ComposeError(f'{where}: environment name "{name}" is refused: {reason}')
        reason = credential_reason(value)
        if reason is not None:
            raise ComposeError(f'{where}: environment value for "{name}" is refused: {reason}')
        out[name] = value
    return out


def _depends_on(value: Any, *, service: str) -> dict[str, str]:
    """``depends_on``: a list of names or a mapping whose values hold only ``condition``."""
    if value is None:
        return {}
    out: dict[str, str] = {}
    if _is_list(value):
        for item in value:
            if not isinstance(item, str) or not item:
                raise ComposeError(f'service "{service}": depends_on must name services')
            out[item] = "service_started"
        return out
    if isinstance(value, Mapping):
        for name, body in value.items():
            key = str(name)
            if body is None:
                out[key] = "service_started"
                continue
            if not isinstance(body, Mapping):
                raise ComposeError(f'service "{service}": depends_on "{key}" must be a mapping')
            for field_name in body:
                if field_name != "condition":
                    raise ComposeError(
                        f'service "{service}": depends_on "{key}": key "{field_name}" is not allowed'
                    )
            condition = body.get("condition", "service_started")
            if condition not in DEPENDS_ON_CONDITIONS:
                raise ComposeError(
                    f'service "{service}": depends_on "{key}": condition {condition!r} must be one of '
                    f"{', '.join(sorted(DEPENDS_ON_CONDITIONS))}"
                )
            out[key] = str(condition)
        return out
    raise ComposeError(f'service "{service}": depends_on must be a list or a mapping')


def _healthcheck(value: Any, *, service: str) -> dict[str, Any] | None:
    """``healthcheck``: only ``test``, ``interval``, ``timeout``, ``retries`` and ``start_period``."""
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise ComposeError(f'service "{service}": healthcheck must be a mapping')
    for key in value:
        if key not in HEALTHCHECK_KEYS:
            raise ComposeError(f'service "{service}": healthcheck key "{key}" is not allowed')
    out: dict[str, Any] = {}
    if "test" in value:
        out["test"] = _argv(value.get("test"), service=service, key="healthcheck.test")
    for key in ("interval", "timeout", "start_period"):
        if key in value:
            out[key] = _duration(value.get(key), service=service, key=f"healthcheck.{key}")
    if "retries" in value:
        retries = value.get("retries")
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 1:
            raise ComposeError(f'service "{service}": healthcheck.retries must be a whole number of at least 1')
        out["retries"] = int(retries)
    return out


def _duration(value: Any, *, service: str, key: str) -> float:
    """A compose duration (``10s``, ``1m30s``, ``500ms``) as seconds."""
    text = _stringify(value, service=service, key=key).strip()
    if not text:
        raise ComposeError(f'service "{service}": {key} must be a duration like 10s or 1m30s')
    total = 0.0
    index = 0
    while index < len(text):
        match = _DURATION_PART_RE.match(text, index)
        if match is None:
            raise ComposeError(f'service "{service}": {key} must be a duration like 10s or 1m30s, not {text!r}')
        amount = float(match.group(1))
        unit = match.group(2)
        total += amount * {"h": 3600.0, "m": 60.0, "s": 1.0, "ms": 0.001, "us": 0.000001, "ns": 0.000000001}[unit]
        index = match.end()
    if total <= 0:
        raise ComposeError(f'service "{service}": {key} must be a positive duration')
    return round(total, 6)


def _ports(value: Any, *, service: str) -> list[int]:
    """``ports``: read for the container port only, never published."""
    if value is None:
        return []
    if not _is_list(value):
        raise ComposeError(f'service "{service}": ports must be a list')
    out: list[int] = []
    for item in value:
        if isinstance(item, Mapping):
            for key in item:
                if key not in PORT_KEYS:
                    raise ComposeError(f'service "{service}": ports key "{key}" is not allowed')
            if "target" not in item:
                raise ComposeError(f'service "{service}": a long-form port needs a target')
            protocol = item.get("protocol", "tcp")
            if str(protocol).lower() != "tcp":
                raise ComposeError(f'service "{service}": port protocol {protocol!r} is not allowed')
            out.append(_port_number(item.get("target"), service=service, key="ports.target"))
            continue
        out.append(_short_port(item, service=service, key="ports"))
    return out


def _expose(value: Any, *, service: str) -> list[int]:
    """``expose``: a list of container ports."""
    if value is None:
        return []
    if not _is_list(value):
        raise ComposeError(f'service "{service}": expose must be a list')
    return [_short_port(item, service=service, key="expose") for item in value]


def _short_port(value: Any, *, service: str, key: str) -> int:
    """A short-form port: ``80``, ``8080:80`` or ``127.0.0.1:8080:80``, with an optional ``/tcp``."""
    text = _single_line(_stringify(value, service=service, key=key), service=service, key=key).strip()
    if "/" in text:
        port_text, _, protocol = text.partition("/")
        if protocol.lower() != "tcp":
            raise ComposeError(f'service "{service}": {key} protocol {protocol!r} is not allowed')
        text = port_text
    if "-" in text:
        raise ComposeError(f'service "{service}": {key} {text!r} is a port range, which is not supported')
    parts = text.split(":")
    if len(parts) == 1:
        container = parts[0]
    elif len(parts) == 2:
        container = parts[1]
    elif len(parts) == 3:
        container = parts[2]
    else:
        raise ComposeError(f'service "{service}": {key} {text!r} is not a port')
    return _port_number(container, service=service, key=key)


def _port_number(value: Any, *, service: str, key: str) -> int:
    """One container port number, 1 to 65535."""
    text = _single_line(_stringify(value, service=service, key=key), service=service, key=key).strip()
    if not text.isdigit():
        raise ComposeError(f'service "{service}": {key} {text!r} is not a port number')
    number = int(text)
    if not 1 <= number <= 65535:
        raise ComposeError(f'service "{service}": {key} {number} is not between 1 and 65535')
    return number


def _volumes(value: Any, *, service: str, declared_volumes: set[str]) -> list[VolumeMount]:
    """``volumes``: declared named volumes only; a bind mount, an anonymous volume and the socket are refused."""
    if value is None:
        return []
    if not _is_list(value):
        raise ComposeError(f'service "{service}": volumes must be a list')
    out: list[VolumeMount] = []
    for item in value:
        out.append(_volume_mount(item, service=service, declared_volumes=declared_volumes))
    return out


def _volume_mount(value: Any, *, service: str, declared_volumes: set[str]) -> VolumeMount:
    """One service volume: the short form ``name:/path[:ro]`` or the long form ``{type: volume, ...}``."""
    if isinstance(value, str) and _WINDOWS_PATH_RE.match(value):
        # ``C:\x:/x`` splits on the drive's colon, so it is caught before the split.
        raise ComposeError(f'service "{service}": a bind mount ({value!r}) is not allowed')
    if isinstance(value, Mapping):
        for key in value:
            if key not in VOLUME_KEYS:
                raise ComposeError(f'service "{service}": volumes key "{key}" is not allowed')
        kind = str(value.get("type", "volume"))
        if kind != "volume":
            raise ComposeError(f'service "{service}": volume type "{kind}" is not allowed')
        source = value.get("source")
        target = value.get("target")
        if source is None:
            raise ComposeError(
                f'service "{service}": an anonymous volume is not allowed; name a declared volume'
            )
        name = _stringify(source, service=service, key="volumes.source")
        if _is_bind_source(name):
            raise ComposeError(f'service "{service}": a bind mount ({name!r}) is not allowed')
        if name not in declared_volumes:
            raise ComposeError(f'service "{service}": volume "{name}" is not declared at the top level')
        if target is None:
            raise ComposeError(f'service "{service}": a volume needs a target')
        path = _absolute_posix_path(target, service=service, key="volumes.target")
        read_only = value.get("read_only", False)
        if not isinstance(read_only, bool):
            raise ComposeError(f'service "{service}": volumes.read_only must be true or false')
        return VolumeMount(name=name, target=path, read_only=read_only)
    if not isinstance(value, str):
        raise ComposeError(f'service "{service}": a volume must be a string or a mapping')
    parts = value.split(":")
    if len(parts) == 1:
        raise ComposeError(
            f'service "{service}": an anonymous volume ({value!r}) is not allowed; name a declared volume'
        )
    if len(parts) == 2:
        source, target = parts
        read_only = False
    elif len(parts) == 3:
        source, target, mode = parts
        if mode not in ("ro", "rw"):
            raise ComposeError(f'service "{service}": volume mode {mode!r} must be "ro" or "rw"')
        read_only = mode == "ro"
    else:
        raise ComposeError(f'service "{service}": volume {value!r} is not "name:/path[:ro]"')
    if not source:
        raise ComposeError(
            f'service "{service}": an anonymous volume ({value!r}) is not allowed; name a declared volume'
        )
    if _is_bind_source(source):
        raise ComposeError(f'service "{service}": a bind mount ({source!r}) is not allowed')
    if source not in declared_volumes:
        raise ComposeError(f'service "{service}": volume "{source}" is not declared at the top level')
    path = _absolute_posix_path(target, service=service, key="volumes.target")
    return VolumeMount(name=source, target=path, read_only=read_only)


def _is_bind_source(source: str) -> bool:
    """Whether a volume source is a host path rather than a named volume."""
    if not source:
        return True
    if source[0] in "./~":
        return True
    if _DRIVE_RE.match(source):
        return True
    return "/" in source or "\\" in source


# --- credentials -----------------------------------------------------------------------------------------------------

def _shell_tokens(text: str) -> list[str]:
    """A shell string as its tokens; a string that cannot be split is checked whole."""
    try:
        parts = shlex.split(text, posix=True)
    except ValueError:
        return [text]
    return parts or [text]


def _healthcheck_tokens(test: Sequence[str]) -> list[str]:
    """The tokens of a ``healthcheck.test``, with a shell string split so a flag inside it is seen.

    ``["CMD-SHELL", "app --password hunter2"]`` is one shell command, not one token: splitting it is what makes the
    credential rule see ``--password``. A single-string test is a shell command too.
    """
    tokens = [str(token) for token in test]
    if not tokens:
        return []
    if tokens[0].upper() == "CMD-SHELL":
        return _shell_tokens(" ".join(tokens[1:]))
    if len(tokens) == 1:
        return _shell_tokens(tokens[0])
    return tokens


def _refuse_credentials(
    service: str,
    *,
    command: Sequence[str],
    entrypoint: Sequence[str],
    healthcheck: Mapping[str, Any] | None,
) -> None:
    """Refuse a credential in the argv or the healthcheck; never rewrite one.

    The environment is checked by :func:`validate_environment`, which applies the same rules to its names and
    its values. A refusal names the field and the reason, never the token: the token is the secret.
    """
    for key, tokens in (("command", command), ("entrypoint", entrypoint)):
        for index, token in enumerate(tokens, start=1):
            reason = credential_reason(token)
            if reason is not None:
                raise ComposeError(f'service "{service}": {key} token {index} is refused: {reason}')
    if healthcheck is not None:
        for index, token in enumerate(_healthcheck_tokens(healthcheck.get("test") or []), start=1):
            reason = credential_reason(token)
            if reason is not None:
                raise ComposeError(
                    f'service "{service}": healthcheck.test token {index} is refused: {reason}'
                )


# --- the started set and the port ------------------------------------------------------------------------------------

def _validate_dependencies(services: Mapping[str, ServicePlan]) -> None:
    """Refuse an unknown dependency and a cycle anywhere in the file, not only in the started set."""
    for name, plan in services.items():
        for dependency in plan.depends_on:
            if dependency not in services:
                raise ComposeError(
                    f'service "{name}": depends_on names unknown service "{dependency}"'
                )
    state: dict[str, str] = {}

    def visit(name: str, stack: list[str]) -> None:
        if state.get(name) == "done":
            return
        if state.get(name) == "visiting":
            cycle = " -> ".join([*stack, name])
            raise ComposeError(f"depends_on has a cycle: {cycle}")
        state[name] = "visiting"
        for dependency in services[name].depends_on:
            visit(dependency, [*stack, name])
        state[name] = "done"

    for name in services:
        visit(name, [])


def _started_order(services: Mapping[str, ServicePlan], declared: str) -> list[str]:
    """The declared service and its transitive dependencies, dependencies first."""
    order: list[str] = []
    state: dict[str, str] = {}

    def visit(name: str) -> None:
        if state.get(name) == "done":
            return
        state[name] = "visiting"
        for dependency in services[name].depends_on:
            visit(dependency)
        state[name] = "done"
        order.append(name)

    visit(declared)
    if len(order) > MAX_SERVICES:
        raise ComposeError(
            f"the started set has {len(order)} services ({', '.join(order)}); at most {MAX_SERVICES} are allowed"
        )
    return order


def _resolve_port(declared: ServicePlan, port: int | None) -> int:
    """The port to probe: the given one, or the single distinct container port the service declares."""
    if port is not None:
        if isinstance(port, bool) or not isinstance(port, int):
            raise ComposeError(f"the port must be a whole number, not {port!r}")
        if not 1 <= port <= 65535:
            raise ComposeError(f"the port {port} is not between 1 and 65535")
        return int(port)
    distinct = sorted(set(declared.ports))
    if len(distinct) == 1:
        return distinct[0]
    if not distinct:
        raise ComposeError(
            f'service "{declared.name}" declares no container port in ports or expose; pass --port'
        )
    listed = ", ".join(str(number) for number in distinct)
    raise ComposeError(
        f'service "{declared.name}" declares {len(distinct)} distinct container ports ({listed}); pass --port'
    )


__all__ = [
    "DEPENDS_ON_CONDITIONS",
    "HEALTHCHECK_KEYS",
    "IDENTIFIER_RE",
    "IMAGE_REFERENCE_RE",
    "MAX_COMPOSE_BYTES",
    "MAX_ENV_ENTRIES",
    "MAX_ENV_VALUE",
    "MAX_SERVICES",
    "ComposeError",
    "ComposePlan",
    "ServicePlan",
    "VolumeMount",
    "load_compose",
    "parse_compose",
    "read_compose_bytes",
    "validate_environment",
    "validate_image_reference",
    "validate_service_name",
    "validate_volume_name",
]
