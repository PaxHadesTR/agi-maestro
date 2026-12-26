"""The runtime context (ADR 0017 §1): the declaration, the pins, the compose allowlist and the sandboxed start.

The program starts the repository's application itself, inside the container sandbox, never against an application
already running on the machine.

- :mod:`agi_maestro.runtime_context.yaml_subset` is a strict reader for the YAML subset a compose file uses. The
  project has no dependencies, so there is no YAML library; anything outside the subset is refused with the construct
  and the line, and nothing is ever evaluated.
- :mod:`agi_maestro.runtime_context.compose` is the allowlist. The program parses the compose file itself and never
  hands it to ``docker compose``: only ``services`` and ``volumes`` at the top level, only ten service keys, no
  interpolation, no bind mount, no Docker socket, at most five services in the started set.
- :mod:`agi_maestro.runtime_context.credentials` holds the credential rules: a credential is refused, never rewritten.
- :mod:`agi_maestro.runtime_context.declaration` builds the declaration (image or compose), the readiness settings,
  the caps and the pins, and describes it for the consent.
- :mod:`agi_maestro.runtime_context.store` stores it in ``runtime_contexts`` and builds the one document the CLI, the
  MCP read tool and the HTTP API return.
- :mod:`agi_maestro.runtime_context.snapshot` exports the audited commit into the program's home, never the live
  working tree, and sanitizes it the way ADR 0012 sanitizes a worktree.
- :mod:`agi_maestro.runtime_context.sandbox` starts the application in the hardened sandbox, probes it, collects its
  logs and tears everything down.
- :mod:`agi_maestro.runtime_context.reaper` removes the labelled resources a crashed start left behind, once its owner
  is gone.
- :mod:`agi_maestro.runtime_context.ui_assets` holds the browser's pinned assets: the axe-core file, the platform's
  wheels, the site volume they are extracted into and the manifest every run re-hashes.
- :mod:`agi_maestro.runtime_context.ui_runner` is the runner that runs *inside* the browser container: the crawl, the
  declared flows and their hits. It is self-contained and never imports this package.
- :mod:`agi_maestro.runtime_context.ui_check` starts the sandbox, runs the browser container and answers the scrubbed
  document; :mod:`agi_maestro.runtime_context.ui_findings` turns that document into E1 findings, and
  :mod:`agi_maestro.runtime_context.ui_recheck` is the fix acceptance that runs a finding's pages and flows again.

The human-only commands are ``agimaestro context set``, ``agimaestro context remove`` and ``agimaestro context
check``; ``agimaestro context show``, the MCP tool ``agimaestro_runtime_context`` and ``GET /api/v1/context`` are
read-only and built from :func:`agi_maestro.runtime_context.store.context_document`.
"""

from __future__ import annotations

from agi_maestro.runtime_context.compose import (
    MAX_COMPOSE_BYTES,
    MAX_SERVICES,
    ComposeError,
    ComposePlan,
    ServicePlan,
    VolumeMount,
    load_compose,
    parse_compose,
    read_compose_bytes,
    validate_environment,
)
from agi_maestro.runtime_context.credentials import (
    CREDENTIAL_NAMES,
    CREDENTIAL_SUFFIXES,
    CREDENTIAL_TAILS,
    CREDENTIAL_WORDS,
    credential_name_reason,
    credential_reason,
)
from agi_maestro.runtime_context.declaration import (
    DEFAULT_CONTEXT_CPUS,
    DEFAULT_CONTEXT_MEMORY_MB,
    DEFAULT_START_TIMEOUT_SECONDS,
    MAX_CONTAINER_CPUS,
    MAX_CONTAINER_MEMORY_MB,
    MAX_READY_PATH,
    MAX_START_TIMEOUT_SECONDS,
    MIN_CONTAINER_CPUS,
    MIN_CONTAINER_MEMORY_MB,
    MODES,
    PROBE_INTERVAL_SECONDS,
    PROBE_TIMEOUT_SECONDS,
    SANDBOX_SENTENCE,
    Declaration,
    DeclarationError,
    build_declaration,
    declaration_from_context,
    declaration_lines,
    divide_caps,
    resolve_image_id,
)
from agi_maestro.runtime_context.reaper import SKIPPED_DOCKER, reap_orphans
from agi_maestro.runtime_context.sandbox import (
    DockerRunner,
    Sandbox,
    SandboxUnavailable,
    store_sandbox_signatures,
)
from agi_maestro.runtime_context.snapshot import (
    COMMIT_RE,
    SnapshotError,
    export_snapshot,
    head_commit,
)
from agi_maestro.runtime_context.store import (
    STALE_PREFIX,
    STATES,
    ContextError,
    check_image_pins,
    check_pins,
    context_document,
    load_context,
    remove_context,
    save_context,
    stale_reason,
)
from agi_maestro.runtime_context.yaml_subset import (
    MAX_DEPTH,
    MAX_NODES,
    YamlSubsetError,
    parse_yaml,
)

__all__ = [
    "COMMIT_RE",
    "CREDENTIAL_NAMES",
    "CREDENTIAL_SUFFIXES",
    "CREDENTIAL_TAILS",
    "CREDENTIAL_WORDS",
    "DEFAULT_CONTEXT_CPUS",
    "DEFAULT_CONTEXT_MEMORY_MB",
    "DEFAULT_START_TIMEOUT_SECONDS",
    "DockerRunner",
    "MAX_COMPOSE_BYTES",
    "MAX_CONTAINER_CPUS",
    "MAX_CONTAINER_MEMORY_MB",
    "MAX_DEPTH",
    "MAX_NODES",
    "MAX_READY_PATH",
    "MAX_SERVICES",
    "MAX_START_TIMEOUT_SECONDS",
    "MIN_CONTAINER_CPUS",
    "MIN_CONTAINER_MEMORY_MB",
    "MODES",
    "PROBE_INTERVAL_SECONDS",
    "PROBE_TIMEOUT_SECONDS",
    "SANDBOX_SENTENCE",
    "SKIPPED_DOCKER",
    "STALE_PREFIX",
    "STATES",
    "ComposeError",
    "ComposePlan",
    "ContextError",
    "Declaration",
    "DeclarationError",
    "Sandbox",
    "SandboxUnavailable",
    "ServicePlan",
    "SnapshotError",
    "VolumeMount",
    "YamlSubsetError",
    "build_declaration",
    "check_image_pins",
    "check_pins",
    "context_document",
    "credential_name_reason",
    "credential_reason",
    "declaration_from_context",
    "declaration_lines",
    "divide_caps",
    "export_snapshot",
    "head_commit",
    "load_compose",
    "load_context",
    "parse_compose",
    "parse_yaml",
    "read_compose_bytes",
    "reap_orphans",
    "remove_context",
    "resolve_image_id",
    "save_context",
    "stale_reason",
    "store_sandbox_signatures",
    "validate_environment",
]
