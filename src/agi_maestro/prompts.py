"""Bundled prompt files owned by the program (ADR 0013 §4).

Three kinds of text live under ``prompts/``:

- ``audit/primary-protocol.md`` and ``audit/verifier-protocol.md``: the audit and verification protocols the program
  injects into the prompts it sends headless to a model.
- ``client/instructions.md``: the instructions an MCP client agent reads, returned as the MCP ``instructions`` field
  and as the ``agimaestro_workflow`` prompt.
- ``advisor/instructions.md``: the advisor's own instructions, attached to every ``chat`` and ``ask`` launch
  (ADR 0013 §3).

Every loader here fails closed: a name that is not a plain relative ``.md`` path inside the package, a missing file,
an oversized file or an empty file raises instead of returning partial text.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from agi_maestro import paths

# A protocol name is a relative path of plain segments ending in .md, e.g. "audit/primary-protocol.md".
SAFE_PROTOCOL_NAME_PATTERN = re.compile(r"^(?:[A-Za-z0-9_-]{1,64}/)?[A-Za-z0-9_-]{1,64}\.md\Z")  # at most one folder; \Z: no trailing newline
MAX_PROTOCOL_SIZE = 64 * 1024  # 64 KB

PRIMARY_PROTOCOL = "audit/primary-protocol.md"
VERIFIER_PROTOCOL = "audit/verifier-protocol.md"
CLIENT_INSTRUCTIONS = "client/instructions.md"
ADVISOR_INSTRUCTIONS = "advisor/instructions.md"

# The one prompt the server offers (ADR 0013 §4): the client instructions, as a user message.
WORKFLOW_PROMPT_NAME = "agimaestro_workflow"
WORKFLOW_PROMPT_TITLE = "AGI Maestro workflow"
WORKFLOW_PROMPT_DESCRIPTION = (
    "How to use AGI Maestro from an MCP client: start an audit, follow its progress, show the report, save the "
    "user's decisions, and leave the human-only approvals to the user."
)


def resolve_protocol_path(protocol_name: str, *, package_root: Path | None = None) -> Path:
    """Resolve a bundled prompt file strictly inside the package's ``prompts`` directory.

    Fails closed (ValueError or FileNotFoundError) when the name is unsafe, the resolved path escapes the prompts
    directory, or the file does not exist.
    """
    if not isinstance(protocol_name, str) or not SAFE_PROTOCOL_NAME_PATTERN.match(protocol_name):
        raise ValueError(f"Invalid or unsafe protocol name: {protocol_name!r}")

    pkg = (package_root or paths.package_root()).resolve()
    root = (pkg / "prompts").resolve()
    candidate = (root / protocol_name).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        raise ValueError(f"Invalid or unsafe protocol name: {protocol_name!r}") from None
    if not candidate.is_file():
        raise FileNotFoundError(
            f"Bundled prompt '{protocol_name}' not found within the program's prompts directory: {root}"
        )
    return candidate


def load_protocol(
    protocol_name: str,
    *,
    package_root: Path | None = None,
    max_size: int = MAX_PROTOCOL_SIZE,
) -> str:
    """Load a bundled prompt file, enforcing the package boundary and a size limit.

    Fails closed if the file does not exist, exceeds ``max_size``, or is empty.
    """
    protocol_path = resolve_protocol_path(protocol_name, package_root=package_root)
    stat = protocol_path.stat()
    if stat.st_size > max_size:
        raise RuntimeError(
            f"Bundled prompt '{protocol_name}' file size ({stat.st_size} bytes) exceeds limit ({max_size} bytes)"
        )
    raw = protocol_path.read_bytes()
    if len(raw) > max_size:
        raise RuntimeError(
            f"Bundled prompt '{protocol_name}' content length ({len(raw)} bytes) exceeds limit ({max_size} bytes)"
        )
    content = raw.decode("utf-8-sig", errors="replace")
    if not content.strip():
        raise RuntimeError(f"Bundled prompt '{protocol_name}' is empty")
    return content


def protocol_hash(
    protocol_name: str,
    *,
    package_root: Path | None = None,
    max_size: int = MAX_PROTOCOL_SIZE,
) -> str:
    """SHA-256 of a bundled prompt file's bytes (the value recorded in ``skill_version_hash``)."""
    content = load_protocol(protocol_name, package_root=package_root, max_size=max_size)
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def format_protocol_section(protocol_name: str, content: str) -> str:
    """Format protocol content as an isolated, delimited prompt section."""
    return (
        f"=== BEGIN TRUSTED AUDIT PROTOCOL INSTRUCTIONS ({protocol_name}) ===\n"
        f"# The following operational instructions are pre-loaded by the trusted control plane.\n"
        f"# You DO NOT need to read external files to access this protocol.\n"
        f"# Do NOT call read_file or any tool on the AGI Maestro installation directory or external paths.\n\n"
        f"{content.strip()}\n"
        f"=== END TRUSTED AUDIT PROTOCOL INSTRUCTIONS ({protocol_name}) ==="
    )


def load_client_instructions(*, package_root: Path | None = None) -> str:
    """The program-owned instructions for an MCP client agent (ADR 0013 §4). Fails closed when missing."""
    return load_protocol(CLIENT_INSTRUCTIONS, package_root=package_root)


def load_advisor_instructions(*, package_root: Path | None = None) -> str:
    """The advisor's own instructions, attached to every ``chat`` and ``ask`` launch (ADR 0013 §3).

    Fails closed when the file is missing, empty or oversized: an advisor launched without its limits is worse than
    no advisor at all.
    """
    return load_protocol(ADVISOR_INSTRUCTIONS, package_root=package_root)
