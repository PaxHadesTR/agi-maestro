"""The deterministic tool runner (ADR 0014 §4, steps 5a and 5b).

Six parse-only tools run against the audit snapshot and their hits become ``E1`` findings:

- **gitleaks** for ``SEC-SECRETS``;
- **ruff** for ``BUG-STATIC``;
- **zizmor** and **actionlint** for ``INFRA-CI-SECURITY``;
- **osv-scanner** for ``SEC-DEPS``;
- **Semgrep** for ``SEC-INJECTION`` and ``SEC-EXPOSURE``.

``tools.json`` also pins the readiness probe (``http-probe``, ADR 0017 §1): it serves no check, so no profile runs it,
and it is optional, so a plain ``agimaestro tools pull`` skips it until it is named. ADR 0017 §2's fields
(``optional``, ``container_only``, ``approx_size_mb``, ``source_url``, ``assets``) are validated here and fail closed.

A tool serves one or more checks (``serves`` in ``tools.json`` is a list). It runs when any check it serves is in the
profile's ``tool_checks``, and a hit is attributed to the check its rule names: Semgrep's rules carry
``metadata.agimaestro_check``, and a hit of a check the profile did not ask for is dropped.

**Where a tool comes from** (ADR 0014 §4). The image pinned by digest when a container runtime is reachable, run the
way ``ci_check`` runs the project's tests: no network, read-only, the repository mounted read-only at ``/src``, the
program's own configuration mounted read-only at ``/cfg``, the same memory, CPU and pids limits, a non-root user and
``-w /src``. Otherwise the tool's binary on ``PATH``, run with an argument list (never a shell) and the repository as
its working directory. A ``PATH``-mode Semgrep runs with ``SEMGREP_ENABLE_VERSION_CHECK=0`` and
``SEMGREP_SEND_METRICS=off`` in its environment, its ``--version`` call included, so it never contacts the network.
Otherwise the tool did not run and the record says why. The program never installs a tool.

**The program's configuration, never the repository's** (ADR 0014 §4). Every tool runs with the configuration next to
``tools.json``: ``gitleaks.toml`` (the default rules, nothing else), an empty ``actionlint.yaml``, the ruff rule list,
an empty ``osv-scanner.toml``, the program's own ``semgrep-rules.yml`` and an empty ``no-ignore`` directory, so a
repository's ``.gitleaksignore`` is never read. The tools' own inline suppressions are switched off too
(``--ignore-gitleaks-allow``, ``--ignore-noqa``, ``--disable-nosem``), so a hit the repository suppressed is still
reported: it is counted as *repository-suppressed* and does not become a finding. The fix acceptance keeps those hits
in the recheck's hit set (``keep_suppressed``), so a suppression comment cannot hide a finding from it. A repository
configuration file that the tool would otherwise read is recorded as ignored. The repository's own suppression
*files* are read only after the user approved them (``agimaestro suppressions approve``, pinned by hash): an
approved file's entries suppress a hit exactly like an inline marker, and the file is recorded as used instead of
ignored. The recheck never reads them from a fix's worktree.

**osv-scanner never touches the network.** The scan runs with ``--offline --offline-vulnerabilities --no-resolve``
against the program's own database directory, mounted read-only at ``/osvdb`` (``OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY``
in ``PATH`` mode). The database is the program's download: one ``all.zip`` per ecosystem under
``<app_home>/cache/osv/osv-scalibr/<Ecosystem>/``, fetched over HTTPS (a redirect included) from the OSV bucket and
refreshed when it is older than a day. One refresh runs at a time per ecosystem, under a lock file next to the zip, so
two audits never race the same download. A zip is a database only when it opens and has at least one entry: an empty
or truncated download never replaces a working one, and a corrupt cached zip is refreshed instead of used. An
ecosystem is one of the lockfile map's values, and nothing else. No repository data is ever sent.
:func:`fetch_osv_database` is the only function that downloads, so a test injects a fake and never reaches the
network.

**Secrets never leave memory raw.** gitleaks' JSON is parsed in memory and only the rule id, the file, the line range,
a masked form of the secret and ``sha256(project_key + ":" + secret)`` are kept; ``Secret``, ``Match`` and ``Line``
are dropped as soon as the hit is built. No raw tool output is ever written to a log, an event, the database, an error
message or an exception: an error carries the exit code and the redacted stderr only.

**No source line is stored either.** A hit's source line is read in memory for two things only: the repository
suppression marker, and ``sha256(project_key + ":" + normalized line)``, the hit's ``line_hash``. The line itself is
dropped before the hit is returned, so ``tool_runs.hits_json`` and the finding's prose hold a hash, never the text.

**Exit codes decide failure.** A tool's accepted exit codes are its ``ok_exit_codes`` in ``tools.json``: gitleaks
(``--exit-code 0``) and ruff (``--exit-zero``) accept ``0`` only, zizmor accepts ``0`` and ``10``-``14`` (findings by
severity), actionlint accepts ``0`` and ``1`` (issues found), osv-scanner accepts ``0`` (no vulnerabilities), ``1``
(vulnerabilities found) and ``128`` (no packages found, with empty stdout), and Semgrep accepts ``0`` only, with or
without findings. The ``docker`` CLI's own failures (``125``, ``126``, ``127``, ``137``) and a signal death are always
an ``ERROR``, whatever the tool accepts.

**Limits.** stdout is capped at 20 MB (a larger output is an ``ERROR`` with "output too large"), a timeout is a
``TIMEOUT`` status and kills the container, and a tool failure never fails the audit: it is recorded on the run.

**Diff scope.** For a diff-scope run the hits are filtered with :func:`agi_maestro.audit_scope.finding_in_scope`; the
dropped hits are counted towards the run's ``out_of_scope_count``. An osv-scanner hit without a line is in scope when
its lockfile is one of the changed files: the package is named by a file the diff touched. The record keeps the
fingerprint of every hit the tool reported before that filter (``tool_runs.base_fingerprints_json``), so the fix
acceptance tells a new hit from a pre-existing out-of-diff one.

**Findings.** :func:`upsert_tool_findings` turns a run's recorded hits into canonical findings when the report is
finalized, following ``ci_check.upsert_ci_finding``: insert, or update and keep ``DISMISSED`` and ``DEFERRED``, and
resolve an open one whose hit is gone. Hits that share a fingerprint (the same unpinned action used twice) are one
finding that lists every line. Only a full-scope run resolves a gone hit: a diff-scope run never saw the whole tree,
so it can never say a hit is gone. They are recorded with ``execution_eligible=1``, the CI finding's value: the repair
loop re-runs the tool on the fixed tree (``repair.tool_recheck``), so a tool finding's fix is verified by the same
deterministic check that found it (ADR 0014 §3).
"""

from __future__ import annotations

import atexit
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request
import uuid
import zipfile
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

from agi_maestro import ci_check, paths
from agi_maestro.audit_catalog import CatalogError, check_by_id
from agi_maestro.redaction import redact_report_text

PACKAGE = "agi_maestro.audit_catalog"
TOOLS_FILE = "tools.json"
GITLEAKS_CONFIG = "gitleaks.toml"
ACTIONLINT_CONFIG = "actionlint.yaml"
RUFF_RULES_FILE = "ruff-rules.txt"
OSV_CONFIG = "osv-scanner.toml"
SEMGREP_RULES_FILE = "semgrep-rules.yml"
NO_IGNORE_DIR = "no-ignore"

CONTAINER_SOURCE_DIR = "/src"
CONTAINER_CONFIG_DIR = "/cfg"
CONTAINER_OSV_DB_DIR = "/osvdb"
# stdout is capped: a tool that prints more than this is not reporting hits any more.
MAX_OUTPUT_BYTES = 20 * 1024 * 1024
VERSION_TIMEOUT_SECONDS = 30
# A tool's own `--version` line is a record, not a report: keep it short.
MAX_VERSION_CHARS = 120
MAX_REASON_CHARS = 500

STATUS_RAN = "RAN"
STATUS_NOT_AVAILABLE = "NOT_AVAILABLE"
STATUS_NOT_APPLICABLE = "NOT_APPLICABLE"
STATUS_TIMEOUT = "TIMEOUT"
STATUS_ERROR = "ERROR"
# How a status reads in the report's Scope section.
TOOL_STATUS_LABELS = {
    STATUS_RAN: "ran",
    STATUS_NOT_AVAILABLE: "not available",
    STATUS_NOT_APPLICABLE: "not applicable",
    STATUS_TIMEOUT: "timed out",
    STATUS_ERROR: "error",
}

MODE_CONTAINER = "container"
MODE_PATH = "path"
MODE_NOT_AVAILABLE = "not available"
DOCKER_PULL_TIMEOUT_SECONDS = 600

# The kinds of pinned asset (ADR 0017 §2): a standalone file inside a tarball, or a Python wheel for one Docker
# server architecture. The platforms are the Docker server's own (`docker version --format {{.Server.Arch}}`).
ASSET_FILE = "file"
ASSET_WHEEL = "wheel"
ASSET_KINDS: tuple[str, ...] = (ASSET_FILE, ASSET_WHEEL)
ASSET_PLATFORMS: tuple[str, ...] = ("linux/amd64", "linux/arm64")
# A download is bounded before it is read: 16 MB is far more than a wheel or an axe-core tarball needs.
MAX_ASSET_BYTES = 16 * 1024 * 1024
# The largest size an asset may pin: an asset with a pinned size is bounded by it instead of MAX_ASSET_BYTES.
MAX_PINNED_ASSET_BYTES = 256 * 1024 * 1024
ASSET_DOWNLOAD_TIMEOUT_SECONDS = 300

# The holder container of a pinned tool image (ADR 0016 §0). Docker never removes an image a container uses, so a
# host that prunes unused images (Coolify's nightly cleanup) keeps the pinned image while its holder exists. The
# holder is created, never started, and a pin change replaces it.
HOLDER_PREFIX = "agimaestro-keep-"
HOLDER_LABEL = "agimaestro.keep=true"
HOLDER_COMMAND = "keep"
HOLDER_OK = "ok"
HOLDER_MISSING = "missing"
HOLDER_STALE = "stale"
HOLDER_UNKNOWN = "unknown"
DOCKER_HOLDER_TIMEOUT_SECONDS = 60

# The `docker` CLI's own failures, which are never a tool's result: a bad invocation (125), a command it cannot
# execute (126), a command it cannot find (127) and a container killed for exceeding its memory limit (137).
CONTAINER_FAILURE_EXIT_CODES = frozenset({125, 126, 127, 137})

# How to tell the repository has files for a tool (``applies_to`` in ``tools.json``).
APPLIES_TO: tuple[str, ...] = ("always", "python", "github-workflows", "lockfiles", "python-or-js")

# The inline marker that makes a hit repository-suppressed (ADR 0014 §4). actionlint and osv-scanner have none.
SUPPRESSION_MARKERS: dict[str, tuple[str, ...]] = {
    "gitleaks": ("gitleaks:allow",),
    "ruff": ("# noqa",),
    "zizmor": ("zizmor: ignore",),
    "semgrep": ("nosemgrep",),
}
# Semgrep's short marker is a whole word: `nosem` inside `nosemgrep` is the long one, and `nosem` inside an identifier
# is not a marker at all.
NOSEM_MARKER = re.compile(r"\bnosem\b")
# A pinned asset's digest (ADR 0017 §2): 64 hex digits, never a short or prefixed form.
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# The repository configuration a tool would read on its own; it is never used, and its path is recorded instead.
REPOSITORY_CONFIGS: dict[str, tuple[str, ...]] = {
    "gitleaks": (".gitleaks.toml",),
    "ruff": ("pyproject.toml", "ruff.toml", ".ruff.toml"),
    "zizmor": ("zizmor.yml", ".github/zizmor.yml"),
    "actionlint": (".github/actionlint.yaml", ".github/actionlint.yml"),
    "osv-scanner": ("osv-scanner.toml",),
    "semgrep": (".semgrep.yml", ".semgrep.yaml", ".semgrep", ".semgrepignore"),
}

# Every image here runs as a non-root user; a tool whose image cannot would be listed with None.
TOOL_CONTAINER_USERS: dict[str, str | None] = {
    "gitleaks": ci_check.CONTAINER_USER,
    "ruff": ci_check.CONTAINER_USER,
    "zizmor": ci_check.CONTAINER_USER,
    "actionlint": ci_check.CONTAINER_USER,
    "osv-scanner": ci_check.CONTAINER_USER,
    "semgrep": ci_check.CONTAINER_USER,
}

# The severity a tool's hit gets (ADR 0014 §4). zizmor, osv-scanner and Semgrep report their own, mapped below.
TOOL_SEVERITIES = {"gitleaks": "HIGH", "ruff": "MEDIUM", "actionlint": "MEDIUM"}
ZIZMOR_SEVERITIES = {
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
    "info": "INFO",
    "none": "INFO",
}
DEFAULT_ZIZMOR_SEVERITY = "MEDIUM"
SEMGREP_SEVERITIES = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
DEFAULT_SEMGREP_SEVERITY = "MEDIUM"

# --- the OSV database -------------------------------------------------------------------------------------------

# osv-scanner 2.7.1 reads `<dir>/osv-scalibr/<Ecosystem>/all.zip` (verified live).
OSV_DB_ENV = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"
OSV_DB_DIR_NAME = "osv"
OSV_SCALIBR_DIR = "osv-scalibr"
OSV_DB_FILENAME = "all.zip"
OSV_DB_URL = "https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"
OSV_DB_MAX_AGE_SECONDS = 24 * 60 * 60
OSV_DB_TIMEOUT_SECONDS = 300
OSV_DB_MAX_BYTES = 2 * 1024 * 1024 * 1024
# One refresh at a time per ecosystem: the lock file sits next to the zip it guards, and a second audit waits for the
# first one's download instead of racing it.
OSV_DB_LOCK_FILENAME = f".{OSV_DB_FILENAME}.lock"
OSV_DB_LOCK_TIMEOUT_SECONDS = 300
OSV_DB_LOCK_POLL_SECONDS = 0.1

# The lockfile names osv-scanner understands, and the ecosystem each one belongs to (ADR 0014 §4).
LOCKFILE_ECOSYSTEMS: dict[str, str] = {
    "poetry.lock": "PyPI",
    "Pipfile.lock": "PyPI",
    "pdm.lock": "PyPI",
    "uv.lock": "PyPI",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "go.mod": "Go",
    "Cargo.lock": "crates.io",
    "Gemfile.lock": "RubyGems",
    "composer.lock": "Packagist",
    "pom.xml": "Maven",
    "gradle.lockfile": "Maven",
    "packages.lock.json": "NuGet",
    "pubspec.lock": "Pub",
}
# The ecosystems a database is downloaded for: the values of the lockfile map, and nothing else. An ecosystem is part
# of a URL and of a path, so anything outside this set is refused instead of interpolated.
OSV_ECOSYSTEMS: frozenset[str] = frozenset(LOCKFILE_ECOSYSTEMS.values()) | {"PyPI"}
# `requirements*.txt` is a pattern, not a name: every requirements file is a PyPI lockfile.
REQUIREMENTS_PREFIX = "requirements"
REQUIREMENTS_SUFFIX = ".txt"

# The declaration a lockfile's fix may also touch, in the same directory (ADR 0014 §3, a dependency finding). A
# lockfile is generated from its declaration, so an upgrade changes both: the diff policy allows exactly this pair and
# nothing else. ``packages.lock.json`` has no fixed declaration name, so every ``*.csproj`` of the directory is one;
# ``requirements*.txt`` is its own declaration and has no companion.
DEPENDENCY_COMPANIONS: dict[str, tuple[str, ...]] = {
    "package-lock.json": ("package.json",),
    "yarn.lock": ("package.json",),
    "pnpm-lock.yaml": ("package.json",),
    "poetry.lock": ("pyproject.toml",),
    "uv.lock": ("pyproject.toml",),
    "pdm.lock": ("pyproject.toml",),
    "Pipfile.lock": ("Pipfile",),
    "Cargo.lock": ("Cargo.toml",),
    "Gemfile.lock": ("Gemfile",),
    "composer.lock": ("composer.json",),
    "go.mod": ("go.sum",),
    "gradle.lockfile": ("build.gradle", "build.gradle.kts"),
    "packages.lock.json": (),
    "pubspec.lock": ("pubspec.yaml",),
}
# The lockfile whose declaration is every ``*.csproj`` of its directory, rather than a fixed name.
CSPROJ_LOCKFILE = "packages.lock.json"

# The source extensions Semgrep's rules cover.
SEMGREP_SUFFIXES = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")

# Semgrep's own network calls, switched off in ``PATH`` mode: the version check and the metrics ping. The container
# has no network at all, so only the host binary needs them.
SEMGREP_ENV: dict[str, str] = {"SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}

# Tests set this so that nothing in the suite can reach a real tool binary: like AGI_MAESTRO_SKIP_DOCKER it only ever
# removes capability, and a test that needs the runner clears it and injects a fake through ``ci_check.RUN``.
SKIP_TOOLS_ENV = "AGI_MAESTRO_SKIP_TOOLS"

_RUFF_TABLE = re.compile(r"(?m)^\s*\[tool\.ruff[.\]]")
_CONFIG_DIR: Path | None = None


class ToolConfigError(RuntimeError):
    """``tools.json`` or one of the program's tool configuration files is missing or malformed."""


@dataclass(frozen=True)
class ToolAsset:
    """One pinned file a tool needs, downloaded with the same consent as its image (ADR 0017 §2).

    ``sha256`` is checked at download and on every run; ``url`` is where the file comes from.

    ``kind`` says what the download is: ``file`` is a tarball whose one member (``member``, checked against
    ``member_sha256``) is the asset, and ``wheel`` is a Python wheel for one Docker server architecture
    (``platform``, ``linux/amd64`` or ``linux/arm64``). A ``file`` asset names its member and the member's digest; a
    ``wheel`` names its platform and has no member, because every member of a wheel is extracted.
    """

    name: str
    version: str
    url: str
    sha256: str
    kind: str = ASSET_FILE
    member: str = ""
    member_sha256: str = ""
    platform: str = ""
    # The download's exact length in bytes (optional). When it is given the download must be exactly that long and it
    # is the read's bound, so a pinned file larger than MAX_ASSET_BYTES (the browser's 54 MB wheel, found live) can be
    # downloaded while nothing can grow past its pin; without it the bound is MAX_ASSET_BYTES.
    size: int = 0


@dataclass(frozen=True)
class ToolSpec:
    """One tool of ``tools.json``: what to run, where it comes from, which checks it serves and how it says "done"."""

    name: str
    version: str
    image: str
    binary: str
    # The catalog checks the tool can report. A tool runs when any of them is in the profile's ``tool_checks``; a tool
    # that serves nothing (the readiness probe) never runs as an audit tool.
    serves: tuple[str, ...]
    applies_to: str
    timeout_seconds: int
    # The exit codes the tool uses to report its result; any other code is an ERROR (ADR 0014 §4).
    ok_exit_codes: tuple[int, ...] = ()
    # ADR 0017 §2: a plain `tools pull` skips an optional entry, and it is pulled only when it is named.
    optional: bool = False
    # ADR 0017 §2: the tool never falls back to a binary on `PATH`; only its pinned image can run it.
    container_only: bool = False
    # ADR 0017 §2: the size the consent states, in MB, or None when the entry does not say.
    approx_size_mb: int | None = None
    # ADR 0017 §2: where the pin was read from.
    source_url: str = ""
    # ADR 0017 §2: the pinned files the tool needs, each with its own SHA-256.
    assets: tuple[ToolAsset, ...] = ()


@dataclass
class ToolResult:
    """What one tool did in one run: the record ``tool_runs`` stores, plus the hits it produced.

    ``check_id`` is the comma-joined list of the checks the tool ran for (one for every tool but Semgrep), and
    ``reason`` is why the tool did not run, or the note a run records: the OSV database dates, or the warnings a tool
    reported without failing.
    """

    tool: str
    check_id: str
    status: str
    mode: str | None = None
    version: str = ""
    image: str | None = None
    config_hash: str = ""
    duration_seconds: float = 0.0
    hits: list[dict[str, Any]] = field(default_factory=list)
    # Every hit the tool reported, before the diff-scope and suppression filters: the base a fix's recheck tells a
    # new hit from (``tool_runs.base_fingerprints_json``). Empty when the caller built the result by hand.
    base_hits: list[dict[str, Any]] = field(default_factory=list)
    suppressed: list[dict[str, Any]] = field(default_factory=list)
    ignored_configs: list[str] = field(default_factory=list)
    reason: str | None = None
    out_of_scope: int = 0


# --- the tool data ----------------------------------------------------------------------------------------------


def _package_bytes(name: str) -> bytes:
    try:
        return resources.files(PACKAGE).joinpath(name).read_bytes()
    except (FileNotFoundError, ModuleNotFoundError) as exc:
        raise ToolConfigError(f"The tool configuration file {name!r} is missing from {PACKAGE}.") from exc


def load_tools() -> dict[str, ToolSpec]:
    """The validated tools of ``tools.json``, in file order, keyed by name.

    Fails closed: a missing field, an unknown ``applies_to``, a non-positive timeout, a duplicate name, a ``serves``
    entry the catalog does not have, or one of ADR 0017 §2's optional fields with the wrong type raises
    :class:`ToolConfigError` instead of silently shrinking the audit. An empty ``serves`` is allowed: the readiness
    probe serves no check and never runs as an audit tool.
    """
    try:
        raw = json.loads(_package_bytes(TOOLS_FILE).decode("utf-8"))
    except ValueError as exc:
        raise ToolConfigError(f"{TOOLS_FILE} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("tools"), list):
        raise ToolConfigError(f"{TOOLS_FILE} must be an object with a 'tools' array.")
    tools: dict[str, ToolSpec] = {}
    for index, entry in enumerate(raw["tools"]):
        where = f"tools[{index}]"
        if not isinstance(entry, dict):
            raise ToolConfigError(f"{where} must be a JSON object.")
        for name in ("name", "version", "image", "binary", "serves", "applies_to", "timeout_seconds",
                     "ok_exit_codes"):
            if name not in entry:
                raise ToolConfigError(f"{where} is missing the field {name!r}.")
        name = str(entry["name"] or "").strip()
        if not name:
            raise ToolConfigError(f"{where} has an empty name.")
        if name in tools:
            raise ToolConfigError(f"{TOOLS_FILE} has two tools named {name!r}.")
        applies_to = str(entry["applies_to"] or "").strip()
        if applies_to not in APPLIES_TO:
            raise ToolConfigError(
                f"Tool {name} has the unknown applies_to {applies_to!r}; known: {list(APPLIES_TO)}."
            )
        timeout = entry["timeout_seconds"]
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            raise ToolConfigError(f"Tool {name} must give timeout_seconds as a positive integer, not {timeout!r}.")
        ok_exit_codes = entry["ok_exit_codes"]
        if (
            not isinstance(ok_exit_codes, list)
            or not ok_exit_codes
            or not all(isinstance(code, int) and not isinstance(code, bool) for code in ok_exit_codes)
        ):
            raise ToolConfigError(
                f"Tool {name} must give ok_exit_codes as a non-empty array of integers, not {ok_exit_codes!r}."
            )
        serves = entry["serves"]
        if not isinstance(serves, list):
            raise ToolConfigError(f"Tool {name} must give serves as an array of check ids, not {serves!r}.")
        served: list[str] = []
        for check_id in serves:
            check_id = str(check_id or "").strip()
            if not check_id:
                raise ToolConfigError(f"Tool {name} has an empty entry in serves.")
            if check_id in served:
                raise ToolConfigError(f"Tool {name} lists the check {check_id!r} twice in serves.")
            try:
                check_by_id(check_id)
            except CatalogError as exc:
                raise ToolConfigError(f"Tool {name} serves the unknown check {check_id!r}: {exc}") from None
            served.append(check_id)
        tools[name] = ToolSpec(
            name=name,
            version=str(entry["version"] or "").strip(),
            image=str(entry["image"] or "").strip(),
            binary=str(entry["binary"] or "").strip(),
            serves=tuple(served),
            applies_to=applies_to,
            timeout_seconds=timeout,
            ok_exit_codes=tuple(ok_exit_codes),
            optional=_optional_flag(entry, "optional", name),
            container_only=_optional_flag(entry, "container_only", name),
            approx_size_mb=_approx_size(entry, name),
            source_url=_source_url(entry, name),
            assets=_assets(entry, name),
        )
    return tools


def _optional_flag(entry: Mapping[str, Any], field_name: str, tool: str) -> bool:
    """One of ADR 0017 §2's boolean fields: absent is ``False``, and anything but a JSON boolean is refused."""
    if field_name not in entry:
        return False
    value = entry[field_name]
    if not isinstance(value, bool):
        raise ToolConfigError(f"Tool {tool} must give {field_name} as true or false, not {value!r}.")
    return value


def _approx_size(entry: Mapping[str, Any], tool: str) -> int | None:
    """``approx_size_mb``: a positive whole number of MB, or absent."""
    if "approx_size_mb" not in entry:
        return None
    value = entry["approx_size_mb"]
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ToolConfigError(
            f"Tool {tool} must give approx_size_mb as a positive integer, not {value!r}."
        )
    return int(value)


def _source_url(entry: Mapping[str, Any], tool: str) -> str:
    """``source_url``: where the pin was read from, an ``https://`` address, or absent."""
    if "source_url" not in entry:
        return ""
    value = entry["source_url"]
    if not isinstance(value, str) or not value.strip():
        raise ToolConfigError(f"Tool {tool} must give source_url as a non-empty string, not {value!r}.")
    text = value.strip()
    if not text.startswith("https://") or any(char.isspace() for char in text):
        raise ToolConfigError(f"Tool {tool} must give source_url as an https:// address, not {value!r}.")
    return text


def _assets(entry: Mapping[str, Any], tool: str) -> tuple[ToolAsset, ...]:
    """``assets``: the pinned files a tool needs, each validated fail-closed (ADR 0017 §2).

    Every asset gives ``name``, ``version``, ``url`` and ``sha256``. ``kind`` is ``file`` (the default) or ``wheel``:
    a ``file`` names the tarball member it holds (``member``, a relative path with no ``..``) and that member's
    ``member_sha256``; a ``wheel`` names the ``platform`` it is built for and has neither. A field the kind does not
    use, a missing one it needs, an unknown kind or platform, or a digest that is not 64 hex digits refuses the whole
    ``tools.json`` instead of silently shrinking what the program can run.
    """
    if "assets" not in entry:
        return ()
    value = entry["assets"]
    if not isinstance(value, list):
        raise ToolConfigError(f"Tool {tool} must give assets as an array, not {value!r}.")
    out: list[ToolAsset] = []
    for index, item in enumerate(value):
        where = f"Tool {tool} assets[{index}]"
        if not isinstance(item, dict):
            raise ToolConfigError(f"{where} must be a JSON object.")
        fields: dict[str, str] = {}
        for field_name in ("name", "version", "url", "sha256"):
            raw = item.get(field_name)
            if not isinstance(raw, str) or not raw.strip():
                raise ToolConfigError(f"{where} must give {field_name} as a non-empty string, not {raw!r}.")
            fields[field_name] = raw.strip()
        if not _SHA256_RE.fullmatch(fields["sha256"]):
            raise ToolConfigError(f"{where} must give sha256 as 64 hex digits, not {fields['sha256']!r}.")
        if not fields["url"].startswith("https://") or any(char.isspace() for char in fields["url"]):
            raise ToolConfigError(f"{where} must give url as an https:// address, not {fields['url']!r}.")
        kind = item.get("kind", ASSET_FILE)
        if not isinstance(kind, str) or kind not in ASSET_KINDS:
            raise ToolConfigError(f"{where} must give kind as one of {', '.join(ASSET_KINDS)}, not {kind!r}.")
        member = item.get("member", "")
        member_sha256 = item.get("member_sha256", "")
        platform = item.get("platform", "")
        if kind == ASSET_FILE:
            if not isinstance(member, str) or not member.strip():
                raise ToolConfigError(f"{where} is a file asset and must give member as a non-empty string.")
            member = member.strip()
            reason = _asset_member_reason(member)
            if reason is not None:
                raise ToolConfigError(f"{where} must give member as a relative path: {reason}.")
            if not isinstance(member_sha256, str) or not _SHA256_RE.fullmatch(member_sha256.strip()):
                raise ToolConfigError(
                    f"{where} is a file asset and must give member_sha256 as 64 hex digits, "
                    f"not {member_sha256!r}."
                )
            member_sha256 = member_sha256.strip()
            if platform:
                raise ToolConfigError(f"{where} is a file asset and must not give platform.")
        else:
            if member or member_sha256:
                raise ToolConfigError(f"{where} is a wheel and must not give member or member_sha256.")
            if not isinstance(platform, str) or platform not in ASSET_PLATFORMS:
                raise ToolConfigError(
                    f"{where} is a wheel and must give platform as one of {', '.join(ASSET_PLATFORMS)}, "
                    f"not {platform!r}."
                )
        size = item.get("size", 0)
        if isinstance(size, bool) or not isinstance(size, int) or size < 0 or size > MAX_PINNED_ASSET_BYTES:
            raise ToolConfigError(
                f"{where} must give size as a whole number of bytes up to {MAX_PINNED_ASSET_BYTES}, not {size!r}."
            )
        out.append(
            ToolAsset(
                name=fields["name"],
                version=fields["version"],
                url=fields["url"],
                sha256=fields["sha256"],
                kind=kind,
                member=member,
                member_sha256=member_sha256,
                platform=platform,
                size=size,
            )
        )
    return tuple(out)


def _asset_member_reason(member: str) -> str | None:
    """Why a tarball member cannot be the asset, or ``None`` when it can.

    The member is read from the tarball, never extracted to a path of its own, but it still has to be a plain
    relative path: an absolute one, a ``..`` component, a backslash or a control character is refused.
    """
    text = str(member or "")
    if not text:
        return "it is empty"
    if text.startswith("/") or text.startswith("\\"):
        return "it is absolute"
    if "\\" in text:
        return "it holds a backslash"
    if any(part in ("", ".", "..") for part in text.split("/")):
        return "it holds an empty, '.' or '..' component"
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        return "it holds a control character"
    return None


def tools_disabled() -> bool:
    """``AGI_MAESTRO_SKIP_TOOLS=1``: no tool runs at all (the test suite sets it)."""
    return os.environ.get(SKIP_TOOLS_ENV) == "1"


def config_dir() -> Path:
    """The program's tool configuration as a directory to mount at ``/cfg``.

    It holds ``gitleaks.toml``, ``actionlint.yaml``, the ruff rule list, an empty ``osv-scanner.toml``, the program's
    own ``semgrep-rules.yml`` and an empty ``no-ignore`` directory, so the repository's own ``.gitleaksignore`` has
    nothing to be read from. It is built once per process in a temporary directory: the package directory itself is
    never written to, and an empty directory cannot be shipped as package data.
    """
    global _CONFIG_DIR
    if _CONFIG_DIR is not None and _CONFIG_DIR.is_dir():
        return _CONFIG_DIR
    target = Path(tempfile.mkdtemp(prefix="agimaestro-tools-"))
    for name in (GITLEAKS_CONFIG, ACTIONLINT_CONFIG, RUFF_RULES_FILE, OSV_CONFIG, SEMGREP_RULES_FILE):
        (target / name).write_bytes(_package_bytes(name))
    (target / NO_IGNORE_DIR).mkdir()
    atexit.register(shutil.rmtree, target, True)
    _CONFIG_DIR = target
    return target


def ruff_rules() -> str:
    """The program's ruff rule selection, as ``--select`` takes it: only definite errors (ADR 0014 §2)."""
    text = _package_bytes(RUFF_RULES_FILE).decode("utf-8")
    return ",".join(part.strip() for part in text.replace("\n", ",").split(",") if part.strip())


def _config_files_for(tool: str) -> tuple[str, ...]:
    if tool == "gitleaks":
        return (GITLEAKS_CONFIG,)
    if tool == "actionlint":
        return (ACTIONLINT_CONFIG,)
    if tool == "ruff":
        return (RUFF_RULES_FILE,)
    if tool == "osv-scanner":
        return (OSV_CONFIG,)
    if tool == "semgrep":
        return (SEMGREP_RULES_FILE,)
    return ()


def config_hash(spec: ToolSpec) -> str:
    """The sha256 of the program's configuration for one tool: its file names and contents, in order."""
    digest = hashlib.sha256()
    for name in _config_files_for(spec.name):
        digest.update(name.encode("utf-8") + b"\0" + _package_bytes(name))
    return digest.hexdigest()


# --- applicability and the repository's own configuration -------------------------------------------------------


def _skip_dirs() -> tuple[str, ...]:
    from agi_maestro.verification import SNAPSHOT_SKIP_DIRS

    return tuple(SNAPSHOT_SKIP_DIRS)


def has_python_files(repo_path: Path) -> bool:
    """Whether the snapshot has a ``.py`` file, skipping the directories the snapshot never reads."""
    skip = set(_skip_dirs())
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [name for name in dirs if name not in skip]
        if any(name.endswith(".py") for name in files):
            return True
    return False


def _walk_snapshot(repo_path: Path) -> list[tuple[str, str]]:
    """Every ``(relative path, file name)`` of the snapshot, skipping the skipped directories and every symlink.

    The snapshot never reads those directories, and a symlink may point outside the repository, so neither is a file
    the tools are told about.
    """
    skip = set(_skip_dirs())
    found: list[tuple[str, str]] = []
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = sorted(name for name in dirs if name not in skip)
        for name in sorted(files):
            target = Path(root) / name
            if target.is_symlink():
                continue
            relative = os.path.relpath(target, repo_path).replace("\\", "/")
            found.append((relative, name))
    return found


def _ecosystem_of(name: str) -> str | None:
    """The OSV ecosystem a lockfile name belongs to, or ``None`` when it is not a lockfile."""
    if name in LOCKFILE_ECOSYSTEMS:
        return LOCKFILE_ECOSYSTEMS[name]
    if name.startswith(REQUIREMENTS_PREFIX) and name.endswith(REQUIREMENTS_SUFFIX):
        return "PyPI"
    return None


def lockfile_ecosystems(repo_path: Path) -> dict[str, list[str]]:
    """The ecosystems whose lockfiles are in the snapshot, each with the lockfiles that put it there.

    Only the ecosystems a lockfile names are scanned: osv-scanner's database is downloaded per ecosystem, and a
    repository with no lockfile has nothing to scan.
    """
    found: dict[str, list[str]] = {}
    for relative, name in _walk_snapshot(repo_path):
        ecosystem = _ecosystem_of(name)
        if ecosystem is None:
            continue
        found.setdefault(ecosystem, []).append(relative)
    return found


def dependency_companion_files(finding: Mapping[str, Any], *, worktree: Path | None = None) -> list[str]:
    """The declaration files a dependency finding's fix may also touch, next to its lockfile (ADR 0014 §3).

    ``osv-scanner`` files a ``SEC-DEPS`` finding against the lockfile, but the fix is an upgrade of the declaration
    the lockfile is generated from, so the diff policy allows that one companion and nothing else. ``go.mod`` is the
    declaration and ``go.sum`` its lockfile; ``packages.lock.json`` has no fixed declaration name, so every
    ``*.csproj`` of the same directory is a companion when the worktree is known. ``requirements*.txt`` is its own
    declaration, so it has no companion. A finding of another check has none.
    """
    from agi_maestro.db import normalize_rel_path

    if str(finding.get("check_id") or "").strip().upper() != "SEC-DEPS":
        return []
    target = normalize_rel_path(finding.get("file_path"))
    if not target:
        return []
    directory, _, name = target.rpartition("/")
    companions = DEPENDENCY_COMPANIONS.get(name)
    if companions is None:
        return []
    if name == CSPROJ_LOCKFILE:
        if worktree is None:
            return []
        try:
            return sorted(
                entry.relative_to(worktree).as_posix()
                for entry in (worktree / directory).glob("*.csproj")
                if entry.is_file()
            )
        except OSError:
            return []
    return [f"{directory}/{companion}" if directory else companion for companion in companions]


def has_source_files(repo_path: Path) -> bool:
    """Whether the snapshot has a file Semgrep's rules cover (Python, JavaScript or TypeScript)."""
    return any(name.lower().endswith(SEMGREP_SUFFIXES) for _relative, name in _walk_snapshot(repo_path))


def workflow_files(repo_path: Path) -> list[str]:
    """The repository's GitHub Actions workflows, relative to the repository and sorted.

    A symlink is skipped, and so is a file whose resolved path leaves the repository: ``actionlint`` reads the paths
    it is given, so a ``.github/workflows/x.yml -> /etc/passwd`` link would read outside the snapshot.
    """
    directory = repo_path / ".github" / "workflows"
    if not directory.is_dir():
        return []
    try:
        root = repo_path.resolve()
    except (OSError, ValueError):
        return []
    found: list[str] = []
    for entry in directory.iterdir():
        if entry.is_symlink() or not entry.is_file() or entry.suffix.lower() not in (".yml", ".yaml"):
            continue
        try:
            resolved = entry.resolve()
        except (OSError, ValueError):
            continue
        if root not in resolved.parents:
            continue
        found.append(f".github/workflows/{entry.name}")
    return sorted(found)


def applicability(spec: ToolSpec, repo_path: Path) -> tuple[bool, str]:
    """``(applies, why not)`` for one tool: whether the repository has files for it (ADR 0014 §4)."""
    if spec.applies_to == "always":
        return True, ""
    if spec.applies_to == "python":
        if has_python_files(repo_path):
            return True, ""
        return False, "the snapshot has no .py files"
    if spec.applies_to == "github-workflows":
        if workflow_files(repo_path):
            return True, ""
        return False, "the snapshot has no .github/workflows/*.yml or *.yaml"
    if spec.applies_to == "lockfiles":
        if lockfile_ecosystems(repo_path):
            return True, ""
        return False, "the snapshot has no lockfile"
    if spec.applies_to == "python-or-js":
        if has_source_files(repo_path):
            return True, ""
        return False, "the snapshot has no .py, .js or .ts files"
    return False, f"unknown applicability {spec.applies_to!r}"


def _has_ruff_table(path: Path) -> bool:
    try:
        return _RUFF_TABLE.search(path.read_text(encoding="utf-8", errors="replace")) is not None
    except OSError:
        return False


def ignored_repository_configs(spec: ToolSpec, repo_path: Path) -> list[str]:
    """The repository configuration files the tool would read on its own, which the program never uses.

    A directory counts too: Semgrep reads a repository's ``.semgrep/`` directory of rules, and the program passes its
    own ``--config`` instead.
    """
    found: list[str] = []
    for relative in REPOSITORY_CONFIGS.get(spec.name, ()):
        target = repo_path / relative
        if not (target.is_file() or target.is_dir()):
            continue
        if relative == "pyproject.toml" and not _has_ruff_table(target):
            continue
        found.append(relative)
    return found


# --- the command lines ------------------------------------------------------------------------------------------


def tool_arguments(spec: ToolSpec, *, source_dir: str, config_dir_path: str, repo_path: Path) -> list[str]:
    """The arguments of one tool, after its binary (or as the image's own command).

    The flags are the intended behaviour for the pinned versions. A flag a version does not have would make the tool
    exit non-zero with a message on stderr, which is recorded as an ``ERROR`` with that message redacted; the parser
    stays tolerant of the shapes the versions emit.
    """
    if spec.name == "gitleaks":
        return [
            "dir", source_dir,
            "--config", f"{config_dir_path}/{GITLEAKS_CONFIG}",
            # An empty directory: the repository's .gitleaksignore is never read.
            "--gitleaks-ignore-path", f"{config_dir_path}/{NO_IGNORE_DIR}",
            "--ignore-gitleaks-allow",
            "--report-format", "json", "--report-path", "-",
            "--no-banner", "--exit-code", "0",
        ]
    if spec.name == "ruff":
        return [
            "check", "--isolated", "--ignore-noqa", "--select", ruff_rules(),
            "--output-format", "json", "--exit-zero", source_dir,
        ]
    if spec.name == "zizmor":
        # --no-ignores: the repository's inline `zizmor: ignore` comments are not honored (ADR 0014 §4); the hits they
        # mark are counted as repository-suppressed instead (verified live against 1.33.1).
        return ["--offline", "--no-config", "--no-ignores", "--format", "json", source_dir]
    if spec.name == "actionlint":
        return [
            "-config-file", f"{config_dir_path}/{ACTIONLINT_CONFIG}",
            "-format", "{{json .}}",
            *workflow_files(repo_path),
        ]
    if spec.name == "osv-scanner":
        # --offline and --no-resolve are not optional: without them osv-scanner sends package names to
        # api.deps.dev (seen live), and the dependency list of a private repository must never leave the machine.
        # --config is the program's empty file, so the repository's osv-scanner.toml is never read.
        return [
            "scan", "source",
            "--offline", "--offline-vulnerabilities", "--no-resolve",
            "--format", "json",
            "--config", f"{config_dir_path}/{OSV_CONFIG}",
            source_dir,
        ]
    if spec.name == "semgrep":
        # --disable-nosem reports the lines the repository marked `nosemgrep` (they are counted as suppressed), and
        # --x-ignore-semgrepignore-files scans the files a repository's .semgrepignore hides. --config is the
        # program's own rules, never the repository's .semgrep.yml or .semgrep/.
        return [
            "scan",
            "--config", f"{config_dir_path}/{SEMGREP_RULES_FILE}",
            "--json",
            "--metrics=off",
            "--disable-version-check",
            "--disable-nosem",
            "--no-git-ignore",
            "--no-rewrite-rule-ids",
            "--x-ignore-semgrepignore-files",
            source_dir,
        ]
    raise ToolConfigError(f"Unknown tool {spec.name!r}: no command line is defined for it.")


# Images whose entrypoint is not the tool itself: the container command starts with the binary.
IMAGES_WITHOUT_ENTRYPOINT = frozenset({"semgrep"})


def container_command(runtime: ci_check.DockerRuntime, spec: ToolSpec, repo_path: Path, name: str) -> list[str]:
    """The ``docker run`` invocation for one tool: no network, read-only, bounded, non-root, ``-w /src``."""
    args = [
        *runtime.command, "run", "--rm", "--pull", "never", "--name", name,
        "--network", "none",
        "--memory", ci_check.CONTAINER_MEMORY,
        "--cpus", ci_check.CONTAINER_CPUS,
        "--pids-limit", ci_check.CONTAINER_PIDS_LIMIT,
        "--read-only", "--tmpfs", "/tmp",
        "-e", "HOME=/tmp",
        "-v", f"{runtime.path(repo_path)}:{CONTAINER_SOURCE_DIR}:ro",
        "-v", f"{runtime.path(config_dir())}:{CONTAINER_CONFIG_DIR}:ro",
        "-w", CONTAINER_SOURCE_DIR,
    ]
    if spec.name == "osv-scanner":
        # The program's own database, read-only: the scan never reaches the network.
        args += [
            "-e", f"{OSV_DB_ENV}={CONTAINER_OSV_DB_DIR}",
            "-v", f"{runtime.path(osv_db_dir())}:{CONTAINER_OSV_DB_DIR}:ro",
        ]
    user = TOOL_CONTAINER_USERS.get(spec.name, ci_check.CONTAINER_USER)
    if user:
        args += ["--user", user]
    # An image without an entrypoint for the tool (semgrep/semgrep: verified live) is given the binary name first.
    entrypoint = [spec.binary] if spec.name in IMAGES_WITHOUT_ENTRYPOINT else []
    return [
        *args, spec.image, *entrypoint,
        *tool_arguments(spec, source_dir=CONTAINER_SOURCE_DIR, config_dir_path=CONTAINER_CONFIG_DIR,
                        repo_path=repo_path),
    ]


def tool_environment(spec: ToolSpec) -> dict[str, str] | None:
    """The environment a ``PATH``-mode tool needs, or ``None`` to inherit the caller's.

    osv-scanner reads its database from ``OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY``; in the container that is the
    read-only mount, and here it is the host directory the program downloaded into. Semgrep gets its version check and
    its metrics ping switched off, so neither the scan nor its ``--version`` call reaches the network.
    """
    if spec.name == "semgrep":
        return {**os.environ, **SEMGREP_ENV}
    if spec.name != "osv-scanner":
        return None
    return {**os.environ, OSV_DB_ENV: str(osv_db_dir())}


def path_command(spec: ToolSpec, binary: str, repo_path: Path) -> list[str]:
    """The tool's own binary on ``PATH``, with the repository's paths instead of the container's.

    The repository is passed as its resolved absolute path: a relative path that begins with ``-`` would be read as a
    flag by ``ruff`` or ``zizmor``, and the resolved path is what the tool reports back.
    """
    source_dir = str(repo_path.resolve())
    return [
        binary,
        *tool_arguments(spec, source_dir=source_dir, config_dir_path=str(config_dir()), repo_path=repo_path),
    ]


def _run(
    cmd: list[str], *, timeout: float, cwd: Path | None = None, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    """One tool call through ``ci_check.RUN``, the seam the tests replace; never a shell."""
    kwargs: dict[str, Any] = {"timeout": timeout}
    if cwd is not None:
        kwargs["cwd"] = str(cwd)
    if env is not None:
        kwargs["env"] = env
    return ci_check.RUN(cmd, **kwargs)


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value or "")


def binary_version(binary: str, env: dict[str, str] | None = None) -> str:
    """The tool's own ``--version`` line, redacted and shortened; empty when it does not answer.

    ``env`` is the ``PATH``-mode environment of :func:`tool_environment`: Semgrep's version check is switched off
    there too, so asking a binary for its version never contacts the network.
    """
    try:
        completed = _run([binary, "--version"], timeout=VERSION_TIMEOUT_SECONDS, env=env)
    except (OSError, subprocess.SubprocessError):
        return ""
    text = (_text(completed.stdout) or _text(completed.stderr)).strip()
    first = text.splitlines()[0].strip() if text else ""
    return redact_report_text(first)[:MAX_VERSION_CHARS]


# --- the OSV database -------------------------------------------------------------------------------------------


def osv_db_dir() -> Path:
    """The program's OSV database directory: ``<app_home>/cache/osv``, mounted read-only at ``/osvdb``."""
    return paths.cache_dir(paths.app_home()) / OSV_DB_DIR_NAME


def osv_database_path(ecosystem: str) -> Path:
    """Where osv-scanner 2.7.1 reads one ecosystem's database: ``<dir>/osv-scalibr/<Ecosystem>/all.zip``.

    The ecosystem is part of a path, so it is checked against the lockfile map's values first: anything else raises
    ``ValueError`` instead of escaping the cache directory.
    """
    return osv_db_dir() / OSV_SCALIBR_DIR / _checked_ecosystem(ecosystem) / OSV_DB_FILENAME


def osv_database_lock_path(ecosystem: str) -> Path:
    """The lock file that serializes refreshes of one ecosystem's database: next to the zip it guards."""
    return osv_database_path(ecosystem).with_name(OSV_DB_LOCK_FILENAME)


def _checked_ecosystem(ecosystem: str) -> str:
    """The ecosystem, when it is one the program downloads a database for; ``ValueError`` otherwise."""
    name = str(ecosystem or "").strip()
    if name not in OSV_ECOSYSTEMS:
        raise ValueError(f"unknown OSV ecosystem {ecosystem!r}; known: {sorted(OSV_ECOSYSTEMS)}")
    return name


def _database_age_seconds(path: Path) -> float | None:
    """How old a database file is, or ``None`` when it is not there."""
    try:
        return max(0.0, time.time() - path.stat().st_mtime)
    except OSError:
        return None


def is_valid_database(path: Path) -> bool:
    """Whether a file is a database: a zip that opens and has at least one entry.

    An empty zip (``PK\\x05\\x06`` and 18 zero bytes) opens without raising and lists nothing, and a truncated one
    raises; neither is a database, and using one would make osv-scanner report no vulnerabilities at all.
    """
    try:
        with zipfile.ZipFile(path) as archive:
            return bool(archive.namelist())
    except (OSError, EOFError, ValueError, zipfile.BadZipFile):
        return False


def _database_is_fresh(path: Path) -> bool:
    """Whether a cached database can be used as it is: a valid zip younger than a day."""
    age = _database_age_seconds(path)
    return age is not None and age < OSV_DB_MAX_AGE_SECONDS and is_valid_database(path)


def database_date(path: Path) -> str:
    """The day a database file was written, as ``YYYY-MM-DD`` (UTC); ``unknown`` when it cannot be read."""
    try:
        return time.strftime("%Y-%m-%d", time.gmtime(path.stat().st_mtime))
    except OSError:
        return "unknown"


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect that leaves HTTPS: the database is downloaded over TLS or not at all."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not str(newurl).lower().startswith("https://"):
            raise ValueError(f"the OSV database redirect must be HTTPS, not {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def database_opener() -> urllib.request.OpenerDirector:
    """The opener the download uses: HTTPS only, redirects included. Tests replace it and never download."""
    return urllib.request.build_opener(_HttpsOnlyRedirectHandler)


def fetch_osv_database(ecosystem: str, target: Path) -> None:
    """Download one ecosystem's OSV database to ``target``. The only function here that touches the network.

    HTTPS only, redirects included, a 300-second timeout and a 2 GB cap. The bytes go to a temporary file in the
    target's own directory, which must open as a zip with at least one entry and is then renamed over the old one, so
    a failed, truncated or empty download never replaces a database that works. Tests replace this function and never
    download.
    """
    ecosystem = _checked_ecosystem(ecosystem)
    url = OSV_DB_URL.format(ecosystem=ecosystem)
    if not url.lower().startswith("https://"):
        raise ValueError(f"the OSV database URL must be HTTPS, not {url!r}")
    target.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".all-", suffix=".zip", dir=str(target.parent))
    os.close(handle)
    temporary_path = Path(temporary)
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "agi-maestro"})
        written = 0
        with database_opener().open(request, timeout=OSV_DB_TIMEOUT_SECONDS) as response:
            # A redirect is followed by the handler above, and the final URL is checked again: a handler that a
            # future urllib changes must not be the only thing standing between the download and plain HTTP.
            final = str(response.geturl() or url)
            if not final.lower().startswith("https://"):
                raise ValueError(f"the OSV database URL must be HTTPS, not {final!r}")
            with temporary_path.open("wb") as out:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > OSV_DB_MAX_BYTES:
                        raise ValueError(
                            f"the OSV database for {ecosystem} is larger than {OSV_DB_MAX_BYTES} bytes"
                        )
                    out.write(chunk)
        if not is_valid_database(temporary_path):
            raise ValueError(
                f"the OSV database for {ecosystem} is not a readable zip with at least one entry"
            )
        os.replace(temporary_path, target)
    finally:
        if temporary_path.exists():
            temporary_path.unlink(missing_ok=True)


def _acquire_database_lock(ecosystem: str) -> Any | None:
    """The ecosystem's refresh lock, held, or ``None`` when it could not be taken within the timeout.

    The lock is the code base's own OS byte-range mutex (``audit_launcher._LaunchMutex``), so a second audit waits for
    the first one's download instead of racing it. A file system that cannot lock at all, or a platform whose lock
    module is not importable, is not a reason to skip the refresh: that case also returns ``None`` and the caller
    proceeds without the lock.
    """
    from agi_maestro.audit_launcher import _LaunchMutex
    from agi_maestro.osplatform import LockUnsupported

    path = osv_database_lock_path(ecosystem)
    deadline = time.monotonic() + OSV_DB_LOCK_TIMEOUT_SECONDS
    while True:
        mutex = _LaunchMutex(path)
        try:
            if mutex.__enter__():
                return mutex
        except (LockUnsupported, ImportError):
            if mutex.fh is not None:
                mutex.fh.close()
                mutex.fh = None
            return None
        if time.monotonic() >= deadline:
            return None
        time.sleep(OSV_DB_LOCK_POLL_SECONDS)


def _release_database_lock(mutex: Any | None) -> None:
    """Release a lock :func:`_acquire_database_lock` returned; nothing to do when it was not taken."""
    if mutex is not None:
        mutex.__exit__(None, None, None)


def ensure_osv_database(ecosystem: str) -> tuple[Path | None, str | None]:
    """The ecosystem's database, refreshed when it is missing, invalid or older than a day.

    Returns ``(path, failure)``: ``path`` is ``None`` when there is no usable database at all, and ``failure`` is why
    the refresh did not happen. One refresh runs at a time per ecosystem, and the age and the validity are checked
    again under the lock, so a second audit uses the zip the first one just wrote. A refresh that fails while a valid
    older zip exists keeps that zip, so the scan still runs offline against data the record dates; a corrupt cached
    zip counts as missing, so it is never used and never reported as a database.
    """
    target = osv_database_path(ecosystem)
    if _database_is_fresh(target):
        return target, None
    lock = _acquire_database_lock(ecosystem)
    try:
        # Another audit may have refreshed the database while this one waited for the lock.
        if _database_is_fresh(target):
            return target, None
        try:
            fetch_osv_database(ecosystem, target)
        except Exception as exc:  # noqa: BLE001 - any failure is a note on the record, never a failed audit
            reason = redact_report_text(f"{type(exc).__name__}: {exc}")[:MAX_REASON_CHARS]
            # A failed os.replace can mean another process wrote the zip first: use it when it is valid.
            if is_valid_database(target):
                return target, reason
            return None, reason
        return target, None
    finally:
        _release_database_lock(lock)


def osv_databases(ecosystems: list[str]) -> tuple[list[Path], str, str | None]:
    """``(paths, note, missing)`` for the ecosystems the snapshot's lockfiles name.

    ``note`` is what the tool record says: each ecosystem and its database date, and, when a refresh failed, why the
    older database is being used. ``missing`` is the reason the tool cannot run at all, when one ecosystem has no
    database.
    """
    found: list[Path] = []
    notes: list[str] = []
    for ecosystem in ecosystems:
        path, failure = ensure_osv_database(ecosystem)
        if path is None:
            return [], "", f"no OSV database for {ecosystem}: {failure}"
        found.append(path)
        note = f"{ecosystem} from {database_date(path)}"
        if failure:
            note = f"{note}; refresh failed: {failure}"
        notes.append(note)
    return found, "OSV databases: " + ", ".join(notes), None


# --- parsing ----------------------------------------------------------------------------------------------------


def _first(entry: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in entry and entry[key] not in (None, ""):
            return entry[key]
    return None


def _as_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _repo_bases(repo_path: Path) -> tuple[str, ...]:
    """The repository path as a tool may print it: as given, and resolved (``path_command`` passes the resolved one)."""
    bases = [str(repo_path).replace("\\", "/").rstrip("/")]
    try:
        resolved = str(repo_path.resolve()).replace("\\", "/").rstrip("/")
    except (OSError, ValueError):
        resolved = ""
    if resolved and resolved not in bases:
        bases.append(resolved)
    return tuple(bases)


def _relative_path(raw: Any, repo_path: Path) -> str:
    """A tool's path as a repository-relative path: the container's ``/src`` and the host's root are stripped."""
    text = str(raw or "").strip().replace("\\", "/")
    if not text:
        return ""
    if text.startswith(CONTAINER_SOURCE_DIR + "/"):
        text = text[len(CONTAINER_SOURCE_DIR) + 1:]
    for base in _repo_bases(repo_path):
        if base and text.lower().startswith(base.lower() + "/"):
            text = text[len(base) + 1:]
            break
    while text.startswith("./"):
        text = text[2:]
    return text


def mask_secret(secret: str) -> str:
    """A secret's first two and last two characters around ``…``; nothing at all for a very short one."""
    text = str(secret or "")
    if len(text) < 5:
        return "…"
    return f"{text[:2]}…{text[-2:]}"


def secret_fingerprint(project_key: str, secret: str) -> str:
    """``sha256(project_key + ":" + secret)``: the secret's identity without the secret."""
    return hashlib.sha256(f"{project_key}:{secret}".encode("utf-8")).hexdigest()


def _parse_gitleaks(text: str, repo_path: Path, project_key: str) -> list[dict[str, Any]]:
    """gitleaks' JSON report as normalized hits. ``Secret``, ``Match`` and ``Line`` are dropped here."""
    data = json.loads(text) if text.strip() else []
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError("gitleaks did not report a JSON array")
    hits: list[dict[str, Any]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        rule = str(_first(entry, "RuleID", "ruleId", "rule") or "unknown")
        secret = str(_first(entry, "Secret", "secret") or "")
        start = _as_int(_first(entry, "StartLine", "startLine"))
        end = _as_int(_first(entry, "EndLine", "endLine")) or start
        hits.append({
            "rule": rule,
            "file": _relative_path(_first(entry, "File", "file"), repo_path),
            "line_start": start,
            "line_end": end,
            "severity": TOOL_SEVERITIES["gitleaks"],
            "message": redact_report_text(str(_first(entry, "Description", "description") or ""))[:200],
            "masked": mask_secret(secret),
            "secret_fingerprint": secret_fingerprint(project_key, secret),
        })
    return hits


def _parse_ruff(text: str, repo_path: Path) -> list[dict[str, Any]]:
    """ruff's ``--output-format json`` as normalized hits."""
    data = json.loads(text) if text.strip() else []
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError("ruff did not report a JSON array")
    hits: list[dict[str, Any]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        location = entry.get("location") if isinstance(entry.get("location"), dict) else {}
        end_location = entry.get("end_location") if isinstance(entry.get("end_location"), dict) else {}
        start = _as_int(location.get("row"))
        hits.append({
            "rule": str(_first(entry, "code", "rule") or "unknown"),
            "file": _relative_path(_first(entry, "filename", "file"), repo_path),
            "line_start": start,
            "line_end": _as_int(end_location.get("row")) or start,
            "severity": TOOL_SEVERITIES["ruff"],
            "message": redact_report_text(str(_first(entry, "message") or ""))[:300],
        })
    return hits


def _zizmor_severity(entry: dict[str, Any]) -> str:
    raw = _first(entry, "severity", "level")
    if raw is None:
        determinations = entry.get("determinations")
        if isinstance(determinations, dict):
            raw = determinations.get("confidence")
    return ZIZMOR_SEVERITIES.get(str(raw or "").strip().lower(), DEFAULT_ZIZMOR_SEVERITY)


def _zizmor_location(location: Any, repo_path: Path) -> tuple[str, int | None]:
    """``(path, line)`` of one zizmor location, tolerant of the shapes its JSON has used."""
    if not isinstance(location, dict):
        return "", None
    symbolic = location.get("symbolic") if isinstance(location.get("symbolic"), dict) else {}
    key = symbolic.get("key") if isinstance(symbolic.get("key"), dict) else {}
    local = key.get("Local")
    if isinstance(local, str):
        local = {"given_path": local}
    elif not isinstance(local, dict):
        local = {}
    concrete = location.get("concrete") if isinstance(location.get("concrete"), dict) else {}
    concrete_location = concrete.get("location") if isinstance(concrete.get("location"), dict) else {}
    start_point = concrete_location.get("start_point") if isinstance(concrete_location.get("start_point"), dict) else {}
    # zizmor 1.33 (verified live): the path is `symbolic.key.Local.verbatim_path` and `start_point.row` is 0-based.
    path = _first(local, "verbatim_path", "given_path", "path") or _first(concrete_location, "path", "file") or _first(
        location, "path", "file"
    )
    row = _as_int(start_point.get("row"))
    if row is not None:
        line: int | None = row + 1
    else:
        line = _as_int(_first(concrete_location, "start_line", "line")) or _as_int(
            _first(location, "line", "start_line")
        )
    return _relative_path(path, repo_path), line


def _zizmor_primary_location(locations: list[Any]) -> Any:
    """The location zizmor marks ``Primary`` (one finding is one hit), else the first one."""
    for location in locations:
        symbolic = location.get("symbolic") if isinstance(location, dict) else None
        if isinstance(symbolic, dict) and str(symbolic.get("kind") or "") == "Primary":
            return location
    return locations[0]


def _parse_zizmor(text: str, repo_path: Path) -> list[dict[str, Any]]:
    """zizmor's ``--format json`` as normalized hits, one per finding at its primary location."""
    data = json.loads(text) if text.strip() else []
    if data is None:
        return []
    if isinstance(data, dict):
        data = data.get("findings") or data.get("results") or []
    if not isinstance(data, list):
        raise ValueError("zizmor did not report a JSON array")
    hits: list[dict[str, Any]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        rule = str(_first(entry, "ident", "rule", "id") or "unknown")
        severity = _zizmor_severity(entry)
        message = redact_report_text(str(_first(entry, "desc", "description", "message") or ""))[:300]
        locations = entry.get("locations") if isinstance(entry.get("locations"), list) else []
        if not locations:
            hits.append({"rule": rule, "file": "", "line_start": None, "line_end": None,
                         "severity": severity, "message": message})
            continue
        path, line = _zizmor_location(_zizmor_primary_location(locations), repo_path)
        hits.append({"rule": rule, "file": path, "line_start": line, "line_end": line,
                     "severity": severity, "message": message})
    return hits


def _parse_actionlint(text: str, repo_path: Path) -> list[dict[str, Any]]:
    """actionlint's ``-format '{{json .}}'`` as normalized hits: one JSON object per line.

    Strict: a line that is not JSON, or a JSON value that is not an object, raises ``ValueError``. actionlint prints
    its own failures (a bad flag, a runtime error) to stdout, and reading those as "no issues" would record ``RAN``
    with no hits and let the run resolve findings that are still there.
    """
    stripped = text.strip()
    if not stripped:
        return []
    entries: list[Any] = []
    try:
        parsed = json.loads(stripped)
    except ValueError:
        parsed = None
    if isinstance(parsed, list):
        entries = parsed
    elif isinstance(parsed, dict):
        entries = [parsed]
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            entries.append(json.loads(line))
    hits: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("actionlint reported a JSON value that is not an object")
        line = _as_int(_first(entry, "line", "Line"))
        hits.append({
            "rule": str(_first(entry, "kind", "Kind") or "actionlint"),
            "file": _relative_path(_first(entry, "filepath", "file", "Filepath"), repo_path),
            "line_start": line,
            "line_end": line,
            "severity": TOOL_SEVERITIES["actionlint"],
            "message": redact_report_text(str(_first(entry, "message", "Message") or ""))[:300],
        })
    return hits


def _osv_severity(raw: Any) -> str:
    """A CVSS score as a severity: 9.0 and above CRITICAL, 7.0 HIGH, 4.0 MEDIUM, above 0 LOW, else MEDIUM."""
    try:
        score = float(str(raw).strip())
    except (TypeError, ValueError):
        return "MEDIUM"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "MEDIUM"


def _package_pattern(package: str) -> re.Pattern[str] | None:
    """The pattern that finds a package name in a lockfile: a whole token, separators equal, regex characters escaped.

    PEP 503 treats ``-``, ``_`` and ``.`` as the same character in a PyPI name, so ``typing_extensions`` in a
    requirements file names OSV's ``typing-extensions``. Every ecosystem's name is matched the same way, which only
    makes the match tolerant of the separator a lockfile chose; the token boundaries keep ``flask`` from matching
    ``flask-sqlalchemy``.
    """
    parts = [re.escape(part) for part in re.split(r"[-_.]+", str(package or "")) if part]
    if not parts:
        return None
    body = r"[-_.]+".join(parts)
    return re.compile(rf"(?<![A-Za-z0-9_.-]){body}(?![A-Za-z0-9_.-])", re.IGNORECASE)


def _package_line(repo_path: Path, relative: str, package: str, cache: dict[str, list[str]]) -> int | None:
    """The first line of the lockfile that names the package as a whole token, case-insensitively; else ``None``.

    A package name may hold ``-``, ``_`` and ``.``, and those are the same character in a PyPI name (PEP 503), so
    ``typing-extensions`` is named by ``typing_extensions==4.0.0``. The name is escaped before it becomes a pattern:
    a package name is data, never a regular expression.
    """
    if not relative or not package:
        return None
    pattern = _package_pattern(package)
    if pattern is None:
        return None
    for number, line in enumerate(_source_lines(repo_path, relative, cache), start=1):
        if pattern.search(line):
            return number
    return None


def _parse_osv(text: str, repo_path: Path) -> list[dict[str, Any]]:
    """osv-scanner's ``--format json`` as normalized hits: one hit per vulnerability group.

    A group is one vulnerability with its ids and aliases, so a package with three groups is three hits. The line is
    the first line of the lockfile that names the package, and the fingerprint (see :func:`hit_fingerprint`) leaves
    the version out, so an upgrade that keeps the vulnerability keeps the finding.

    An empty stdout is no hits: osv-scanner exits ``128`` with nothing on stdout when the snapshot has no package to
    scan (a comment-only ``requirements.txt``, a stdlib-only ``go.mod``), which is a result, not a failure.
    """
    data = json.loads(text) if text.strip() else {}
    if data is None:
        return []
    if not isinstance(data, dict):
        raise ValueError("osv-scanner did not report a JSON object")
    results = data.get("results")
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ValueError("osv-scanner did not report a 'results' array")
    cache: dict[str, list[str]] = {}
    hits: list[dict[str, Any]] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        source = result.get("source") if isinstance(result.get("source"), dict) else {}
        path = _relative_path(source.get("path"), repo_path)
        packages = result.get("packages") if isinstance(result.get("packages"), list) else []
        for entry in packages:
            if not isinstance(entry, dict):
                continue
            package = entry.get("package") if isinstance(entry.get("package"), dict) else {}
            name = str(package.get("name") or "").strip()
            version = str(package.get("version") or "").strip()
            groups = entry.get("groups") if isinstance(entry.get("groups"), list) else []
            for group in groups:
                if not isinstance(group, dict):
                    continue
                ids = [str(one).strip() for one in group.get("ids") or [] if str(one).strip()]
                if not ids:
                    continue
                aliases = [str(one).strip() for one in group.get("aliases") or [] if str(one).strip()]
                line = _package_line(repo_path, path, name, cache)
                hits.append({
                    "rule": ids[0],
                    "file": path,
                    "line_start": line,
                    "line_end": line,
                    "severity": _osv_severity(group.get("max_severity")),
                    "message": (
                        f"{name} {version}: {', '.join(ids)}; aliases {', '.join(aliases) or 'none'}"
                    )[:300],
                    "package": name,
                    "version": version,
                    "ecosystem": str(package.get("ecosystem") or ""),
                    "ids": ids,
                    "aliases": aliases,
                })
    return hits


def _semgrep_severity(raw: Any) -> str:
    """Semgrep's ERROR, WARNING and INFO as HIGH, MEDIUM and LOW; anything else is MEDIUM."""
    return SEMGREP_SEVERITIES.get(str(raw or "").strip().upper(), DEFAULT_SEMGREP_SEVERITY)


def _parse_semgrep(text: str, repo_path: Path, warnings: list[str] | None = None) -> list[dict[str, Any]]:
    """Semgrep's ``--json`` as normalized hits, each attributed to the check its rule's metadata names.

    ``errors[]`` entries are warnings on the tool record, never a failure: Semgrep reports a file it could not parse
    there, and the rest of the scan is still a result.
    """
    data = json.loads(text) if text.strip() else {}
    if data is None:
        return []
    if not isinstance(data, dict):
        raise ValueError("Semgrep did not report a JSON object")
    results = data.get("results")
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ValueError("Semgrep did not report a 'results' array")
    if warnings is not None:
        errors = data.get("errors")
        if isinstance(errors, list):
            for error in errors:
                if isinstance(error, dict):
                    message = str(_first(error, "message", "type") or "").strip()
                else:
                    message = str(error or "").strip()
                if message:
                    warnings.append(redact_report_text(message)[:MAX_REASON_CHARS])
    hits: list[dict[str, Any]] = []
    for entry in results:
        if not isinstance(entry, dict):
            continue
        extra = entry.get("extra") if isinstance(entry.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        start = entry.get("start") if isinstance(entry.get("start"), dict) else {}
        end = entry.get("end") if isinstance(entry.get("end"), dict) else {}
        line = _as_int(start.get("line"))
        hits.append({
            "rule": str(entry.get("check_id") or "unknown"),
            "file": _relative_path(entry.get("path"), repo_path),
            "line_start": line,
            "line_end": _as_int(end.get("line")) or line,
            "severity": _semgrep_severity(extra.get("severity")),
            "message": redact_report_text(str(extra.get("message") or ""))[:300],
            "check_id": str(metadata.get("agimaestro_check") or "").strip(),
        })
    return hits


def parse_output(
    tool: str, text: str, repo_path: Path, project_key: str, warnings: list[str] | None = None
) -> list[dict[str, Any]]:
    """One tool's stdout as normalized hits. Raises ``ValueError`` when the output is not what the tool emits.

    ``warnings`` collects the entries a tool reports as a warning rather than a failure (Semgrep's ``errors[]``).
    """
    if tool == "gitleaks":
        return _parse_gitleaks(text, repo_path, project_key)
    if tool == "ruff":
        return _parse_ruff(text, repo_path)
    if tool == "zizmor":
        return _parse_zizmor(text, repo_path)
    if tool == "actionlint":
        return _parse_actionlint(text, repo_path)
    if tool == "osv-scanner":
        return _parse_osv(text, repo_path)
    if tool == "semgrep":
        return _parse_semgrep(text, repo_path, warnings)
    raise ToolConfigError(f"Unknown tool {tool!r}: no parser is defined for it.")


# --- the source line: the suppression marker and the fingerprint ------------------------------------------------


def _source_lines(repo_path: Path, relative: str, cache: dict[str, list[str]]) -> list[str]:
    """The lines of one repository file, read once per tool run; a path outside the repository is never read."""
    if relative in cache:
        return cache[relative]
    lines: list[str] = []
    try:
        root = repo_path.resolve()
        target = (repo_path / relative).resolve()
        if target.is_file() and root in target.parents and target.stat().st_size <= 4 * 1024 * 1024:
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, ValueError):
        lines = []
    cache[relative] = lines
    return lines


def _line_text(repo_path: Path, relative: str, line: int | None, cache: dict[str, list[str]]) -> str:
    if not relative or not line or line < 1:
        return ""
    lines = _source_lines(repo_path, relative, cache)
    return lines[line - 1] if line <= len(lines) else ""


def line_fingerprint(project_key: str, normalized_line: str) -> str:
    """``sha256(project_key + ":" + normalized line)``: the line's identity without the line."""
    return hashlib.sha256(f"{project_key}:{normalized_line}".encode("utf-8")).hexdigest()


def suppressed_by_marker(tool: str, text: str) -> bool:
    """Whether a source line carries the tool's inline suppression marker (ADR 0014 §4).

    Semgrep's short marker is a whole word: ``nosem`` inside ``nosemgrep`` is the long marker, and ``nosem`` inside an
    identifier is not a marker at all.
    """
    if not text:
        return False
    if any(marker in text for marker in SUPPRESSION_MARKERS.get(tool, ())):
        return True
    return tool == "semgrep" and NOSEM_MARKER.search(text) is not None


def _enrich(hits: list[dict[str, Any]], tool: str, repo_path: Path, project_key: str) -> None:
    """Add the line hash (for the fingerprint) and the repository-suppressed flag to every hit.

    The source line is read in memory only. gitleaks' line holds the secret, and every tool's line is source text
    that must never be persisted, so only ``sha256(project_key + ":" + normalized line)`` is kept, as ``line_hash``.
    """
    cache: dict[str, list[str]] = {}
    for hit in hits:
        text = _line_text(repo_path, str(hit.get("file") or ""), hit.get("line_start"), cache)
        hit["suppressed"] = suppressed_by_marker(tool, text)
        if tool != "gitleaks":
            normalized = " ".join(text.split())
            hit["line_hash"] = line_fingerprint(project_key, normalized) if normalized else ""


def hit_fingerprint(project_key: str, tool: str, hit: dict[str, Any]) -> str:
    """The finding fingerprint of one hit: the secret's fingerprint, the source line's hash, or the package's id.

    Line numbers are left out, so a moved line keeps its finding (ADR 0014 §4). osv-scanner's fingerprint is
    ``sha256(project_key:osv-scanner:<first id>:<package>:<file>)``: the version is left out too, so an upgrade that
    keeps the vulnerability keeps the finding.
    """
    if tool == "osv-scanner":
        seed = (
            f"{project_key}:osv-scanner:{hit.get('rule') or ''}:"
            f"{hit.get('package') or ''}:{hit.get('file') or ''}"
        )
        return hashlib.sha256(seed.encode("utf-8")).hexdigest()
    tail = hit.get("secret_fingerprint") if tool == "gitleaks" else hit.get("line_hash")
    seed = f"{project_key}:{tool}:{hit.get('rule') or ''}:{hit.get('file') or ''}:{tail or ''}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


# --- running one tool -------------------------------------------------------------------------------------------


def _exit_code_failure(
    spec: ToolSpec, completed: subprocess.CompletedProcess, *, container: bool
) -> str | None:
    """Why the tool's exit code is a failure, or ``None`` when it is one the tool uses to report its result.

    A signal death and the ``docker`` CLI's own failures are always a failure: they say nothing about the tool's
    findings, so a run that recorded them as ``RAN`` would resolve findings that are still there.
    """
    code = completed.returncode
    if code is None:
        return None
    if code < 0:
        return f"exit code {code} (killed by signal {-code})"
    if container and code in CONTAINER_FAILURE_EXIT_CODES:
        return f"exit code {code} from the container runtime"
    if code not in spec.ok_exit_codes:
        return f"exit code {code}"
    return None


def _failure_reason(prefix: str, completed: subprocess.CompletedProcess) -> str:
    """An ``ERROR`` reason: the exit code and the redacted stderr, never the tool's stdout."""
    stderr = redact_report_text(_text(completed.stderr).strip())
    return (prefix + (f": {stderr}" if stderr else ""))[:MAX_REASON_CHARS]


def _attribute_checks(
    hits: list[dict[str, Any]], served: list[str], spec: ToolSpec
) -> list[dict[str, Any]]:
    """Give every hit the check it belongs to, and drop the hits of a check this run did not ask for.

    A single-check tool's hits take that check. A multi-check tool's hits carry the check their rule names (Semgrep's
    ``metadata.agimaestro_check``); a hit that names none, or names one outside ``served``, is dropped: a finding
    cannot be filed under a check the profile did not run. The fallback is the tool's own single check, never the one
    check this run happened to ask for: a metadata-less hit of a two-check tool is unattributable, so it is dropped
    even when the profile asked for exactly one of the two.
    """
    single = spec.serves[0] if len(spec.serves) == 1 else ""
    kept: list[dict[str, Any]] = []
    for hit in hits:
        check_id = str(hit.get("check_id") or "").strip()
        if not check_id and single:
            check_id = single
        if not check_id or check_id not in served:
            continue
        hit["check_id"] = check_id
        kept.append(hit)
    return kept


def _hit_in_scope(tool: str, hit: dict[str, Any], scope: dict[str, Any]) -> bool:
    """Whether a hit cites a changed line of a diff-scope run.

    An osv-scanner hit without a line is still in scope when its lockfile is one of the changed files: the package is
    named by a file the diff touched, and the line is missing only because the lockfile is too large to read or spells
    the name in a way the line search does not find.
    """
    from agi_maestro.audit_scope import finding_in_scope
    from agi_maestro.db import normalize_rel_path

    if finding_in_scope(
        {"file_path": hit.get("file"), "line_start": hit.get("line_start"), "line_end": hit.get("line_end")},
        scope,
    ):
        return True
    if tool != "osv-scanner" or hit.get("line_start") is not None:
        return False
    path = normalize_rel_path(hit.get("file"))
    return bool(path) and path in (scope.get("files") or {})


def image_present(runtime: ci_check.DockerRuntime, image: str) -> bool | None:
    """Whether the pinned tool image is already present locally (never pulls), or None if the probe failed."""
    return ci_check.inspect_image_exists(runtime, image)


def missing_image_reason(image: str) -> str:
    """The NOT_AVAILABLE reason when a tool's pinned image is missing locally."""
    return f"the pinned image {image} is not present locally; `agimaestro tools pull` downloads it"


def tool_status(
    spec: ToolSpec, runtime: ci_check.DockerRuntime | None, *, home: Path | None = None
) -> dict[str, Any]:
    """One tool's image presence, holder container, PATH binary availability and effective run mode.

    A ``container_only`` tool (ADR 0017 §2) never falls back to ``PATH``: its binary is reported as unavailable and
    its mode is ``not available`` whenever the pinned image is not present. Each pinned asset is reported with its
    own presence, checked against its SHA-256 in the program's cache (``home``, the data directory).
    """
    home_path = Path(home) if home is not None else paths.app_home()
    present = image_present(runtime, spec.image) if runtime is not None else None
    holder = holder_state(runtime, spec) if runtime is not None else HOLDER_UNKNOWN
    # With the tools disabled nothing is looked up on PATH either: a slow PATH (a WSL one with Windows folders) would
    # only cost time for an answer that is "not available" anyway.
    disabled = tools_disabled()
    binary_path = None if spec.container_only or disabled else shutil.which(spec.binary)
    has_binary = bool(binary_path)
    reason = ""
    if disabled:
        mode = MODE_NOT_AVAILABLE
        version = ""
        reason = f"tools are disabled ({SKIP_TOOLS_ENV}=1)"
    elif runtime is not None and present is True:
        mode = MODE_CONTAINER
        version = spec.version
    elif has_binary and binary_path is not None:
        mode = MODE_PATH
        version = binary_version(binary_path, tool_environment(spec))
    else:
        mode = MODE_NOT_AVAILABLE
        version = ""
        if spec.container_only:
            reason = f"{spec.name} runs only in its pinned image, which is not present locally"
        else:
            # The same reasons ``run_tool`` records, so the GUI's Detail says why a tool cannot run and what to do.
            reason = (
                missing_image_reason(spec.image)
                if runtime is not None
                else f"no container runtime and {spec.binary} is not on PATH"
            )
    return {
        "name": spec.name,
        "version": version,
        "pinned_version": spec.version,
        "image": spec.image,
        "image_present": present,
        "holder": holder,
        "holder_name": holder_name(spec.name),
        "binary": spec.binary,
        "path_available": has_binary,
        "mode": mode,
        "reason": reason,
        "optional": spec.optional,
        "container_only": spec.container_only,
        "approx_size_mb": spec.approx_size_mb,
        "source_url": spec.source_url,
        "assets": [_asset_status(asset, home_path) for asset in spec.assets],
    }


def _asset_status(asset: ToolAsset, home: Path) -> dict[str, Any]:
    """One pinned asset as the read surfaces report it: its pin, and whether the cache still matches it."""
    reason = verify_asset(home, asset)
    return {
        "name": asset.name,
        "version": asset.version,
        "url": asset.url,
        "sha256": asset.sha256,
        "kind": asset.kind,
        "member": asset.member,
        "member_sha256": asset.member_sha256,
        "platform": asset.platform,
        "present": reason is None,
        "reason": reason or "",
    }


# How many tools `tools_status` asks about at the same time.
TOOL_STATUS_WORKERS = 4


def tools_status(home: Path | None = None) -> dict[str, Any]:
    """The container runtime and every tool's status from ``tools.json``.

    It downloads nothing and never pulls or runs an image. A tool whose pinned image is not present locally and that
    is not ``container_only`` is reported from its ``PATH`` binary, whose own ``--version`` is run to report the
    version it answers; semgrep's environment switches its version check and metrics ping off, so that call never
    reaches the network. The tools are asked side by side: each one is a few short read-only commands, and one after the
    other they kept the answer waiting for the sum of them all.
    """
    runtime = ci_check.docker_runtime()
    specs = list(load_tools().values())
    with ThreadPoolExecutor(max_workers=TOOL_STATUS_WORKERS) as pool:
        statuses = list(pool.map(lambda spec: tool_status(spec, runtime, home=home), specs))
    return {
        "runtime": {
            "available": runtime is not None,
            "command": list(runtime.command) if runtime is not None else [],
            "server_version": runtime.server_version if runtime is not None else "",
            "translate_paths": runtime.translate_paths if runtime is not None else False,
        },
        "tools": statuses,
    }


def pull_image(runtime: ci_check.DockerRuntime, image: str) -> str | None:
    """Pull one pinned tool image by its digest reference; returns None on success, else a short redacted reason."""
    if "@sha256:" not in image:
        return f"refusing to pull {image!r}: expected an @sha256: digest reference"
    try:
        completed = _run([*runtime.command, "pull", image], timeout=DOCKER_PULL_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError) as exc:
        return redact_report_text(f"{type(exc).__name__}: {exc}")[:MAX_REASON_CHARS]
    if completed.returncode == 0:
        return None
    tail = " / ".join((_text(completed.stderr) or _text(completed.stdout)).strip().splitlines()[-3:])
    reason = f"docker pull exited {completed.returncode}" + (f": {tail}" if tail else "")
    return redact_report_text(reason)[:MAX_REASON_CHARS]


# --- the pinned assets (ADR 0017 §2) ----------------------------------------------------------------------------------

def asset_dir(home: Path, asset: ToolAsset) -> Path:
    """``<home>/cache/assets/<name>-<version>``: the directory one pinned asset lives in."""
    return paths.assets_dir(Path(home)) / f"{asset.name}-{asset.version}"


def asset_file_name(asset: ToolAsset) -> str:
    """The file name an asset is stored under: the member's basename, or the wheel's own file name."""
    if asset.kind == ASSET_FILE:
        return asset.member.rsplit("/", 1)[-1]
    return asset.url.rsplit("/", 1)[-1].split("?", 1)[0]


def asset_path(home: Path, asset: ToolAsset) -> Path:
    """Where one pinned asset is stored: ``<home>/cache/assets/<name>-<version>/<file>``."""
    return asset_dir(home, asset) / asset_file_name(asset)


def asset_opener() -> urllib.request.OpenerDirector:
    """The opener an asset download uses: HTTPS only, redirects included. Tests replace it and never download."""
    return urllib.request.build_opener(_HttpsOnlyRedirectHandler)


def _sha256_file(path: Path) -> str:
    """The SHA-256 of one file, read in chunks so a large wheel is never held in memory."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_asset(home: Path, asset: ToolAsset) -> str | None:
    """Why a stored asset cannot be used, or ``None`` when its SHA-256 still matches the pin.

    The digest is checked again on every run, never only at download: a file that changed on disk is a mismatch, and
    a missing one is a missing asset. Both are the reason a check is unavailable, never a silent fallback. A ``file``
    asset is stored as its member, so the member's digest is the one the stored file must match; a ``wheel`` is stored
    as it was downloaded, so its own digest is.
    """
    expected = asset.member_sha256 if asset.kind == ASSET_FILE else asset.sha256
    path = asset_path(Path(home), asset)
    if not path.is_file():
        return f"the pinned asset {asset.name} {asset.version} is missing; run `agimaestro tools pull --tool playwright`"
    try:
        digest = _sha256_file(path)
    except OSError as exc:
        return f"the pinned asset {asset.name} {asset.version} cannot be read: {type(exc).__name__}"
    if digest != expected:
        return (
            f"the pinned asset {asset.name} {asset.version} does not match its SHA-256 "
            f"(expected {expected}, found {digest}); run `agimaestro tools pull --tool playwright`"
        )
    return None


def _download_bytes(url: str, *, opener: Any = None, expected_size: int = 0) -> bytes:
    """Download one asset over HTTPS, bounded to its pinned size or :data:`MAX_ASSET_BYTES`; the only network call.

    With ``expected_size`` the read stops one byte past it and anything but exactly that length is refused.

    The URL must be the exact ``https://`` address ``tools.json`` pins, a redirect that leaves HTTPS is refused, and
    the read stops at the bound instead of buffering whatever the server sends.
    """
    if not str(url).lower().startswith("https://"):
        raise ValueError(f"the asset URL must be HTTPS, not {url!r}")
    request = urllib.request.Request(url, headers={"User-Agent": "agi-maestro"})
    open_url = (opener or asset_opener()).open
    with open_url(request, timeout=ASSET_DOWNLOAD_TIMEOUT_SECONDS) as response:
        final = str(response.geturl() or url)
        if not final.lower().startswith("https://"):
            raise ValueError(f"the asset URL must be HTTPS, not {final!r}")
        bound = int(expected_size) if expected_size else MAX_ASSET_BYTES
        chunks: list[bytes] = []
        written = 0
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > bound:
                raise ValueError(f"the asset is larger than {bound} bytes")
            chunks.append(chunk)
    if expected_size and written != int(expected_size):
        raise ValueError(f"the asset is {written} bytes, not the pinned {int(expected_size)}")
    return b"".join(chunks)


def _asset_member_bytes(data: bytes, asset: ToolAsset) -> bytes:
    """The one member a ``file`` asset holds, read from the tarball in memory.

    Nothing is extracted to disk: the member must be a regular file, its name must be the pinned one, and its SHA-256
    must equal ``member_sha256``. A tarball that does not open, a member that is a link, a device or a directory, and
    a digest that differs are all a refusal with both digests.
    """
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            try:
                member = archive.getmember(asset.member)
            except KeyError:
                raise ValueError(f"the tarball holds no member {asset.member!r}") from None
            if not member.isfile():
                raise ValueError(f"the member {asset.member!r} is not a regular file")
            handle = archive.extractfile(member)
            if handle is None:
                raise ValueError(f"the member {asset.member!r} cannot be read")
            payload = handle.read(MAX_ASSET_BYTES + 1)
    except tarfile.TarError as exc:
        raise ValueError(f"the download is not a readable tarball: {exc}") from exc
    if len(payload) > MAX_ASSET_BYTES:
        raise ValueError(f"the member {asset.member!r} is larger than {MAX_ASSET_BYTES} bytes")
    digest = hashlib.sha256(payload).hexdigest()
    if digest != asset.member_sha256:
        raise ValueError(
            f"the member {asset.member!r} does not match its SHA-256 "
            f"(expected {asset.member_sha256}, found {digest})"
        )
    return payload


def download_asset(asset: ToolAsset, home: Path, *, opener: Any = None) -> str | None:
    """Download and verify one pinned asset into the program's cache; ``None`` on success, else the reason.

    Nothing is downloaded before the caller's consent: this function is only reached from ``tools pull``. The bytes
    are checked against the asset's own SHA-256 first, then the member (for a ``file`` asset) against
    ``member_sha256``; a mismatch deletes what was written and fails with both digests. A wheel is stored as it was
    downloaded, because its own digest is the pin.
    """
    try:
        data = _download_bytes(asset.url, opener=opener, expected_size=asset.size)
    except (OSError, ValueError) as exc:
        return redact_report_text(f"{type(exc).__name__}: {exc}")[:MAX_REASON_CHARS]
    digest = hashlib.sha256(data).hexdigest()
    if digest != asset.sha256:
        return (
            f"the download of {asset.name} {asset.version} does not match its SHA-256 "
            f"(expected {asset.sha256}, found {digest})"
        )
    if asset.kind == ASSET_FILE:
        try:
            payload = _asset_member_bytes(data, asset)
        except ValueError as exc:
            return redact_report_text(str(exc))[:MAX_REASON_CHARS]
    else:
        payload = data
    target = asset_path(Path(home), asset)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(prefix=".asset-", dir=str(target.parent))
        os.close(handle)
        temporary_path = Path(temporary)
        try:
            temporary_path.write_bytes(payload)
            os.replace(temporary_path, target)
        finally:
            if temporary_path.exists():
                temporary_path.unlink()
    except OSError as exc:
        return redact_report_text(f"the asset cannot be written: {type(exc).__name__}: {exc}")[:MAX_REASON_CHARS]
    return None


def ensure_assets(
    spec: ToolSpec, home: Path, *, assets: Sequence[ToolAsset] | None = None, opener: Any = None
) -> list[dict[str, Any]]:
    """Download every asset of one tool that is missing or does not match its pin; one record per asset.

    ``assets`` limits the work to the ones the caller selected: a wheel is downloaded only for the platform the
    Docker server runs, which the caller resolves, so this function never guesses an architecture.
    """
    records: list[dict[str, Any]] = []
    for asset in assets if assets is not None else spec.assets:
        record: dict[str, Any] = {
            "tool": spec.name,
            "asset": asset.name,
            "version": asset.version,
            "kind": asset.kind,
            "platform": asset.platform,
            "status": "",
            "error": "",
        }
        reason = verify_asset(Path(home), asset)
        if reason is None:
            record["status"] = "skipped"
            records.append(record)
            continue
        error = download_asset(asset, Path(home), opener=opener)
        if error is None:
            record["status"] = "downloaded"
        else:
            record["status"] = "failed"
            record["error"] = error
        records.append(record)
    return records


def holder_name(tool: str) -> str:
    """The name of a tool's holder container: ``agimaestro-keep-<tool>`` (ADR 0016 §0)."""
    return f"{HOLDER_PREFIX}{tool}"


def holder_state(runtime: ci_check.DockerRuntime, spec: ToolSpec) -> str:
    """Whether the tool's holder container exists and matches the pin: ``ok``, ``missing``, ``stale`` or ``unknown``.

    ``stale`` is a holder of that name created from another reference, which is what a pin change leaves behind. The
    probe reads the image the container was created from, so it never starts anything.
    """
    name = holder_name(spec.name)
    try:
        completed = _run(
            [*runtime.command, "container", "inspect", "--format", "{{.Config.Image}}", name],
            timeout=DOCKER_HOLDER_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return HOLDER_UNKNOWN
    if completed.returncode != 0:
        output = f"{_text(completed.stderr)}\n{_text(completed.stdout)}".lower()
        if "no such container" in output or "no such object" in output:
            return HOLDER_MISSING
        return HOLDER_UNKNOWN
    return HOLDER_OK if _text(completed.stdout).strip() == spec.image else HOLDER_STALE


def _docker_call_failure(action: str, completed: subprocess.CompletedProcess) -> str:
    """A short redacted reason for a failed ``docker`` call: the action, its exit code and the last stderr lines."""
    tail = " / ".join((_text(completed.stderr) or _text(completed.stdout)).strip().splitlines()[-3:])
    reason = f"{action} exited {completed.returncode}" + (f": {tail}" if tail else "")
    return redact_report_text(reason)[:MAX_REASON_CHARS]


def _remove_holder(runtime: ci_check.DockerRuntime, name: str) -> str | None:
    """Remove a stale holder with ``docker rm`` (never ``-f``); None on success, else a short reason."""
    try:
        completed = _run([*runtime.command, "rm", name], timeout=DOCKER_HOLDER_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError) as exc:
        return redact_report_text(f"{type(exc).__name__}: {exc}")[:MAX_REASON_CHARS]
    if completed.returncode == 0:
        return None
    return _docker_call_failure("docker rm", completed)


def _create_holder(runtime: ci_check.DockerRuntime, spec: ToolSpec, name: str) -> str | None:
    """Create the never-started holder of one pinned image; None on success, else a short reason."""
    command = [
        *runtime.command, "create", "--name", name, "--label", HOLDER_LABEL, "--network", "none",
        spec.image, HOLDER_COMMAND,
    ]
    try:
        completed = _run(command, timeout=DOCKER_HOLDER_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError) as exc:
        return redact_report_text(f"{type(exc).__name__}: {exc}")[:MAX_REASON_CHARS]
    if completed.returncode == 0:
        return None
    return _docker_call_failure("docker create", completed)


def ensure_holder(runtime: ci_check.DockerRuntime, spec: ToolSpec) -> dict[str, Any]:
    """Create or refresh the never-started holder container that keeps a pinned image (ADR 0016 §0).

    Docker never removes an image a container uses, so a host that prunes unused images keeps the pinned image while
    its holder exists. The holder is created, never started. A holder of that name created from another reference is
    removed with ``docker rm`` (never ``-f``) and created again, so a pin change keeps its new image protected. A
    failure is returned, never raised: the image is downloaded either way.
    """
    name = holder_name(spec.name)
    outcome: dict[str, Any] = {"tool": spec.name, "holder": name, "image": spec.image, "status": "", "error": ""}
    state = holder_state(runtime, spec)
    if state == HOLDER_OK:
        outcome["status"] = HOLDER_OK
        return outcome
    if state == HOLDER_UNKNOWN:
        outcome["status"] = "failed"
        outcome["error"] = f"the holder probe failed for {name}"
        return outcome
    if state == HOLDER_STALE:
        error = _remove_holder(runtime, name)
        if error is not None:
            outcome["status"] = "failed"
            outcome["error"] = error
            return outcome
    error = _create_holder(runtime, spec, name)
    if error is not None:
        outcome["status"] = "failed"
        outcome["error"] = error
        return outcome
    outcome["status"] = "replaced" if state == HOLDER_STALE else "created"
    return outcome


def _notify_missing_image(
    db_path: Path | None, project_key: str, run_id: str | None, spec: ToolSpec
) -> None:
    """Tell the user a pinned tool image is missing (ADR 0015 §6).

    The title names the tool, which is the program's own data; the image name and the tool's output never travel in a
    notification. A notification never changes the tool's result.
    """
    if db_path is None:
        return
    from agi_maestro import notifications

    try:
        notifications.notify(
            db_path,
            event=notifications.TOOL_IMAGE_MISSING,
            project_key=project_key,
            severity=notifications.WARNING,
            title=f"The pinned image for {spec.name} is missing",
            ids={"run_id": run_id, "tool": spec.name},
            link=None,
        )
    except Exception:  # noqa: BLE001 - the tool's result is recorded either way
        return


def run_tool(
    spec: ToolSpec,
    repo_path: Path,
    *,
    project_key: str,
    scope: dict[str, Any] | None = None,
    checks: list[str] | None = None,
    keep_suppressed: bool = False,
    suppressions: Mapping[str, Any] | None = None,
    db_path: Path | None = None,
    run_id: str | None = None,
) -> ToolResult:
    """Run one tool against the snapshot and normalize its hits. Never raises: the result says what happened.

    ``checks`` is the profile's ``tool_checks``: the tool runs for the checks it serves that are in it, and a hit of a
    check that is not is dropped. ``None`` means every check the tool serves. A ``checks`` list that names none of the
    tool's checks is ``NOT_APPLICABLE``: there is nothing to look for, so nothing runs.

    ``keep_suppressed`` keeps a hit the repository suppressed in ``hits`` (marked ``suppressed: True``) instead of
    moving it to ``suppressed`` only. The fix acceptance sets it (``repair.tool_recheck``): a suppression comment is
    not a fix, so the hit must count exactly like any other hit.

    ``suppressions`` is the run's resolved ``repo_suppressions`` record (ADR 0014 §4, step 8b): the parsed entries of
    the suppression files the user approved. A hit an entry covers is suppressed exactly like an inline-marked one -
    counted, listed with the file as its ``by``, never a finding - and an approved file is no longer recorded as an
    ignored repository config, because the run used it. The recheck passes nothing, so no suppression file is ever
    read from a fix's worktree.

    ``db_path`` and ``run_id`` are the run's own, and only a missing pinned image uses them: it is one notification
    event (ADR 0015 §6). A caller that passes neither (a fix's recheck) notifies nothing.
    """
    started = time.monotonic()
    served = [check for check in spec.serves if checks is None or check in checks]
    result = ToolResult(tool=spec.name, check_id=",".join(served), status=STATUS_ERROR)
    runtime: ci_check.DockerRuntime | None = None
    use_container = False
    container_name: str | None = None
    try:
        if checks is not None and not served:
            result.status = STATUS_NOT_APPLICABLE
            result.reason = "the profile asked for none of the checks this tool serves"
            return result
        if tools_disabled():
            result.status = STATUS_NOT_AVAILABLE
            result.reason = f"tools are disabled ({SKIP_TOOLS_ENV}=1)"
            return result
        applies, why_not = applicability(spec, repo_path)
        if not applies:
            result.status = STATUS_NOT_APPLICABLE
            result.reason = why_not
            return result
        result.ignored_configs = ignored_repository_configs(spec, repo_path)
        if suppressions is not None:
            # An approved suppression file was used, not ignored (ADR 0014 §4, step 8b).
            from agi_maestro.repo_suppressions import used_suppression_files

            used = used_suppression_files(suppressions, spec.name)
            if used:
                result.ignored_configs = [one for one in result.ignored_configs if one not in used]
        result.config_hash = config_hash(spec)
        runtime = ci_check.docker_runtime()
        present = image_present(runtime, spec.image) if runtime is not None else None
        if runtime is not None and present is None:
            result.status = STATUS_ERROR
            result.reason = f"the container image probe failed for {spec.image}"
            return result
        use_container = runtime is not None and present is True
        # A `container_only` tool never falls back to PATH (ADR 0017 §2): its pinned image is the only way to run it,
        # so a missing image is NOT_AVAILABLE however the host is configured.
        binary = None if (use_container or spec.container_only) else shutil.which(spec.binary)
        # The way to run the tool is decided before anything is prepared for it: a tool that has neither its image nor
        # its binary is NOT_AVAILABLE, and preparing its databases first would download them for a run that never
        # happens.
        if not use_container and not binary:
            result.status = STATUS_NOT_AVAILABLE
            if spec.container_only:
                result.reason = (
                    missing_image_reason(spec.image)
                    if runtime is not None
                    else f"not available: no container runtime and {spec.name} runs only in its pinned image"
                )
            else:
                result.reason = (
                    missing_image_reason(spec.image)
                    if runtime is not None
                    else f"not available: no container runtime and {spec.binary} is not on PATH"
                )
            if runtime is not None:
                _notify_missing_image(db_path, project_key, run_id, spec)
            return result
        if spec.name == "osv-scanner":
            # The database is the program's own download: prepare it before the command, so the mount exists and a
            # missing database is a NOT_AVAILABLE record instead of a scan that silently reports nothing.
            ecosystems = sorted(lockfile_ecosystems(repo_path))
            if not ecosystems:
                result.status = STATUS_NOT_APPLICABLE
                result.reason = "the snapshot has no lockfile"
                return result
            _paths, note, missing = osv_databases(ecosystems)
            if missing:
                result.status = STATUS_NOT_AVAILABLE
                result.reason = missing
                return result
            result.reason = note[:MAX_REASON_CHARS]
        if use_container:
            assert runtime is not None
            result.mode = MODE_CONTAINER
            result.image = spec.image
            result.version = spec.version
            container_name = f"agimaestro-tool-{uuid.uuid4().hex}"
            command = container_command(runtime, spec, repo_path, container_name)
            cwd: Path | None = None
            env: dict[str, str] | None = None
        else:
            assert binary is not None
            result.mode = MODE_PATH
            env = tool_environment(spec)
            result.version = binary_version(binary, env)
            fallback_reason = (
                missing_image_reason(spec.image) if runtime is not None else "no container runtime"
            )
            # No notification here: the tool runs on its PATH binary, and only a tool that cannot run at all warns
            # (the branch above). The image's absence stays on the record as the fallback reason.
            result.reason = (
                f"{result.reason}; {fallback_reason}" if result.reason else fallback_reason
            )[:MAX_REASON_CHARS]
            command = path_command(spec, binary, repo_path)
            cwd = repo_path
        completed = _run(command, timeout=spec.timeout_seconds, cwd=cwd, env=env)
        failure = _exit_code_failure(spec, completed, container=use_container)
        if failure is not None:
            result.status = STATUS_ERROR
            result.reason = _failure_reason(failure, completed)
            return result
        stdout = _text(completed.stdout)
        if len(stdout.encode("utf-8", errors="replace")) > MAX_OUTPUT_BYTES:
            result.status = STATUS_ERROR
            result.reason = f"output too large (the cap is {MAX_OUTPUT_BYTES} bytes)"
            return result
        warnings: list[str] = []
        try:
            hits = parse_output(spec.name, stdout, repo_path, project_key, warnings)
        except (ValueError, TypeError):
            hits = None
        if hits is None:
            result.status = STATUS_ERROR
            prefix = "the tool's output could not be parsed"
            if completed.returncode:
                prefix = f"{prefix} (exit code {completed.returncode})"
            result.reason = _failure_reason(prefix, completed)
            return result
        if warnings:
            note = f"the tool reported {len(warnings)} warning(s): {warnings[0]}"
            result.reason = (f"{result.reason}; {note}" if result.reason else note)[:MAX_REASON_CHARS]
        hits = _attribute_checks(hits, served, spec)
        _enrich(hits, spec.name, repo_path, project_key)
        # An approved suppression file's entries suppress a hit exactly like an inline marker (ADR 0014 §4, step
        # 8b); the file name becomes the hit's ``by``.
        from agi_maestro.repo_suppressions import apply_approved_suppressions

        apply_approved_suppressions(hits, spec.name, suppressions)
        # The full-scope set, before the suppression and diff-scope filters: the base a fix's recheck tells a new hit
        # from, so an out-of-diff hit of a diff-scope run is not mistaken for one the fix introduced.
        result.base_hits = [dict(hit) for hit in hits]
        kept: list[dict[str, Any]] = []
        for hit in hits:
            if hit.pop("suppressed", False):
                result.suppressed.append({
                    "file": str(hit.get("file") or ""),
                    "line": hit.get("line_start"),
                    "rule": str(hit.get("rule") or ""),
                    "by": str(hit.pop("suppressed_by", "") or "marker"),
                })
                if not keep_suppressed:
                    continue
                hit["suppressed"] = True
            kept.append(hit)
        if scope is not None and str(scope.get("scope") or "") == "diff":
            in_scope = [hit for hit in kept if _hit_in_scope(spec.name, hit, scope)]
            result.out_of_scope = len(kept) - len(in_scope)
            kept = in_scope
        result.hits = kept
        result.status = STATUS_RAN
        return result
    except subprocess.TimeoutExpired:
        # `subprocess.run` kills the `docker` client, not the container: the daemon keeps it running unless it is
        # stopped by the name it was given (as `ci_check._run_in_container` does).
        if use_container and container_name is not None:
            assert runtime is not None
            ci_check._kill_container(runtime, container_name)
        result.status = STATUS_TIMEOUT
        result.reason = f"the tool did not finish within {spec.timeout_seconds} seconds"
        return result
    except (OSError, subprocess.SubprocessError) as exc:
        result.status = STATUS_ERROR
        result.reason = redact_report_text(f"{type(exc).__name__}: {exc}")[:MAX_REASON_CHARS]
        return result
    except ToolConfigError as exc:
        result.status = STATUS_ERROR
        result.reason = redact_report_text(str(exc))[:MAX_REASON_CHARS]
        return result
    finally:
        result.duration_seconds = round(time.monotonic() - started, 1)


def run_profile_tools(
    repo_path: Path,
    resolved: dict[str, Any],
    *,
    project_key: str,
    scope: dict[str, Any] | None = None,
    suppressions: Mapping[str, Any] | None = None,
    db_path: Path | None = None,
    run_id: str | None = None,
) -> list[ToolResult]:
    """Run every tool of a resolved profile whose check is in its ``tool_checks`` and whose files exist.

    A tool runs when any check it serves is in the profile's ``tool_checks``, and it is told which of them the profile
    asked for, so a hit of a check the profile did not run is dropped. A tool that is not applicable is still recorded
    (``NOT_APPLICABLE``), so the report can say why it did not run. A tool never fails the audit: an unexpected error
    is recorded as ``ERROR``.

    ``suppressions`` is the profile's own ``repo_suppressions`` record: the parsed entries of the suppression files
    the user approved, resolved once with the profile so every tool of the run honors the same set (ADR 0014 §4).
    """
    wanted = [str(check_id) for check_id in resolved.get("tool_checks") or []]
    results: list[ToolResult] = []
    for spec in load_tools().values():
        if not spec.serves:
            # A tool that serves no check (the readiness probe) is never an audit tool (ADR 0017 §1).
            continue
        served = [check for check in spec.serves if check in wanted]
        if not served:
            continue
        try:
            results.append(
                run_tool(
                    spec, repo_path, project_key=project_key, scope=scope, checks=served,
                    suppressions=suppressions, db_path=db_path, run_id=run_id
                )
            )
        except Exception as exc:  # noqa: BLE001 - a tool must never fail the audit
            results.append(ToolResult(
                tool=spec.name, check_id=",".join(served), status=STATUS_ERROR,
                reason=redact_report_text(f"{type(exc).__name__}: {exc}")[:MAX_REASON_CHARS],
            ))
    return results


# --- the run's record -------------------------------------------------------------------------------------------


def record_tool_runs(conn: Any, *, run_id: str, results: list[ToolResult]) -> None:
    """Store one ``tool_runs`` row per tool of the run (the primary key is ``(run_id, tool)``).

    ``hits_json`` is what the run reported after its filters (a diff-scope run keeps only the in-scope hits), and
    ``base_fingerprints_json`` is the fingerprint of every hit the tool reported before any filter, computed with the
    run's project key and ``hit_fingerprint``. The fix acceptance compares a recheck's full-scope hits against that
    base, so an out-of-diff hit of the same rule is not mistaken for one the fix introduced (ADR 0014 §3).
    """
    project_key = ""
    try:
        row = conn.execute("SELECT project_key FROM audit_runs WHERE run_id=?", (run_id,)).fetchone()
    except Exception:  # noqa: BLE001 - a record without a run is still written, without a base
        row = None
    if row is not None:
        project_key = str(row["project_key"] or "")
    for result in results:
        base_hits = result.base_hits or result.hits
        base_fingerprints = sorted({
            hit_fingerprint(project_key, result.tool, hit)
            for hit in base_hits
            if isinstance(hit, dict)
        })
        conn.execute(
            """INSERT INTO tool_runs(
                   run_id, tool, check_id, status, mode, version, image, config_hash,
                   duration_seconds, hits_json, base_fingerprints_json, suppressed_json,
                   ignored_configs_json, reason
               ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(run_id, tool) DO UPDATE SET
                   check_id=excluded.check_id, status=excluded.status, mode=excluded.mode,
                   version=excluded.version, image=excluded.image, config_hash=excluded.config_hash,
                   duration_seconds=excluded.duration_seconds, hits_json=excluded.hits_json,
                   base_fingerprints_json=excluded.base_fingerprints_json,
                   suppressed_json=excluded.suppressed_json,
                   ignored_configs_json=excluded.ignored_configs_json, reason=excluded.reason""",
            (
                run_id,
                result.tool,
                result.check_id,
                result.status,
                result.mode,
                result.version or None,
                result.image,
                result.config_hash or None,
                float(result.duration_seconds),
                json.dumps(result.hits, sort_keys=True, ensure_ascii=False),
                json.dumps(base_fingerprints, sort_keys=True, ensure_ascii=False),
                json.dumps(result.suppressed, sort_keys=True, ensure_ascii=False),
                json.dumps(result.ignored_configs, sort_keys=True, ensure_ascii=False),
                result.reason,
            ),
        )


def tool_runs_for(conn: Any, run_id: str) -> list[dict[str, Any]]:
    """The run's tool records, by tool name (the report reads them through ``review._tool_run_lines``)."""
    return [dict(row) for row in conn.execute(
        "SELECT * FROM tool_runs WHERE run_id=? ORDER BY tool", (run_id,)
    ).fetchall()]


# --- hits to findings -------------------------------------------------------------------------------------------

_FALLBACK_CATEGORIES = {
    "SEC": "security",
    "BUG": "bugs",
    "ARCH": "architecture",
    "PERF": "performance",
    "TEST": "tests",
    "INFRA": "infrastructure",
    "UI": "ui",
}


def _category_for(check_id: str) -> str:
    """The check's category from the catalog; a catalog that changed under a recorded run falls back to its family."""
    try:
        return str(check_by_id(check_id)["category"])
    except CatalogError:
        return _FALLBACK_CATEGORIES.get(str(check_id).split("-")[0], "security")


def _occurrence_note(path: str, lines: list[int]) -> str:
    """The evidence sentence that lists every line of a hit that occurs more than once."""
    if len(lines) < 2:
        return ""
    listed = ", ".join(str(number) for number in lines)
    return f" The same hit occurs at {path or 'the repository'} lines {listed}."


def _finding_text(tool: str, hit: dict[str, Any], version: str, lines: list[int]) -> dict[str, str]:
    """The finding's prose for one hit: a masked or short description, never a secret.

    ``lines`` is every line the hit occurs at: hits that share a fingerprint are one finding, and its evidence lists
    all of them.
    """
    rule = str(hit.get("rule") or "unknown")
    path = str(hit.get("file") or "")
    line = hit.get("line_start")
    where = f"{path}:{line}" if path and line else (path or "the repository")
    message = str(hit.get("message") or "").strip()
    if tool == "gitleaks":
        masked = str(hit.get("masked") or "…")
        text = {
            "title": f"Hard-coded secret in {path or 'the repository'} (gitleaks: {rule})",
            "evidence": (
                f"gitleaks rule `{rule}` matched a secret at {where}. The value is masked ({masked}) and only its "
                "fingerprint is stored."
            ),
            "impact": (
                "The credential is readable by anyone with the repository and can be used against the service it "
                "belongs to."
            ),
            "recommendation": (
                "Revoke and rotate the credential first, then remove it from the code and read it from the "
                "environment or a secret store. Removing it from the code does not revoke it, and git history is "
                "never rewritten automatically."
            ),
            "acceptance_criteria": (
                "1. The credential is revoked and rotated. 2. The value is gone from the tree. "
                "3. gitleaks reports no hit for this rule at this path."
            ),
            "remediation_review": (
                "Only the file that holds the secret and the code that reads the credential may change. Do not put "
                "the value in a test, a fixture or a log line."
            ),
            "technical_rationale": (
                f"Deterministic: gitleaks {version} ran with the program's own configuration and reported rule {rule}."
            ),
        }
    elif tool == "ruff":
        text = {
            "title": f"{rule}: {message or 'static error'} ({where})",
            "evidence": f"ruff rule `{rule}` reported: {message or 'a definite static error'} at {where}.",
            "impact": (
                "The code contains a definite static error: it fails at import or at run time, or a branch can never "
                "run."
            ),
            "recommendation": (
                "Fix the reported error. The rule is one of the definite-error rules the program selects, so it is "
                "not a style preference."
            ),
            "acceptance_criteria": (
                "1. ruff reports no hit for this rule at this path. 2. The project's tests pass."
            ),
            "remediation_review": "Only the reported file may change for this finding.",
            "technical_rationale": (
                f"Deterministic: ruff {version} ran with the program's own rule selection."
            ),
        }
    elif tool == "osv-scanner":
        package = str(hit.get("package") or "the dependency")
        dependency_version = str(hit.get("version") or "")
        named = f"{package} {dependency_version}".strip()
        text = {
            "title": f"Vulnerable dependency {named} ({rule}) in {path or 'the repository'}",
            "evidence": (
                f"osv-scanner reported {message or f'{named} has a known vulnerability'} at {where}, against the "
                "program's own offline OSV database."
            ),
            "impact": (
                "The dependency has a published vulnerability, and the code that uses it inherits the flaw: the "
                "attack depends on the advisory, from a denial of service to remote code execution."
            ),
            "recommendation": (
                f"Upgrade {package} to a version outside the advisory's affected range, or replace it. If the "
                "vulnerability does not apply, record why in the repository's osv-scanner.toml and have the user "
                "approve that file."
            ),
            "acceptance_criteria": (
                f"1. osv-scanner reports no hit for {rule} for {package}. 2. The project's tests pass."
            ),
            "remediation_review": (
                "Only the manifest and the lockfile that pin the dependency may change for this finding."
            ),
            "technical_rationale": (
                f"Deterministic: osv-scanner {version} ran offline against the program's own OSV database."
            ),
        }
    elif tool == "semgrep":
        text = {
            "title": f"{rule}: {message or 'a dangerous pattern'} ({where})",
            "evidence": f"Semgrep rule `{rule}` reported: {message or 'a dangerous pattern'} at {where}.",
            "impact": (
                "The pattern is one the program's rules treat as an injection or an exposure: a value that reaches "
                "it can change what the code runs, or a credential reaches a log."
            ),
            "recommendation": (
                "Remove the dangerous argument: pass an argument list instead of a shell string, a parameter instead "
                "of an interpolated statement, a safe parser instead of a deserializer, or a redacted value instead "
                "of the credential."
            ),
            "acceptance_criteria": (
                "1. Semgrep reports no hit for this rule at this path. 2. The project's tests pass."
            ),
            "remediation_review": "Only the reported file may change for this finding.",
            "technical_rationale": (
                f"Deterministic: Semgrep {version} ran with the program's own rules."
            ),
        }
    elif tool == "zizmor":
        text = {
            "title": f"{rule}: {message or 'workflow security problem'} ({where})",
            "evidence": f"zizmor audit `{rule}` reported: {message or 'a workflow security problem'} at {where}.",
            "impact": (
                "A workflow can be made to run untrusted code or to leak its token: the CI configuration is a "
                "security boundary."
            ),
            "recommendation": (
                "Pin the action to a commit, remove the dangerous trigger, or pass untrusted input through an "
                "environment variable."
            ),
            "acceptance_criteria": (
                "1. zizmor reports no hit for this audit at this path. 2. The workflow still runs."
            ),
            "remediation_review": "Only files under .github/workflows/ may change for this finding.",
            "technical_rationale": (
                f"Deterministic: zizmor {version} ran offline with the program's own configuration."
            ),
        }
    else:
        text = {
            "title": f"actionlint: {message or 'invalid workflow'} ({where})",
            "evidence": f"actionlint reported: {message or 'an invalid workflow'} at {where}.",
            "impact": (
                "The workflow is invalid or uses an expression that fails at run time, so the check it is meant to "
                "provide does not run."
            ),
            "recommendation": "Fix the reported workflow error.",
            "acceptance_criteria": "1. actionlint reports no hit at this path. 2. The workflow still runs.",
            "remediation_review": "Only files under .github/workflows/ may change for this finding.",
            "technical_rationale": (
                f"Deterministic: actionlint {version} ran with the program's own configuration."
            ),
        }
    note = _occurrence_note(path, lines)
    if note:
        text["evidence"] = f"{text['evidence']}{note}"
    return text


def _history(conn: Any, finding_id: str, project_key: str, run_id: str, previous: str | None, new: str,
             reason: str) -> None:
    conn.execute(
        """INSERT INTO finding_history(finding_id, project_key, run_id, from_lifecycle, to_lifecycle, actor, reason)
           VALUES(?, ?, ?, ?, ?, 'control-plane', ?)""",
        (finding_id, project_key, run_id, previous, new, reason),
    )


def _rubric_source_for(resolved_profile: Any, check_id: str) -> str | None:
    """The rubric source that added, enabled or supplied text for a check, or ``None`` (ADR 0016 §5).

    A tool finding of such a check is never suppressed automatically, exactly as an agent finding of it is, so the
    row records the source in ``findings.rubric_source``. A run without a resolved profile has no rubric.
    """
    if resolved_profile is None:
        return None
    from agi_maestro import rubrics

    return rubrics.rubric_source_for(resolved_profile, check_id)


def _upsert_tool_finding(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    verification_run_id: str,
    snapshot_id: str | None,
    base_commit_sha: str | None,
    tool: str,
    record: dict[str, Any],
    hits: list[dict[str, Any]],
    fingerprint: str,
    resolved_profile: Any = None,
) -> str | None:
    """Create or refresh one tool finding. Returns its id when OPEN, as ``upsert_ci_finding`` does.

    ``hits`` is every hit of the run that shares ``fingerprint``, ordered by line: the first one gives the finding's
    location, and all of them are listed in its evidence and counted in ``tool_evidence_json``. ``resolved_profile``
    is the run's profile, which says whether a rubric added, enabled or supplied text for the hit's check.
    """
    from agi_maestro.db import compute_finding_id, find_finding_by_alias, resolve_live_finding

    hit = hits[0]
    lines = _hit_lines(hits)
    # A multi-check tool (Semgrep) files each hit under the check its rule names; the record's check_id is the list.
    check_id = str(hit.get("check_id") or record.get("check_id") or "")
    version = str(record.get("version") or "")
    text = _finding_text(tool, hit, version, lines)
    tool_evidence = json.dumps(
        {
            "tool": tool,
            "version": version,
            "mode": str(record.get("mode") or ""),
            "image": str(record.get("image") or "") or None,
            "config_hash": str(record.get("config_hash") or ""),
            "rule": str(hit.get("rule") or ""),
            "occurrences": len(hits),
            # The tool's own identity (ADR 0016 §4): a merge may join two check families and change the finding's
            # fingerprint, so the recheck and `_resolve_gone_tool_findings` read the tool's own check and fingerprint
            # here instead of the row's.
            "check_id": check_id,
            "fingerprint": fingerprint,
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    verifier = f"control-plane:tool:{tool}"
    # Named parameters: the INSERT and the UPDATE list the same columns in different orders, and a positional tuple
    # would silently put the evidence in the line columns.
    values: dict[str, Any] = {
        "finding_id": "",
        "project_key": project_key,
        "run_id": audit_run_id,
        "fingerprint": fingerprint,
        "title": text["title"],
        "category": _category_for(check_id),
        "check_id": check_id,
        "subcategory": str(hit.get("rule") or ""),
        "evidence_class": "E1",
        "severity": str(hit.get("severity") or "MEDIUM"),
        "confidence": "CONFIRMED",
        "file_path": str(hit.get("file") or "") or None,
        "line_start": hit.get("line_start"),
        "line_end": hit.get("line_end"),
        "evidence": text["evidence"],
        "impact": text["impact"],
        "recommendation": text["recommendation"],
        "acceptance_criteria": text["acceptance_criteria"],
        "remediation_review": text["remediation_review"],
        "technical_rationale": text["technical_rationale"],
        "first_seen_run_id": audit_run_id,
        "last_seen_run_id": audit_run_id,
        "verification_run_id": verification_run_id,
        "verified_by_run_id": verification_run_id,
        "verifier_conversation_id": verifier,
        "snapshot_id": snapshot_id,
        "base_commit_sha": base_commit_sha,
        "tool_evidence_json": tool_evidence,
        # The row's own origin (ADR 0016 §4): the merge pass tells this run's tool hit from this run's agent finding
        # by it, never by `tool_evidence_json`, which a merged agent finding holds too.
        "origin": "tool",
        # The rubric source of the hit's check (ADR 0016 §5): a check a rubric added, enabled or supplied text for is
        # never suppressed automatically, so the row records where it came from, exactly as an agent finding does.
        "rubric_source": _rubric_source_for(resolved_profile, check_id),
    }
    existing = conn.execute(
        "SELECT * FROM findings WHERE project_key=? AND fingerprint=?", (project_key, fingerprint)
    ).fetchone()
    if existing is not None:
        merged_into = str(existing["merged_into_finding_id"] or "").strip()
        if merged_into:
            # The hit was merged into another finding (ADR 0016 §4): refresh that finding's tool evidence instead of
            # reopening the archived row, which would leave an OPEN finding no listing shows. A chained archive is
            # followed to the live survivor, so the refresh never lands on a row that is itself merged away.
            target = resolve_live_finding(conn, merged_into)
            if target is None:
                return None
            return _refresh_merged_tool_finding(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                finding_id=str(target["finding_id"]),
                tool_evidence=tool_evidence,
            )
    else:
        # The fingerprint may have been merged away under another row: `finding_aliases` resolves it to the survivor,
        # so the hit refreshes that finding instead of inserting a row the archived one still holds.
        existing = find_finding_by_alias(conn, project_key, fingerprint)
        if existing is not None and _is_merge_survivor(existing):
            # The alias names a merge survivor: the hit is one of its sources, so only the tool evidence changes.
            # Overwriting the row would replace the agent's class, title, check, evidence, impact and recommendation
            # with the tool's, and the merge would be lost (ADR 0016 §4).
            return _refresh_merged_tool_finding(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                finding_id=str(existing["finding_id"]),
                tool_evidence=tool_evidence,
            )
    if existing is None:
        finding_id = compute_finding_id(project_key, fingerprint)[:96]
        if conn.execute("SELECT 1 FROM findings WHERE finding_id=?", (finding_id,)).fetchone():
            finding_id = f"{finding_id[:88]}-{uuid.uuid4().hex[:6]}"
        values["finding_id"] = finding_id
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint,
                   title, category, check_id, subcategory, evidence_class, severity, confidence, file_path,
                   evidence, impact, recommendation, acceptance_criteria, remediation_review,
                   technical_rationale,
                   symbol, line_start, line_end, evidence_hash, file_blob_hash,
                   first_seen_run_id, last_seen_run_id, lifecycle,
                   verification_status, execution_eligible, remediation_safe,
                   verification_run_id, verified_by_run_id, verified_at, verifier_conversation_id,
                   evidence_validation_status, snapshot_id, base_commit_sha, model_independent,
                   tool_evidence_json, origin, rubric_source
               ) VALUES(
                   :finding_id, :project_key, :run_id, :fingerprint,
                   :title, :category, :check_id, :subcategory, :evidence_class, :severity, :confidence,
                   :file_path,
                   :evidence, :impact, :recommendation, :acceptance_criteria, :remediation_review,
                   :technical_rationale,
                   NULL, :line_start, :line_end, NULL, NULL,
                   :first_seen_run_id, :last_seen_run_id, 'OPEN',
                   'VERIFIED', 1, 1,
                   :verification_run_id, :verified_by_run_id, CURRENT_TIMESTAMP, :verifier_conversation_id,
                   'PASSED', :snapshot_id, :base_commit_sha, 1,
                   :tool_evidence_json, :origin, :rubric_source)""",
            values,
        )
        _history(conn, finding_id, project_key, audit_run_id, None, "OPEN", "TOOL_HIT")
        return finding_id

    finding_id = str(existing["finding_id"])
    previous = str(existing["lifecycle"])
    # A dismissed, suppressed or deferred tool finding stays that way (the user decided, or a learning rule
    # suppressed it, ADR 0016 §5); a resolved one that is back is a regression, exactly as the CI finding handles it.
    new = previous if previous in ("DISMISSED", "SUPPRESSED", "DEFERRED") else "OPEN"
    values["finding_id"] = finding_id
    values["lifecycle"] = new
    # The CI finding's value: an OPEN tool finding is applicable because the repair loop re-runs the tool on the
    # fixed tree (ADR 0014 §3); a dismissed or deferred one is not, because the user decided.
    values["execution_eligible"] = 1 if new == "OPEN" else 0
    conn.execute(
        """UPDATE findings SET run_id=:run_id, title=:title, category=:category, check_id=:check_id,
               subcategory=:subcategory, evidence_class=:evidence_class, advisory_origin=NULL, severity=:severity,
               confidence=:confidence, file_path=:file_path, line_start=:line_start, line_end=:line_end,
               evidence=:evidence, impact=:impact, recommendation=:recommendation,
               acceptance_criteria=:acceptance_criteria, remediation_review=:remediation_review,
               technical_rationale=:technical_rationale, last_seen_run_id=:last_seen_run_id,
               lifecycle=:lifecycle, verification_status='VERIFIED', execution_eligible=:execution_eligible,
               remediation_safe=1, verification_run_id=:verification_run_id,
               verified_by_run_id=:verified_by_run_id, verified_at=CURRENT_TIMESTAMP,
               verifier_conversation_id=:verifier_conversation_id, evidence_validation_status='PASSED',
               snapshot_id=:snapshot_id, base_commit_sha=:base_commit_sha, model_independent=1,
               tool_evidence_json=:tool_evidence_json, origin=:origin, rubric_source=:rubric_source,
               updated_at=CURRENT_TIMESTAMP
           WHERE finding_id=:finding_id""",
        values,
    )
    if str(existing["evidence_class"] or "") == "E4":
        # Promotion (ADR 0014 §3): a tool's deterministic hit is code evidence for an advisory, so the same finding
        # becomes E1 and executable, and the history says it was promoted from an advisory.
        _history(conn, finding_id, project_key, audit_run_id, previous, new, "PROMOTED_FROM_ADVISORY")
    if previous != new:
        _history(conn, finding_id, project_key, audit_run_id, previous, new,
                 "TOOL_HIT_AGAIN" if previous == "RESOLVED" else "TOOL_HIT")
    return finding_id if new == "OPEN" else None


def _is_merge_survivor(row: Any) -> bool:
    """Whether the row is a merge survivor: it joined another source and was not itself merged away (ADR 0016 §4)."""
    from agi_maestro.finding_merge import merge_method_of, merged_sources

    if str(row["merged_into_finding_id"] or "").strip():
        return False
    return bool(merge_method_of(dict(row)) or merged_sources(dict(row)))


def _refresh_merged_tool_finding(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    finding_id: str,
    tool_evidence: str,
) -> str | None:
    """Refresh the tool evidence of the finding a hit was merged into (ADR 0016 §4).

    The merged finding keeps its own prose, its own check and its own lifecycle: only the tool's evidence and the
    run that last saw it change, so the tool recheck reads the current version and rule. A dismissed, suppressed or
    deferred finding stays that way, as a tool finding does. A target that is itself merged away is followed to the
    live survivor, so a chained archive is never reopened. Returns the id when the finding is OPEN, as the upsert
    does.
    """
    from agi_maestro.db import resolve_live_finding

    row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
    if row is None:
        return None
    merged_into = str(row["merged_into_finding_id"] or "").strip()
    if merged_into:
        row = resolve_live_finding(conn, merged_into)
        if row is None:
            return None
        finding_id = str(row["finding_id"])
    previous = str(row["lifecycle"])
    new = previous if previous in ("DISMISSED", "SUPPRESSED", "DEFERRED") else "OPEN"
    conn.execute(
        """UPDATE findings SET tool_evidence_json=?, last_seen_run_id=?, lifecycle=?, execution_eligible=?,
               updated_at=CURRENT_TIMESTAMP WHERE finding_id=?""",
        (tool_evidence, audit_run_id, new, 1 if new == "OPEN" else 0, finding_id),
    )
    if previous != new:
        _history(conn, finding_id, project_key, audit_run_id, previous, new,
                 "TOOL_HIT_AGAIN" if previous == "RESOLVED" else "TOOL_HIT")
    return finding_id if new == "OPEN" else None


def _resolve_gone_tool_findings(
    conn: Any, *, project_key: str, audit_run_id: str, ran_tools: dict[str, set[str]], seen: set[str]
) -> list[str]:
    """Resolve an open tool finding whose hit is gone, when the tool that found it ran in this run.

    Only a full-scope run calls this: a diff-scope run did not see the whole tree, so a hit it did not report may
    still be there. ``ran_tools`` maps each tool to the checks it ran for, so a multi-check tool that ran for one
    check never resolves a finding of the other: that check was not looked for, so its hit is not gone.

    The tool's own check and fingerprint come from ``tool_evidence_json``, and the finding's aliases count as seen
    too (ADR 0016 §4): a merge may have joined two check families and changed the row's fingerprint, so the row's own
    values would otherwise never match the hit the tool still reports.
    """
    from agi_maestro.finding_merge import aliases_of

    if not ran_tools:
        return []
    rows = conn.execute(
        """SELECT finding_id, fingerprint, lifecycle, check_id, tool_evidence_json FROM findings
           WHERE project_key=? AND lifecycle='OPEN' AND tool_evidence_json IS NOT NULL""",
        (project_key,),
    ).fetchall()
    resolved: list[str] = []
    for row in rows:
        try:
            evidence = json.loads(str(row["tool_evidence_json"] or "{}"))
        except ValueError:
            continue
        if not isinstance(evidence, dict):
            continue
        tool = str(evidence.get("tool") or "")
        if tool not in ran_tools:
            continue
        check_id = str(evidence.get("check_id") or row["check_id"] or "")
        if check_id and check_id not in ran_tools[tool]:
            continue
        own = {str(row["fingerprint"])}
        own.update(aliases_of(conn, project_key, str(row["finding_id"])))
        tool_fingerprint = str(evidence.get("fingerprint") or "").strip()
        if tool_fingerprint:
            own.add(tool_fingerprint)
        if own & seen:
            continue
        conn.execute(
            "UPDATE findings SET lifecycle='RESOLVED', updated_at=CURRENT_TIMESTAMP WHERE finding_id=?",
            (row["finding_id"],),
        )
        _history(conn, str(row["finding_id"]), project_key, audit_run_id, "OPEN", "RESOLVED", "TOOL_HIT_GONE")
        resolved.append(str(row["finding_id"]))
    return resolved


def _hit_line_key(hit: dict[str, Any]) -> tuple[int, int]:
    """Sort key for a group of hits: by line, a hit without a line last."""
    number = _as_int(hit.get("line_start"))
    return (1, 0) if number is None else (0, number)


def _hit_lines(hits: list[dict[str, Any]]) -> list[int]:
    """Every distinct line a group of hits cites, in order."""
    numbers: list[int] = []
    for hit in hits:
        number = _as_int(hit.get("line_start"))
        if number is not None and number not in numbers:
            numbers.append(number)
    return numbers


def _group_hits(hits: list[Any], project_key: str, tool: str) -> list[tuple[str, list[dict[str, Any]]]]:
    """The run's hits grouped by fingerprint, in first-seen order, each group ordered by line.

    Two hits that share a fingerprint are the same defect at two places (the same unpinned action used twice), so
    they become one finding that lists every line instead of overwriting each other.
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        groups.setdefault(hit_fingerprint(project_key, tool, hit), []).append(hit)
    return [
        (fingerprint, sorted(group, key=_hit_line_key))
        for fingerprint, group in groups.items()
    ]


def _run_is_diff_scope(run: Any) -> bool:
    """Whether the run was diff-scoped: its stored scope, or its ``scope`` column when the scope JSON is unreadable."""
    from agi_maestro.db import run_scope

    if run is None:
        return False
    if run_scope(run) is not None:
        return True
    try:
        return str(run["scope"] or "").strip() == "diff"
    except (KeyError, IndexError):
        return False


def upsert_tool_findings(
    conn: Any,
    *,
    project_key: str,
    audit_run_id: str,
    verification_run_id: str,
    snapshot_id: str | None,
    base_commit_sha: str | None,
    resolved_profile: Any = None,
) -> list[str]:
    """Turn the run's recorded tool hits into canonical ``E1`` findings. Returns the ids that are OPEN.

    Hits that share a fingerprint are one finding: the same unpinned action used twice is one finding that lists both
    lines, and its id is returned once. A diff-scope run never resolves a finding as gone: it did not see the whole
    tree, so a hit it did not report may still be there.

    Every finding is recorded with ``execution_eligible=1``, the CI finding's value: the repair loop re-runs the tool
    on the fixed tree (``repair.tool_recheck``), so the fix is verified by the same deterministic check that found the
    hit (ADR 0014 §3). A dismissed or deferred finding keeps ``execution_eligible=0``, as the CI finding does.
    ``resolved_profile`` is the run's resolved profile: it sets ``rubric_source`` on a hit of a check a rubric added,
    enabled or supplied text for, so the automatic suppression never touches it (ADR 0016 §5).
    """
    run = conn.execute("SELECT * FROM audit_runs WHERE run_id=?", (audit_run_id,)).fetchone()
    diff_scope = _run_is_diff_scope(run)
    rows = conn.execute("SELECT * FROM tool_runs WHERE run_id=? ORDER BY tool", (audit_run_id,)).fetchall()
    open_ids: list[str] = []
    # Each tool with the checks it ran for: a multi-check tool that ran for one check must not resolve the other's
    # findings, because it never looked for them.
    ran_tools: dict[str, set[str]] = {}
    seen: set[str] = set()
    for row in rows:
        record = dict(row)
        tool = str(record.get("tool") or "")
        if str(record.get("status") or "") != STATUS_RAN:
            continue
        ran_tools[tool] = {
            part.strip() for part in str(record.get("check_id") or "").split(",") if part.strip()
        }
        try:
            hits = json.loads(str(record.get("hits_json") or "[]"))
        except ValueError:
            continue
        if not isinstance(hits, list):
            continue
        for fingerprint, group in _group_hits(hits, project_key, tool):
            seen.add(fingerprint)
            finding_id = _upsert_tool_finding(
                conn,
                project_key=project_key,
                audit_run_id=audit_run_id,
                verification_run_id=verification_run_id,
                snapshot_id=snapshot_id,
                base_commit_sha=base_commit_sha,
                tool=tool,
                record=record,
                hits=group,
                fingerprint=fingerprint,
                resolved_profile=resolved_profile,
            )
            if finding_id and finding_id not in open_ids:
                open_ids.append(finding_id)
    if not diff_scope:
        _resolve_gone_tool_findings(
            conn, project_key=project_key, audit_run_id=audit_run_id, ran_tools=ran_tools, seen=seen
        )
    return open_ids
