"""The interface every agent CLI implements (ADR 0011).

A backend adapts one CLI (``agy``, ``vibe``, ``codex``, ``claude``, ``ollama``) to the program: it discovers the CLI,
lists its models with their families, reads its quota and runs one prompt. Routing, budgets, schema validation,
attestation checks and dispatch records belong to the dispatcher, not to backends.
"""

from __future__ import annotations

import re
import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro.redaction import redact_text


class AttestationLevel(str, Enum):
    """How sure the program is about which model actually answered."""

    RUNTIME_ATTESTED = "RUNTIME_ATTESTED"  # the agent's own runtime record (agy's conversation database)
    CLI_STREAM = "CLI_STREAM"              # the model id in the CLI's structured output, no swap detected
    LOCAL = "LOCAL"                        # a local runtime ran the named model file
    REQUESTED_ONLY = "REQUESTED_ONLY"      # nothing beyond the request

    @property
    def counts_for_independence(self) -> bool:
        return self is not AttestationLevel.REQUESTED_ONLY


class WriteMode(str, Enum):
    """What a backend can promise when it is asked to edit files (ADR 0012 section 2)."""

    NONE = "NONE"              # never a write candidate: it cannot edit, or cannot keep the edit to the file tools
    FILE_TOOLS = "FILE_TOOLS"  # reads and edits files under the request's cwd only: no shell, network, MCP or subagents


class McpAttach(str, Enum):
    """How a CLI takes the program's MCP server (ADR 0013 §2)."""

    FLAG = "FLAG"                  # a per-launch MCP configuration
    REGISTRATION = "REGISTRATION"  # the server must be registered in the CLI's own configuration first


class InstructionsMode(str, Enum):
    """How a CLI takes the advisor's instructions (ADR 0013 §3)."""

    SYSTEM_PROMPT_FLAG = "SYSTEM_PROMPT_FLAG"  # extra system instructions per launch
    INITIAL_PROMPT = "INITIAL_PROMPT"          # the instructions open the prompt


class AdvisorTurnStatus(str, Enum):
    """Outcome of one one-shot advisor turn (``ask``, and the GUI's panel turn)."""

    OK = "OK"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    # The owner stopped the turn from the GUI's panel (ADR 0018 §4): the process tree was killed, and the answer is
    # what the stream had shown so far.
    STOPPED = "STOPPED"


class IndependenceLevel(str, Enum):
    NONE = "NONE"
    LINE = "LINE"      # another model line, both attested
    FAMILY = "FAMILY"  # another model family as well


class DispatchStatus(str, Enum):
    """Outcome of one dispatch. Backends map transient provider errors (5xx, connection resets) to ``UNAVAILABLE`` so
    they fall back, and an answer that the requested model is no longer offered to ``MODEL_UNAVAILABLE``; ``FAILED``
    does not. Only the dispatcher emits ``SCHEMA_INVALID``."""

    OK = "OK"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    AUTH_REQUIRED = "AUTH_REQUIRED"
    UNAVAILABLE = "UNAVAILABLE"
    MODEL_SUBSTITUTED = "MODEL_SUBSTITUTED"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    SCHEMA_INVALID = "SCHEMA_INVALID"
    POLICY_DENIED = "POLICY_DENIED"
    # The per-job budget refused the dispatch before it was made (ADR 0015 §8). It never falls back to another
    # candidate of the same pool: the pool's usage is what crossed the limit, so the next candidate of that pool
    # would cross it too. A candidate of another pool may still be tried, exactly as a quota-exhausted pool is
    # skipped.
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"

    @property
    def falls_back(self) -> bool:
        """Whether the dispatcher moves on to the next candidate after this outcome."""
        return self in _FALLBACK_STATUSES


_FALLBACK_STATUSES = frozenset({
    DispatchStatus.QUOTA_EXHAUSTED,
    DispatchStatus.UNAVAILABLE,
    DispatchStatus.MODEL_UNAVAILABLE,
    DispatchStatus.AUTH_REQUIRED,
    DispatchStatus.MODEL_SUBSTITUTED,
})


class Eligibility(str, Enum):
    ACTIVE = "ACTIVE"          # may be routed to
    RESERVE = "RESERVE"        # only when no ACTIVE candidate is left and the user allows it for the run
    ESCALATION = "ESCALATION"  # the advisor's models: never a regular candidate, only an escalation (ADR 0012 §7)
    EXCLUDED = "EXCLUDED"      # never routed to


class EligibilityReason(str, Enum):
    HARD_POLICY = "HARD_POLICY"
    USER_POLICY = "USER_POLICY"
    NOT_INSTALLED = "NOT_INSTALLED"
    NOT_LOGGED_IN = "NOT_LOGGED_IN"
    QUOTA_TOO_SMALL = "QUOTA_TOO_SMALL"
    BELOW_QUALITY_FLOOR = "BELOW_QUALITY_FLOOR"
    NOT_EFFICIENT = "NOT_EFFICIENT"
    ADVISOR_ONLY = "ADVISOR_ONLY"
    ADVISOR_ESCALATION = "ADVISOR_ESCALATION"
    UNMEASURED = "UNMEASURED"
    NOT_OFFERED = "NOT_OFFERED"


UNKNOWN_FAMILY = "unknown"

_EFFORT_SUFFIX_RE = re.compile(r"-(low|medium|high|xhigh|max|ultra)$")
_REF_RE = re.compile(r"^[a-z][a-z0-9_]*:[a-z0-9][a-z0-9._\-]*$")


def canonical_line(name: str | None) -> str:
    """A model line in one spelling: no backend prefix, no effort suffix, lower case, ``.`` and ``_`` as ``-``.

    ``agy:gemini-4-neon-high`` and ``Gemini-4-Neon-low`` are both ``gemini-4-neon``; ``glm-5.3`` is ``glm-5-3``.
    Returns ``""`` for empty input, which every caller treats as unknown.
    """
    text = (name or "").strip().lower()
    _, sep, rest = text.partition(":")
    if sep:
        text = rest
    text = re.sub(r"[._\s]+", "-", text)
    return _EFFORT_SUFFIX_RE.sub("", text)


def model_identity(provider_model_id: str | None, effort: str | None = None) -> tuple[str, str] | None:
    """What makes two refs one model: the provider's id and the reasoning setting, ``None`` when the id is unknown.

    A backend may offer one model under several refs - vibe's built-in alias and the owner's own alias name the same
    provider model at the same ``thinking`` - and those are one model, not two: measuring both would spend quota on a
    model already measured. A different effort is a different model. An empty provider id is nobody's identity, so a
    backend that cannot tell names no match.
    """
    name = (provider_model_id or "").strip().casefold()
    if not name:
        return None
    return name, (effort or "").strip().casefold()


def _family(name: str | None) -> str:
    return (name or "").strip().lower() or UNKNOWN_FAMILY


@dataclass(frozen=True)
class Capabilities:
    read_only_mode: bool            # the CLI can be told not to write
    native_schema_output: bool      # the CLI enforces a JSON schema on the final answer
    read_only_search: bool          # read-only mode still has listing/search tools
    attestation: AttestationLevel   # the best level the backend can reach
    session_resume: bool = False
    web_access: bool = False
    reports_cost: bool = False
    reports_web_tool_calls: bool = False
    write_mode: WriteMode = WriteMode.NONE
    # The backend runs on this machine, over a verified loopback endpoint (ADR 0016 §3): only such a backend may see
    # scrubbed runtime log templates when a project's exposure is ``local``. No backend sets it by default.
    local: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "write_mode", WriteMode(self.write_mode))


@dataclass(frozen=True)
class ModelInfo:
    ref: str                        # "<backend>:<slug>", the routing table's key
    provider_model_id: str          # what the provider calls the model; the family comes from this, not the alias
    family: str                     # "gemini", "deepseek", ...; UNKNOWN_FAMILY when the backend cannot tell
    line: str                       # the model without its effort; efforts of one line are one model
    effort: str | None = None
    context_tokens: int | None = None
    price_usd_per_mtok_in: float | None = None
    price_usd_per_mtok_out: float | None = None
    quota_pool: str | None = None   # the QuotaReading.pool this model draws from; None: unknown

    def __post_init__(self) -> None:
        if not _REF_RE.match(self.ref):
            raise ValueError(f"Model ref must be '<backend>:<slug>', got {self.ref!r}.")

    @property
    def backend(self) -> str:
        return self.ref.partition(":")[0]

    @property
    def identity(self) -> tuple[str, str] | None:
        """The model this ref offers, whatever its spelling: see :func:`model_identity`."""
        return model_identity(self.provider_model_id, self.effort)


@dataclass(frozen=True)
class EligibilityRow:
    """One row of the eligibility table (ADR 0011 §5). The defaults fail closed."""

    ref: str
    state: Eligibility = Eligibility.EXCLUDED
    reason: EligibilityReason | None = EligibilityReason.UNMEASURED
    detail: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "state", Eligibility(self.state))
        if self.reason is not None:
            object.__setattr__(self, "reason", EligibilityReason(self.reason))
        if self.state is not Eligibility.ACTIVE and self.reason is None:
            raise ValueError("A RESERVE, ESCALATION or EXCLUDED row needs a reason.")
        if self.state is Eligibility.ESCALATION and self.reason is EligibilityReason.UNMEASURED:
            # The fail-closed default is not a reason: an escalation row says why it is one (ADR 0012 §7).
            raise ValueError("An ESCALATION row needs a reason: ADVISOR_ESCALATION.")


# The marker a reader that has no reader for its pool puts in the reading's ``source``. It is what the usage
# dashboard reads back from a sample: a pool whose readings all carry it has no reader, and the dashboard says so
# instead of "the reader reported no percentage" (ADR 0016 §2).
NO_READER_SOURCE = "no reader"


@dataclass(frozen=True)
class QuotaReading:
    pool: str                       # the quota group the CLI reports, e.g. "Gemini Models"
    percent_left: float | None      # None: unknown
    resets_at: str | None = None    # ISO 8601 UTC
    source: str = ""                # how it was read, e.g. "agy /usage"
    # The window the reading belongs to, as the reader labels it ("5h", "30d", "daily"): one pool can report two
    # windows (Codex's primary and secondary), and they are never mixed into one reading (ADR 0016 §2).
    window: str | None = None
    # The program's own stored sample, shown in place of an answer the reader did not give. It is not a new sample:
    # recorded again it would look as if it had been read just now.
    stored: bool = field(default=False, compare=False)

    def __post_init__(self) -> None:
        if self.percent_left is not None and not 0.0 <= self.percent_left <= 100.0:
            raise ValueError(f"percent_left out of range: {self.percent_left!r}")

    @classmethod
    def unknown(cls, pool: str, source: str = "") -> "QuotaReading":
        """A reader that ran and could not read the pool: the dashboard says it reported no percentage."""
        return cls(pool=pool, percent_left=None, source=source)

    @classmethod
    def no_reader(cls, pool: str, source: str = "") -> "QuotaReading":
        """A pool this backend has no reader for at all (ADR 0016 §2).

        ``source`` names the backend, and the reading's ``source`` carries :data:`NO_READER_SOURCE`, so the marker
        survives the ``quota_samples`` and ``discovery_quota`` rows and the dashboard reports the pool as having no
        reader rather than as a reader that reported no percentage.
        """
        return cls(pool=pool, percent_left=None, source=f"{NO_READER_SOURCE}: {source}" if source else NO_READER_SOURCE)

    @property
    def is_known(self) -> bool:
        return self.percent_left is not None


@dataclass(frozen=True)
class LocalUsage:
    """What one quota pool already spent on this machine, read from the CLI's own records (no model call).

    ``tokens`` is the tokens the pool's generations used (input plus output), ``calls`` is how many generations were
    run and ``sessions`` is how many conversations held them: a conversation counted once per pool. ``newest_at`` is
    the moment of the newest of those records, and ``complete`` says whether the whole record set could be read: a
    scan that reached its file or time budget answers what it counted so far and ``complete=False``.
    """

    pool: str
    tokens: int = 0
    calls: int = 0
    sessions: int = 0
    newest_at: datetime | None = None
    complete: bool = True


@dataclass(frozen=True)
class McpAttachData:
    """What one advisor launch needs to attach the program's MCP server (ADR 0013 §4).

    ``config_path`` is the JSON file a ``FLAG`` backend is pointed at; a ``REGISTRATION`` backend ignores it, because
    its own configuration already carries the entry. ``env`` is the environment of the server entry, the token
    included, and is never printed.
    """

    server_name: str = "agi-maestro"
    command: str = ""
    args: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    config_path: Path | None = None


@dataclass(frozen=True)
class AdvisorTurnResult:
    """What one one-shot advisor run produced, as the backend read it (ADR 0013 §3).

    ``input_tokens``, ``output_tokens`` and ``total_tokens`` are what the CLI reported, when it reports any: they are
    what ``[budget.advisor_report]`` counts next to the cost (ADR 0015 §8).
    """

    status: AdvisorTurnStatus = AdvisorTurnStatus.OK
    answer: str = ""
    tool_calls: tuple[Mapping[str, Any], ...] = ()
    cost_usd: float | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    error: str = ""
    # The quota the turn's own stream reported for free (claude's ``rate_limit_event``): the advisor stores them as
    # samples, and a CLI that reports none leaves them empty.
    quota_readings: tuple[QuotaReading, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", AdvisorTurnStatus(self.status))


# An argv builder of one advisor launch: the model alias, the instructions (text or file), the MCP attach data and
# the working directory. ``prompt`` is the question of a one-shot turn, already composed for the backend.
AdvisorCommandBuilder = Callable[..., list[str]]
# A one-shot run's stdout, stderr and exit code as the turn it was.
AdvisorOutputParser = Callable[[str, str, int], AdvisorTurnResult]


@dataclass(frozen=True)
class AdvisorStreamEvent:
    """One line of a one-shot stream, as the GUI's panel shows it (ADR 0018 §4).

    ``text`` is answer text the line carried, appended to what the panel already shows; ``tools`` are the names of the
    tool calls the line announced, one panel event per name, in the order the line gave them. A line that carries
    neither (a system event, a result event) answers an empty event.
    """

    text: str = ""
    tools: tuple[str, ...] = ()


# One line of a backend's one-shot stream as the panel shows it, or ``None`` when the line carries nothing to show.
# A backend whose one-shot output is not line-delimited JSON with text deltas offers no hook: the panel then shows the
# whole answer at the end, as one delta.
AdvisorStreamParser = Callable[[str], AdvisorStreamEvent | None]
# What one finished one-shot stream reported about the quota for free (claude's ``rate_limit_event``), or nothing when
# the CLI reports none. A callable, because every backend reads its own stream: the advisor stores the answer as quota
# samples and asks no backend anything extra.
StreamQuotaReader = Callable[[str], Sequence[QuotaReading]]
# What the installed CLI lists for its own ``--permission-mode`` flag (ADR 0019 §3.1): the values it accepts, or an
# empty tuple when it cannot be asked. It is a callable, so a backend probes its CLI only when a caller asks which
# modes are offered, never on every `advisor_support()`.
AdvisorPermissionModeReader = Callable[[], tuple[str, ...]]


@dataclass(frozen=True)
class AdvisorSupport:
    """How one CLI can be the advisor (ADR 0013 §2-§3).

    A backend declares this instead of the program checking its name: whether it takes an MCP configuration per
    launch or needs a registration, whether its instructions are a system prompt or the opening of the prompt, and
    the two argv builders (interactive for ``chat``, one-shot for ``ask``) plus the parser of a one-shot run.

    ``stream_line`` is optional (ADR 0018 §4): a backend whose one-shot output is line-delimited JSON with text
    deltas reads each line as it arrives, so the GUI's panel can show the answer while it is written. The final
    answer is still ``parse_one_shot``'s. ``stream_quota`` is the same idea for the quota a stream reports for free:
    the advisor stores its answer as ``quota_samples`` after the turn, and a CLI that reports none leaves it out.

    ``permission_mode_values``, ``permission_modes``, ``acting_command`` and ``acting_env`` are the advisor's
    permission modes (ADR 0019 §3): how this CLI spells each mode, what its installed CLI lists for
    ``--permission-mode``, the argv of an acting turn, and the environment an acting turn runs with. A backend that
    declares none of them offers Read alone, which is what every CLI but Claude and Codex does.
    """

    mcp_attach: McpAttach
    instructions: InstructionsMode
    interactive_command: AdvisorCommandBuilder
    one_shot_command: AdvisorCommandBuilder
    parse_one_shot: AdvisorOutputParser
    stream_line: AdvisorStreamParser | None = None
    # The quota a finished one-shot stream reported for free; ``None`` when this CLI reports none.
    stream_quota: StreamQuotaReader | None = None
    # The program's mode name -> the CLI's own values for it, in preference order (``manual`` -> ``manual``, or
    # ``default`` on an older Claude CLI). Empty: this CLI offers Read alone.
    permission_mode_values: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    # What the installed CLI lists for `--permission-mode`; None: it cannot be asked, so Read alone is offered.
    permission_modes: AdvisorPermissionModeReader | None = None
    # The argv of an acting turn: the one-shot command plus the mode, the workspace folders and the permission tool.
    acting_command: AdvisorCommandBuilder | None = None
    # The environment an acting turn runs with, over the process's own (ADR 0019 §3.2).
    acting_env: Mapping[str, str] = field(default_factory=dict)
    # Whether a one-shot run in this folder would load the repository's own configuration, although nobody trusted it:
    # such a turn starts in a folder of the program instead (ADR 0026 §2). None: this CLI never does.
    loads_repository_config: Callable[[Path], bool] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "mcp_attach", McpAttach(self.mcp_attach))
        object.__setattr__(self, "instructions", InstructionsMode(self.instructions))


def compose_initial_prompt(instructions_text: str, prompt: str) -> str:
    """The prompt of an ``INITIAL_PROMPT`` backend: the advisor instructions, then the question."""
    instructions = (instructions_text or "").strip()
    question = (prompt or "").strip()
    if not instructions:
        return question
    if not question:
        return instructions
    return f"{instructions}\n\n{question}"


def plain_text_turn(stdout: str, stderr: str, returncode: int, *, cli: str) -> AdvisorTurnResult:
    """The turn of a CLI that prints its answer as plain text: the answer is its stdout (ADR 0013 §3).

    Such a CLI shows no tool calls, so the turn records none; the error is the scrubbed stderr tail.
    """
    answer = (stdout or "").strip()
    if returncode != 0:
        detail = redact_text((stderr or "").strip())[-2000:] or f"{cli} exited with {returncode}"
        return AdvisorTurnResult(status=AdvisorTurnStatus.FAILED, answer=answer, error=detail)
    if not answer:
        return AdvisorTurnResult(status=AdvisorTurnStatus.FAILED, error=f"{cli} printed no answer")
    return AdvisorTurnResult(status=AdvisorTurnStatus.OK, answer=answer)


@dataclass(frozen=True)
class Discovery:
    backend: str
    installed: bool
    executable: Path | None = None
    version: str | None = None
    logged_in: bool | None = None   # None: the CLI gives no way to tell
    plan: str | None = None         # as the CLI reports it; never read from credential files
    features: tuple[str, ...] = ()  # plan-dependent capabilities, e.g. "image_generation"
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class DispatchRequest:
    prompt: str
    model_ref: str
    cwd: Path
    read_only: bool = True
    json_schema: Mapping[str, Any] | None = None
    timeout_seconds: int | None = None  # the dispatcher always sets it; None only in tests
    resume_session_id: str | None = None


@dataclass(frozen=True)
class DispatchResult:
    status: DispatchStatus
    requested_model: str
    observed_model: str | None = None   # qualified ref ("vibe:<alias>") or the provider id the CLI reported
    observed_family: str = UNKNOWN_FAMILY
    observed_line: str = ""             # "" when the backend could not tell; independence then fails closed
    attestation: AttestationLevel = AttestationLevel.REQUESTED_ONLY
    text: str = ""
    structured_output: Any = None
    input_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cost_usd: float | None = None
    duration_seconds: float = 0.0
    retry_after_seconds: int | None = None
    session_id: str | None = None
    exit_code: int | None = None
    error_message: str = ""
    stderr_tail: str = ""           # scrubbed by the backend; the dispatcher scrubs again before storing anything
    details: Mapping[str, Any] = field(default_factory=dict)  # small scalars only, for diagnostics
    # The quota the run's own stream reported for free (claude's ``rate_limit_event``): the recorder stores them as
    # ``quota_samples``, so a run that read them costs nothing extra. A backend that reports none leaves them empty.
    quota_readings: tuple[QuotaReading, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", DispatchStatus(self.status))
        object.__setattr__(self, "attestation", AttestationLevel(self.attestation))

    @property
    def ok(self) -> bool:
        return self.status is DispatchStatus.OK

    @property
    def observed(self) -> "AttestedModel":
        return AttestedModel(family=self.observed_family, line=self.observed_line, attestation=self.attestation)

    @property
    def total_tokens(self) -> int:
        return self.input_tokens + self.output_tokens + self.thinking_tokens


class Backend(ABC):
    """One agent CLI. Implementations must not raise from ``discover``, ``read_quota`` or ``dispatch``: failures are
    reported in the returned values."""

    name: str
    # Whether this backend's refs are aliases whose exact model id is only known at run time (``claude:opus``): a
    # caller that needs the provider id asks ``resolve_model_ids`` before it builds a routing table. A backend whose
    # refs already are provider ids keeps ``False``.
    alias_refs: bool = False

    @property
    @abstractmethod
    def capabilities(self) -> Capabilities: ...

    @abstractmethod
    def discover(self) -> Discovery: ...

    @abstractmethod
    def list_models(self) -> list[ModelInfo]: ...

    @abstractmethod
    def read_quota(self) -> list[QuotaReading]: ...

    @abstractmethod
    def dispatch(self, request: DispatchRequest) -> DispatchResult: ...

    def read_version(self) -> str | None:
        """The CLI's version, read the way discovery reads it (``--version``), and nothing else.

        The Engine's frequent version check (``cli_versions``, ADR 0016 §2) asks this instead of ``discover``: it
        wants the version only, never a login check, a model call or a quota read. A backend whose ``discover`` does
        more than read the version overrides this with the cheap path; the default is the version discovery reports,
        which is the same reading either way.
        """
        try:
            return self.discover().version
        except Exception:  # noqa: BLE001 - a version probe never raises
            return None

    def advisor_support(self) -> AdvisorSupport | None:
        """How this CLI can be the advisor, or ``None`` when it cannot (ADR 0013 §2).

        A capability, never a name check: a backend that cannot run interactively with the program's MCP server
        attached returns ``None`` and is never offered as an advisor candidate.
        """
        return None

    def resolve_model_ids(self, refs: Sequence[str], *, timeout_seconds: float = 20.0) -> dict[str, str]:
        """The exact ids behind this backend's alias refs, read without a model call.

        ``refs`` are refs of this backend (``claude:opus``); the answer maps each ref it could resolve to the provider
        model id, and a ref whose id cannot be read is left out. A backend whose refs already are exact ids has
        nothing to resolve and answers ``{}``.
        """
        return {}

    def local_usage(self, since: Mapping[str, datetime]) -> list[LocalUsage]:
        """What each pool of this backend already used on this machine, read from the CLI's own records.

        ``since`` maps a pool name to the moment its current window began: only the records newer than that moment
        count for the pool. Nothing is asked of the provider and nothing is written; a backend that keeps no such
        records answers an empty list.
        """
        return []

    def advisor_executable(self) -> Path | None:
        """The CLI's executable for an advisor launch, or ``None`` when it is not on this machine.

        A backend whose CLI lives outside ``PATH`` (agy, for one) overrides this with its own discovery.
        """
        found = shutil.which(self.name)
        return Path(found) if found else None

    def advisor_registration_command(self, executable: str | Path, name: str,
                                     mcp: McpAttachData) -> list[str] | None:
        """The argv that registers the program's MCP server in this CLI's own configuration (ADR 0013 §2).

        ``None`` when the CLI takes the server per launch instead: only a ``REGISTRATION`` backend has one, and its
        flag order is the backend's contract, so no caller keeps a copy of it.
        """
        return None


@dataclass(frozen=True)
class AttestedModel:
    """One side of an independence check: the model that answered and how sure we are."""

    family: str
    line: str
    attestation: AttestationLevel

    def __post_init__(self) -> None:
        object.__setattr__(self, "attestation", AttestationLevel(self.attestation))


def independence(primary: AttestedModel, verifier: AttestedModel) -> IndependenceLevel:
    """Independence of a verifier from the primary model (ADR 0011 §3).

    Fails closed: an unattested side, an unknown or empty line or family, or the same line (efforts and spellings
    of one line are one model) gives ``NONE``.
    """
    if not (primary.attestation.counts_for_independence and verifier.attestation.counts_for_independence):
        return IndependenceLevel.NONE
    p_family, v_family = _family(primary.family), _family(verifier.family)
    if UNKNOWN_FAMILY in (p_family, v_family):
        return IndependenceLevel.NONE
    p_line, v_line = canonical_line(primary.line), canonical_line(verifier.line)
    if not p_line or not v_line or p_line == v_line:
        return IndependenceLevel.NONE
    return IndependenceLevel.LINE if p_family == v_family else IndependenceLevel.FAMILY
