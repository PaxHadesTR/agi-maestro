"""The benchmark and UI-flow declarations (ADR 0017 §3).

Two sources, one shape, exactly as the rubrics have (ADR 0014 §6):

- the owner's ``config.toml``: ``[[benchmarks]]`` and ``[[ui_flows]]`` entries, each with a required ``project`` key,
  trusted and always used;
- the repository's ``.agimaestro.toml``: repository content, and therefore untrusted. Its entries take effect only
  while the owner's approval matches the file's sha256 (``projects.repo_rubric_hash``, migration 22), the same pin the
  rubrics use. An edit asks for a new approval.

An owner entry overrides a repository entry of the same ``name``, and every record says which source it came from.

**A benchmark** is a ``name``, an ``argv``, a ``parser``, a ``metric``, a ``unit``, a ``direction``, an optional
``budget``, a ``timeout`` and ``needs_app``. The argv follows ADR 0016 §3's command rules through
:func:`agi_maestro.runtime_signals.sources.validate_command_argv`: no shell, no wrapper, no inline code, no credential.
For ``pytest-benchmark`` and ``hyperfine`` an argv that already carries the program's export flag is refused, because
the measurement adds it itself (part B).

**A UI flow** is a ``name``, a same-origin ``start`` path, 1-20 ``steps`` and a ``timeout``. A step is exactly one of
``goto``, ``click``, ``fill``, ``press`` and ``expect_status``. A ``fill`` value is checked like an environment value
and refused when it looks like a credential.

Everything fails closed: an entry with an unknown key, a value outside its rule or a duplicate name is reported in
``refused`` and never used, and the rest of the document is still used. A document that is not a table, whose
``benchmarks`` or ``ui_flows`` is not an array, or that carries more than :data:`MAX_BENCHMARKS` /
:data:`MAX_UI_FLOWS` entries is reported in ``error`` and not used at all. Nothing here starts a container: part B runs
the measurement in the sandbox.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from collections import Counter
from pathlib import Path
from typing import Any, Mapping, Sequence

from agi_maestro import rubrics
from agi_maestro.benchmarks.units import OTHER_UNITS, TIME_UNITS, UNITS, same_kind
from agi_maestro.runtime_context.credentials import credential_reason
from agi_maestro.runtime_signals.sources import RuntimeSourceError, validate_command_argv

# The limits of one source (ADR 0017 §3).
MAX_BENCHMARKS = 20
MAX_UI_FLOWS = 20
MAX_STEPS = 20
MAX_START_PATH = 512
MAX_SELECTOR = 256
MAX_KEY_CHARS = 64
MAX_FILL_VALUE = 512

# A benchmark's timeout and a flow's timeout, in seconds.
DEFAULT_TIMEOUT_SECONDS = 300
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 1800
DEFAULT_FLOW_TIMEOUT_SECONDS = 60
MIN_FLOW_TIMEOUT_SECONDS = 1
MAX_FLOW_TIMEOUT_SECONDS = 300

# The parsers, the units and the directions a declaration may name. The units and their conversions live in
# :mod:`agi_maestro.benchmarks.units`, so the declarations, the parsers and the statistics cannot drift apart.
PARSERS: tuple[str, ...] = ("pytest-benchmark", "hyperfine", "line")
DIRECTIONS: tuple[str, ...] = ("lower", "higher")
BUDGET_STATS: tuple[str, ...] = ("median", "p95", "p99")
DEFAULT_DIRECTION = "lower"
DEFAULT_BUDGET_STAT = "median"
# The one parser whose sample is a single number: a percentile budget needs the raw per-iteration samples that only
# the two benchmark harnesses export, so the line parser is refused with p95/p99 instead of never being evaluated.
LINE_PARSER = "line"
PERCENTILE_STATS: tuple[str, ...] = ("p95", "p99")

# The export flag each parser's program adds itself: an argv that already holds it is refused (part B).
EXPORT_FLAGS: dict[str, str] = {
    "pytest-benchmark": "--benchmark-json",
    "hyperfine": "--export-json",
}

# The keys of one entry, and of one step.
BENCHMARK_KEYS: tuple[str, ...] = (
    "name", "argv", "parser", "metric", "unit", "direction", "budget", "timeout", "needs_app", "project",
)
FLOW_KEYS: tuple[str, ...] = ("name", "start", "steps", "timeout", "project")
BUDGET_KEYS: tuple[str, ...] = ("stat", "value", "unit")
STEP_KEYS: tuple[str, ...] = ("goto", "click", "fill", "press", "expect_status")
FILL_KEYS: tuple[str, ...] = ("selector", "value")
PRESS_KEYS: tuple[str, ...] = ("selector", "key")

# The sentence the approval preview states, exactly as ADR 0017 §3 writes it.
SANDBOX_SENTENCE = (
    "The sandbox will execute these benchmarks and flows inside the project's runtime context."
)

_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_METRIC_RE = re.compile(r"^[A-Za-z0-9_.:/\[\]-]{1,128}$")


class BenchmarkDeclarationError(ValueError):
    """The owner's benchmarks cannot be read at all, or a repository file cannot be parsed."""


class _EntryRefused(Exception):
    """One entry is refused: the message is the reason, and the entry is never used."""


@dataclass(frozen=True)
class Budget:
    """A benchmark's budget: the statistic, the number and the unit it is expressed in."""

    stat: str
    value: float
    unit: str

    def as_record(self) -> dict[str, Any]:
        return {"stat": self.stat, "value": self.value, "unit": self.unit}


@dataclass(frozen=True)
class Benchmark:
    """One accepted benchmark declaration."""

    name: str
    argv: tuple[str, ...]
    parser: str
    metric: str
    unit: str
    direction: str
    timeout: int
    needs_app: bool
    source: str
    budget: Budget | None = None
    project: str | None = None

    def as_record(self) -> dict[str, Any]:
        """The benchmark as the read surfaces and the approval preview write it."""
        record: dict[str, Any] = {
            "name": self.name,
            "argv": list(self.argv),
            "parser": self.parser,
            "metric": self.metric,
            "unit": self.unit,
            "direction": self.direction,
            "timeout": self.timeout,
            "needs_app": self.needs_app,
            "source": self.source,
        }
        if self.budget is not None:
            record["budget"] = self.budget.as_record()
        if self.project:
            record["project"] = self.project
        return record


@dataclass(frozen=True)
class UiFlow:
    """One accepted UI flow declaration."""

    name: str
    start: str
    steps: tuple[dict[str, Any], ...]
    timeout: int
    source: str
    project: str | None = None

    def as_record(self) -> dict[str, Any]:
        """The flow as the read surfaces and the approval preview write it."""
        record: dict[str, Any] = {
            "name": self.name,
            "start": self.start,
            "steps": [dict(step) for step in self.steps],
            "timeout": self.timeout,
            "source": self.source,
        }
        if self.project:
            record["project"] = self.project
        return record


@dataclass
class BenchmarkSource:
    """One source's declarations, the entries it refused, and (for the repository) its approval state."""

    source: str
    benchmarks: list[Benchmark] = field(default_factory=list)
    ui_flows: list[UiFlow] = field(default_factory=list)
    refused: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    path: str | None = None
    sha256: str | None = None
    present: bool = False
    state: str = "absent"

    def records(self) -> list[dict[str, Any]]:
        return [entry.as_record() for entry in self.benchmarks]

    def flow_records(self) -> list[dict[str, Any]]:
        return [entry.as_record() for entry in self.ui_flows]


# --- the shared rules ------------------------------------------------------------------------------------------------

def has_control(value: Any) -> bool:
    """Whether a string holds a control or bidi character the terminal must never receive.

    ``rubrics.has_forbidden_control`` plus the tab and the newline it allows: a declaration is one line of a preview,
    so a tab or a newline in it would break the line the owner reads before approving.
    """
    text = str(value)
    return rubrics.has_forbidden_control(text) or "\t" in text or "\n" in text


def _refused(source: str, kind: str, index: int | None, name: str | None, reason: str) -> dict[str, Any]:
    """One refused entry, as the read surfaces and the approval preview list it."""
    return {"source": source, "kind": kind, "index": index, "name": name, "reason": reason}


def _report_name(entry: Any) -> str | None:
    """The name a refused entry is reported under, sanitized for the terminal."""
    raw = entry.get("name") if isinstance(entry, Mapping) else None
    if not isinstance(raw, str):
        return None
    return rubrics.sanitize_terminal_text(raw.strip()) or None


def _text(value: Any, *, where: str, limit: int, what: str = "value") -> str:
    """A non-empty single-line string of at most ``limit`` characters."""
    if not isinstance(value, str):
        raise _EntryRefused(f"{where}: {what} must be a string")
    text = value.strip()
    if not text:
        raise _EntryRefused(f"{where}: {what} is empty")
    if has_control(text):
        raise _EntryRefused(f"{where}: {what} contains a forbidden control character")
    if len(text) > limit:
        raise _EntryRefused(f"{where}: {what} is {len(text)} characters; at most {limit} are allowed")
    return text


def _relative_path(value: Any, *, where: str, what: str) -> str:
    """A relative, same-origin path: it starts with ``/``, has no ``//`` and no whitespace.

    A path that starts with ``/`` cannot name a scheme, so there is no scheme check: the protocol-relative ``//host``
    is the only scheme-shaped value left, and the ``//`` rule refuses it wherever it appears.
    """
    text = _text(value, where=where, limit=MAX_START_PATH, what=what)
    if not text.startswith("/"):
        raise _EntryRefused(f"{where}: {what} {text!r} must start with '/'")
    if text.startswith("//"):
        raise _EntryRefused(f"{where}: {what} {text!r} must not start with '//'")
    if "//" in text:
        raise _EntryRefused(f"{where}: {what} {text!r} must not hold '//'")
    if any(char.isspace() for char in text):
        raise _EntryRefused(f"{where}: {what} {text!r} must not hold whitespace")
    return text


def _selector(value: Any, *, where: str, what: str) -> str:
    """A CSS selector of at most :data:`MAX_SELECTOR` characters without control characters."""
    return _text(value, where=where, limit=MAX_SELECTOR, what=what)


def _project(value: Any, *, where: str) -> str:
    """The ``project`` key of an owner entry: required there, and refused in the repository file."""
    return _text(value, where=where, limit=rubrics.MAX_ID_CHARS, what="'project'")


def _timeout(value: Any, *, where: str, default: int, minimum: int, maximum: int) -> int:
    """A timeout in seconds: an integer in ``minimum..maximum``, ``default`` when it is missing."""
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise _EntryRefused(f"{where}: 'timeout' must be an integer number of seconds")
    if value < minimum or value > maximum:
        raise _EntryRefused(f"{where}: 'timeout' must be {minimum}..{maximum} seconds, not {value}")
    return int(value)


def _parse_budget(value: Any, *, where: str, unit: str) -> Budget:
    """The optional inline ``budget`` table of one benchmark."""
    if not isinstance(value, Mapping):
        raise _EntryRefused(f"{where}: 'budget' must be an inline table")
    for key in value:
        if str(key) not in BUDGET_KEYS:
            raise _EntryRefused(_refusal_reason(where, str(key)))
    raw_value = value.get("value")
    if isinstance(raw_value, bool) or not isinstance(raw_value, (int, float)):
        raise _EntryRefused(f"{where}: 'budget.value' must be a number")
    number = float(raw_value)
    if not math.isfinite(number) or number <= 0:
        raise _EntryRefused(f"{where}: 'budget.value' must be a positive finite number")
    stat = value.get("stat", DEFAULT_BUDGET_STAT)
    if not isinstance(stat, str) or stat not in BUDGET_STATS:
        raise _EntryRefused(f"{where}: 'budget.stat' must be one of {', '.join(BUDGET_STATS)}")
    budget_unit = value.get("unit")
    if not isinstance(budget_unit, str) or budget_unit not in UNITS:
        raise _EntryRefused(f"{where}: 'budget.unit' must be one of {', '.join(UNITS)}")
    if not same_kind(unit, budget_unit):
        raise _EntryRefused(
            f"{where}: 'budget.unit' {budget_unit!r} is not the same kind as the metric's unit {unit!r}"
        )
    return Budget(stat=stat, value=number, unit=budget_unit)


def _refusal_reason(where: str, key: str) -> str:
    """Why an unknown key is refused: a declaration may only name what the program runs (ADR 0014 §6)."""
    return rubrics._refusal_reason(where, key)


def _parse_argv(value: Any, *, where: str, parser: str) -> tuple[str, ...]:
    """The argv of one benchmark, validated by the runtime command rules and without the export flag."""
    if not isinstance(value, list) or not value:
        raise _EntryRefused(f"{where}: 'argv' must be a non-empty array of strings")
    if not all(isinstance(item, str) for item in value):
        raise _EntryRefused(f"{where}: 'argv' entries must be strings")
    try:
        argv = validate_command_argv(value)
    except RuntimeSourceError as exc:
        raise _EntryRefused(f"{where}: 'argv' is refused: {exc}") from exc
    flag = EXPORT_FLAGS.get(parser)
    if flag is not None:
        for token in argv:
            if token == flag or token.startswith(flag + "="):
                raise _EntryRefused(
                    f"{where}: 'argv' already holds {flag}; the measurement adds it itself"
                )
    return tuple(argv)


# --- one entry -------------------------------------------------------------------------------------------------------

def _parse_benchmark(
    entry: Any, *, source: str, index: int, seen: set[tuple[str | None, str]], refused: list[dict[str, Any]]
) -> Benchmark | None:
    """One ``[[benchmarks]]`` entry, or ``None`` when it is refused (and reported in ``refused``)."""
    where = f"benchmarks[{index}]"
    if not isinstance(entry, Mapping):
        refused.append(_refused(source, "benchmark", index, None, f"{where} must be a table"))
        return None
    report_name = _report_name(entry)
    try:
        for key in entry:
            if str(key) not in BENCHMARK_KEYS:
                raise _EntryRefused(_refusal_reason(where, str(key)))
        if source == rubrics.REPOSITORY_SOURCE and "project" in entry:
            raise _EntryRefused(
                f"{where}: 'project' is refused in the repository file; only the owner's configuration scopes an "
                "entry to a project"
            )
        name = _text(entry.get("name"), where=where, limit=64, what="'name'")
        if not _NAME_RE.match(name):
            raise _EntryRefused(
                f"{where}: the name {name!r} must be 1-64 characters of [A-Za-z0-9_.-]"
            )
        parser = entry.get("parser")
        if not isinstance(parser, str) or parser not in PARSERS:
            raise _EntryRefused(f"{where}: 'parser' must be one of {', '.join(PARSERS)}")
        argv = _parse_argv(entry.get("argv"), where=where, parser=parser)
        metric = entry.get("metric")
        if not isinstance(metric, str) or not _METRIC_RE.match(metric):
            raise _EntryRefused(
                f"{where}: 'metric' must be 1-128 characters of [A-Za-z0-9_.:/[]-]"
            )
        unit = entry.get("unit")
        if not isinstance(unit, str) or unit not in UNITS:
            raise _EntryRefused(f"{where}: 'unit' must be one of {', '.join(UNITS)}")
        direction = entry.get("direction", DEFAULT_DIRECTION)
        if not isinstance(direction, str) or direction not in DIRECTIONS:
            raise _EntryRefused(f"{where}: 'direction' must be one of {', '.join(DIRECTIONS)}")
        budget = None
        if entry.get("budget") is not None:
            budget = _parse_budget(entry.get("budget"), where=where, unit=unit)
            if parser == LINE_PARSER and budget.stat in PERCENTILE_STATS:
                raise _EntryRefused(
                    f"{where}: the 'line' parser reports one number and no raw samples, so a {budget.stat} budget "
                    f"cannot be evaluated; use stat 'median', or the pytest-benchmark or hyperfine parser"
                )
        timeout = _timeout(
            entry.get("timeout"),
            where=where,
            default=DEFAULT_TIMEOUT_SECONDS,
            minimum=MIN_TIMEOUT_SECONDS,
            maximum=MAX_TIMEOUT_SECONDS,
        )
        needs_app = entry.get("needs_app", False)
        if not isinstance(needs_app, bool):
            raise _EntryRefused(f"{where}: 'needs_app' must be true or false")
        project = _project(entry.get("project"), where=where) if source == rubrics.USER_SOURCE else None
        if (project, name) in seen:
            raise _EntryRefused(f"{where}: the name {name!r} is used twice{_for_project(project)}")
    except _EntryRefused as exc:
        refused.append(_refused(source, "benchmark", index, report_name, str(exc)))
        return None
    seen.add((project, name))
    return Benchmark(
        name=name,
        argv=argv,
        parser=parser,
        metric=metric,
        unit=unit,
        direction=direction,
        timeout=timeout,
        needs_app=needs_app,
        source=source,
        budget=budget,
        project=project,
    )


def _parse_step(entry: Any, *, where: str) -> dict[str, Any]:
    """One step of a UI flow: exactly one of ``goto``, ``click``, ``fill``, ``press`` and ``expect_status``."""
    if not isinstance(entry, Mapping):
        raise _EntryRefused(f"{where} must be a table")
    for key in entry:
        if str(key) not in STEP_KEYS:
            raise _EntryRefused(_refusal_reason(where, str(key)))
    present = [key for key in STEP_KEYS if key in entry]
    if len(present) != 1:
        raise _EntryRefused(
            f"{where} must hold exactly one of {', '.join(STEP_KEYS)}; it holds {len(present)}"
        )
    key = present[0]
    value = entry[key]
    if key == "goto":
        return {"goto": _relative_path(value, where=where, what="'goto'")}
    if key == "click":
        return {"click": _selector(value, where=where, what="'click'")}
    if key == "press":
        if not isinstance(value, Mapping):
            raise _EntryRefused(f"{where}: 'press' must be an inline table")
        for inner in value:
            if str(inner) not in PRESS_KEYS:
                raise _EntryRefused(_refusal_reason(f"{where}.press", str(inner)))
        selector = _selector(value.get("selector"), where=f"{where}.press", what="'selector'")
        press_key = _text(value.get("key"), where=f"{where}.press", limit=MAX_KEY_CHARS, what="'key'")
        return {"press": {"selector": selector, "key": press_key}}
    if key == "fill":
        if not isinstance(value, Mapping):
            raise _EntryRefused(f"{where}: 'fill' must be an inline table")
        for inner in value:
            if str(inner) not in FILL_KEYS:
                raise _EntryRefused(_refusal_reason(f"{where}.fill", str(inner)))
        selector = _selector(value.get("selector"), where=f"{where}.fill", what="'selector'")
        raw = value.get("value")
        if not isinstance(raw, str):
            raise _EntryRefused(f"{where}.fill: 'value' must be a string")
        if has_control(raw):
            raise _EntryRefused(f"{where}.fill: 'value' contains a forbidden control character")
        if len(raw) > MAX_FILL_VALUE:
            raise _EntryRefused(
                f"{where}.fill: 'value' is {len(raw)} characters; at most {MAX_FILL_VALUE} are allowed"
            )
        reason = credential_reason(raw)
        if reason is not None:
            raise _EntryRefused(f"{where}.fill: 'value' is refused: {reason}")
        return {"fill": {"selector": selector, "value": raw}}
    status = value
    if isinstance(status, bool) or not isinstance(status, int) or status < 100 or status > 599:
        raise _EntryRefused(f"{where}: 'expect_status' must be an integer 100..599")
    return {"expect_status": int(status)}


def _parse_flow(
    entry: Any, *, source: str, index: int, seen: set[tuple[str | None, str]], refused: list[dict[str, Any]]
) -> UiFlow | None:
    """One ``[[ui_flows]]`` entry, or ``None`` when it is refused (and reported in ``refused``)."""
    where = f"ui_flows[{index}]"
    if not isinstance(entry, Mapping):
        refused.append(_refused(source, "ui_flow", index, None, f"{where} must be a table"))
        return None
    report_name = _report_name(entry)
    try:
        for key in entry:
            if str(key) not in FLOW_KEYS:
                raise _EntryRefused(_refusal_reason(where, str(key)))
        if source == rubrics.REPOSITORY_SOURCE and "project" in entry:
            raise _EntryRefused(
                f"{where}: 'project' is refused in the repository file; only the owner's configuration scopes an "
                "entry to a project"
            )
        name = _text(entry.get("name"), where=where, limit=64, what="'name'")
        if not _NAME_RE.match(name):
            raise _EntryRefused(
                f"{where}: the name {name!r} must be 1-64 characters of [A-Za-z0-9_.-]"
            )
        start = _relative_path(entry.get("start"), where=where, what="'start'")
        raw_steps = entry.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise _EntryRefused(f"{where}: 'steps' must be a non-empty array of tables")
        if len(raw_steps) > MAX_STEPS:
            raise _EntryRefused(
                f"{where}: 'steps' has {len(raw_steps)} entries; at most {MAX_STEPS} are allowed"
            )
        steps = tuple(
            _parse_step(step, where=f"{where}.steps[{position}]")
            for position, step in enumerate(raw_steps)
        )
        timeout = _timeout(
            entry.get("timeout"),
            where=where,
            default=DEFAULT_FLOW_TIMEOUT_SECONDS,
            minimum=MIN_FLOW_TIMEOUT_SECONDS,
            maximum=MAX_FLOW_TIMEOUT_SECONDS,
        )
        project = _project(entry.get("project"), where=where) if source == rubrics.USER_SOURCE else None
        if (project, name) in seen:
            raise _EntryRefused(f"{where}: the name {name!r} is used twice{_for_project(project)}")
    except _EntryRefused as exc:
        refused.append(_refused(source, "ui_flow", index, report_name, str(exc)))
        return None
    seen.add((project, name))
    return UiFlow(
        name=name,
        start=start,
        steps=steps,
        timeout=timeout,
        source=source,
        project=project,
    )


def _for_project(project: str | None) -> str:
    """The duplicate's scope in a refusal: names are unique per project in the owner's configuration."""
    return f" for project {project!r}" if project else ""


# --- one document ----------------------------------------------------------------------------------------------------

def parse_benchmarks(
    data: Any, *, source: str, path: str | None = None, sha256: str | None = None
) -> BenchmarkSource:
    """One parsed TOML document as a :class:`BenchmarkSource`, validated (ADR 0017 §3).

    A refused entry is reported in ``refused`` and never used; the rest of the document is still used. A document
    that is not a table, whose ``benchmarks`` or ``ui_flows`` is not an array, or that carries more than
    :data:`MAX_BENCHMARKS` / :data:`MAX_UI_FLOWS` entries is reported in ``error`` and not used at all.
    """
    result = BenchmarkSource(source=source, path=path, sha256=sha256)
    if not isinstance(data, Mapping):
        result.error = "the file is not a TOML table"
        return result
    for key, limit, label in (
        ("benchmarks", MAX_BENCHMARKS, "benchmarks"),
        ("ui_flows", MAX_UI_FLOWS, "ui_flows"),
    ):
        entries = data.get(key, [])
        if not isinstance(entries, list):
            result.error = f"'{key}' must be an array of [[{key}]] tables"
            return result
        if source == rubrics.USER_SOURCE:
            per_project = Counter(
                str(entry.get("project")) for entry in entries if isinstance(entry, Mapping)
            )
            crowded = sorted(project for project, count in per_project.items() if count > limit)
            if crowded:
                result.error = (
                    f"the configuration has more than {limit} {label} for project {crowded[0]!r}; "
                    f"at most {limit} per project are allowed"
                )
                return result
        elif len(entries) > limit:
            result.error = f"the file has {len(entries)} {label}; at most {limit} are allowed"
            return result
    seen_benchmarks: set[tuple[str | None, str]] = set()
    for index, entry in enumerate(data.get("benchmarks", [])):
        benchmark = _parse_benchmark(
            entry, source=source, index=index, seen=seen_benchmarks, refused=result.refused
        )
        if benchmark is not None:
            result.benchmarks.append(benchmark)
    seen_flows: set[tuple[str | None, str]] = set()
    for index, entry in enumerate(data.get("ui_flows", [])):
        flow = _parse_flow(entry, source=source, index=index, seen=seen_flows, refused=result.refused)
        if flow is not None:
            result.ui_flows.append(flow)
    if source == rubrics.USER_SOURCE:
        # The owner's own configuration is trusted: it is never pending, changed or approved.
        result.state = "trusted"
    return result


def load_user_benchmarks(config: Mapping[str, Any] | None = None) -> BenchmarkSource:
    """The owner's ``[[benchmarks]]`` and ``[[ui_flows]]`` from ``config.toml``, validated.

    They are trusted and always used, so no approval is involved; they are still validated, and a refused entry is
    reported and not applied. An unreadable configuration file raises :class:`BenchmarkDeclarationError`, like every
    other setting that cannot be read.
    """
    from agi_maestro import paths

    if config is None:
        try:
            config = paths.load_config()
        except paths.ConfigError as exc:
            raise BenchmarkDeclarationError(
                f"The configuration file cannot be read, so its benchmarks cannot be used: {exc}"
            ) from exc
    return parse_benchmarks(config, source=rubrics.USER_SOURCE)


def load_repository_benchmarks(repo: Path, *, approved_hash: str | None = None) -> BenchmarkSource:
    """The repository's ``[[benchmarks]]`` and ``[[ui_flows]]``, parsed and validated, with their approval state.

    This never raises: a file that does not parse, is too large or cannot be read is reported in ``error`` and not
    used, and ``state`` says whether the owner approved the file that is there now. The state is the rubrics' own
    (:func:`agi_maestro.rubrics.repository_file_state`), because the same pin approves both.
    """
    data, present, digest, error = rubrics.read_repository_document(Path(repo))
    path = str(Path(repo) / rubrics.RUBRICS_FILE)
    if error is not None:
        source = BenchmarkSource(
            source=rubrics.REPOSITORY_SOURCE, path=path, sha256=digest, present=present, error=error
        )
        source.state = rubrics.repository_file_state(
            present=present, sha256=digest, approved_hash=approved_hash
        )
        return source
    if data is None:
        return BenchmarkSource(source=rubrics.REPOSITORY_SOURCE, path=path, present=False, state="absent")
    source = parse_benchmarks(data, source=rubrics.REPOSITORY_SOURCE, path=path, sha256=digest)
    source.present = True
    source.state = rubrics.repository_file_state(
        present=True, sha256=digest, approved_hash=approved_hash
    )
    return source


def _source_summary(source: BenchmarkSource) -> dict[str, Any]:
    """One source's counts, its refusals and (for the repository) its approval state."""
    return {
        "path": source.path,
        "hash": source.sha256,
        "state": source.state,
        "error": source.error,
        "benchmarks": len(source.benchmarks),
        "ui_flows": len(source.ui_flows),
        "refused": len(source.refused),
    }


def resolve_benchmarks(
    project_key: str,
    *,
    config: Mapping[str, Any] | None,
    repo_path: Path | str | None,
    approved_hash: str | None,
) -> dict[str, Any]:
    """Both sources resolved for one project: the entries, the refusals and the repository's state.

    The single builder of the read surfaces (ADR 0017 §3). The repository's entries are used only while the owner's
    approval matches the file that is there now; an owner entry overrides a repository entry of the same ``name``.
    Every record carries the ``source`` it came from. The entries are sorted by name, which is the order the read
    surfaces show; :func:`resolve_benchmarks_ordered` is the same document in declaration order.
    """
    user, repository = _sources(config=config, repo_path=repo_path, approved_hash=approved_hash)
    benchmarks = sorted(
        _declared_benchmarks(user, repository, project_key), key=lambda entry: entry.name
    )
    flows = sorted(_declared_flows(user, repository, project_key), key=lambda entry: entry.name)
    return _resolved_document(project_key, user, repository, benchmarks, flows)


def resolve_benchmarks_ordered(
    project_key: str,
    *,
    config: Mapping[str, Any] | None,
    repo_path: Path | str | None,
    approved_hash: str | None,
) -> dict[str, Any]:
    """The same document as :func:`resolve_benchmarks`, with the entries in declaration order.

    The owner's entries come first, in the order the owner wrote them, then the repository's, in the order the file
    declares them; an owner entry still overrides a repository entry of the same ``name``. The measurement uses this
    order (ADR 0017 §3, "Measure each benchmark in declaration order"), while the read surfaces keep
    :func:`resolve_benchmarks`'s alphabetical one.
    """
    user, repository = _sources(config=config, repo_path=repo_path, approved_hash=approved_hash)
    return _resolved_document(
        project_key,
        user,
        repository,
        _declared_benchmarks(user, repository, project_key),
        _declared_flows(user, repository, project_key),
    )


def _sources(
    *, config: Mapping[str, Any] | None, repo_path: Path | str | None, approved_hash: str | None
) -> tuple[BenchmarkSource, BenchmarkSource]:
    """The owner's source and the repository's, the repository's carrying its approval state."""
    user = load_user_benchmarks(config)
    repository = (
        load_repository_benchmarks(Path(repo_path), approved_hash=approved_hash)
        if repo_path is not None and str(repo_path).strip()
        else BenchmarkSource(source=rubrics.REPOSITORY_SOURCE, state="absent")
    )
    return user, repository


def _declared_benchmarks(
    user: BenchmarkSource, repository: BenchmarkSource, project_key: str
) -> list[Benchmark]:
    """The benchmarks in declaration order: the owner's entries in their order, then the repository's.

    An owner entry overrides a repository entry of the same ``name``, so the repository's entry of that name is
    dropped where it stands and the owner's keeps its own place.
    """
    ordered: list[Benchmark] = []
    seen: set[str] = set()
    for benchmark in user.benchmarks:
        if benchmark.project and benchmark.project != project_key:
            continue
        if benchmark.name in seen:
            continue
        ordered.append(benchmark)
        seen.add(benchmark.name)
    if repository.state == "approved":
        for benchmark in repository.benchmarks:
            if benchmark.name in seen:
                continue
            ordered.append(benchmark)
            seen.add(benchmark.name)
    return ordered


def _declared_flows(
    user: BenchmarkSource, repository: BenchmarkSource, project_key: str
) -> list[UiFlow]:
    """The UI flows in declaration order, with the same override rule as :func:`_declared_benchmarks`."""
    ordered: list[UiFlow] = []
    seen: set[str] = set()
    for flow in user.ui_flows:
        if flow.project and flow.project != project_key:
            continue
        if flow.name in seen:
            continue
        ordered.append(flow)
        seen.add(flow.name)
    if repository.state == "approved":
        for flow in repository.ui_flows:
            if flow.name in seen:
                continue
            ordered.append(flow)
            seen.add(flow.name)
    return ordered


def _resolved_document(
    project_key: str,
    user: BenchmarkSource,
    repository: BenchmarkSource,
    benchmarks: Sequence[Benchmark],
    flows: Sequence[UiFlow],
) -> dict[str, Any]:
    """The one document both accessors return, from the entries in the order they are given."""
    return {
        "project_key": project_key,
        "benchmarks": [entry.as_record() for entry in benchmarks],
        "ui_flows": [entry.as_record() for entry in flows],
        "refused": [*user.refused, *repository.refused],
        "repository_state": repository.state,
        "sources": {
            rubrics.USER_SOURCE: _source_summary(user),
            rubrics.REPOSITORY_SOURCE: _source_summary(repository),
        },
    }


def preview_lines(source: BenchmarkSource) -> list[str]:
    """The approval preview's lines: every benchmark's argv and every flow's steps (ADR 0017 §3).

    A source whose document is an error says so first: the owner must see that nothing of it is used before approving
    the file. The caller prints them through its own progress channel, so under ``--json`` they stay on stderr.
    Control and bidi characters are replaced with ``?`` before display.
    """
    lines: list[str] = []
    if source.error:
        lines.append(f"not used: {source.error}")
    lines.append(f"Benchmarks ({len(source.benchmarks)}):")
    if not source.benchmarks:
        lines.append("  none")
    for benchmark in source.benchmarks:
        budget = ""
        if benchmark.budget is not None:
            budget = (
                f" budget {benchmark.budget.stat} {benchmark.budget.value:g} {benchmark.budget.unit}"
            )
        lines.append(
            f"  {benchmark.name} [{benchmark.parser} {benchmark.metric} {benchmark.unit} "
            f"{benchmark.direction}{budget}] argv: {' '.join(benchmark.argv)}"
        )
    lines.append(f"UI flows ({len(source.ui_flows)}):")
    if not source.ui_flows:
        lines.append("  none")
    for flow in source.ui_flows:
        steps = "; ".join(step_text(step) for step in flow.steps)
        lines.append(f"  {flow.name}: {flow.start} -> {steps}")
    for entry in source.refused:
        lines.append(f"  REFUSED {entry.get('kind')} {entry.get('name') or '(no name)'}: {entry.get('reason')}")
    lines.append(SANDBOX_SENTENCE)
    return [rubrics.sanitize_terminal_text(line) for line in lines]


def step_text(step: Mapping[str, Any]) -> str:
    """One step of a flow as the preview writes it."""
    if "goto" in step:
        return f"goto {step['goto']}"
    if "click" in step:
        return f"click {step['click']}"
    if "fill" in step:
        return f"fill {step['fill']['selector']}"
    if "press" in step:
        return f"press {step['press']['selector']} {step['press']['key']}"
    return f"expect_status {step['expect_status']}"


__all__ = [
    "BENCHMARK_KEYS",
    "BUDGET_KEYS",
    "BUDGET_STATS",
    "Benchmark",
    "BenchmarkDeclarationError",
    "BenchmarkSource",
    "Budget",
    "DEFAULT_BUDGET_STAT",
    "DEFAULT_DIRECTION",
    "DEFAULT_FLOW_TIMEOUT_SECONDS",
    "DEFAULT_TIMEOUT_SECONDS",
    "DIRECTIONS",
    "EXPORT_FLAGS",
    "FLOW_KEYS",
    "MAX_BENCHMARKS",
    "MAX_FLOW_TIMEOUT_SECONDS",
    "MAX_KEY_CHARS",
    "MAX_SELECTOR",
    "MAX_START_PATH",
    "MAX_STEPS",
    "MAX_TIMEOUT_SECONDS",
    "MAX_UI_FLOWS",
    "MIN_FLOW_TIMEOUT_SECONDS",
    "MIN_TIMEOUT_SECONDS",
    "OTHER_UNITS",
    "PARSERS",
    "SANDBOX_SENTENCE",
    "STEP_KEYS",
    "TIME_UNITS",
    "UNITS",
    "UiFlow",
    "has_control",
    "load_repository_benchmarks",
    "load_user_benchmarks",
    "parse_benchmarks",
    "preview_lines",
    "resolve_benchmarks",
    "resolve_benchmarks_ordered",
    "same_kind",
    "step_text",
]
