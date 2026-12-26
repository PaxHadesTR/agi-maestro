"""The result parsers (ADR 0017 §3).

Three parsers, each read by a fixed extraction path:

- ``pytest-benchmark``: the JSON report the program writes with ``--benchmark-json``. The benchmark whose ``name`` or
  ``fullname`` equals the declared ``metric`` is the one measured (exactly one, or the error names the count); the
  value is ``stats.median`` in seconds and the raw samples are ``stats.data`` when the report carries them.
- ``hyperfine``: the JSON export the program writes with ``--export-json``. The result whose ``command`` equals the
  declared ``metric`` is the one measured; the value is ``median`` in seconds and the raw samples are ``times``.
- ``line``: the last line of the program's output that reads ``<metric> <number> <unit>`` for the declared metric and
  unit.

**Units.** ``pytest-benchmark`` and ``hyperfine`` report seconds, so the value is converted into the declared unit,
and only between time units: a non-time unit is refused. ``line`` already carries the declared unit.

**Bounds.** The result file and the output are each at most :data:`MAX_RESULT_BYTES`. Anything malformed raises
:class:`BenchmarkParseError` with the reason: a document that is not JSON, a missing array, a value that is not a
finite number, or a metric that matches no entry or several. NaN and infinity are errors; zero and negative values are
returned as they are, because the statistics decide what they mean (ADR 0017 §3, rule 1).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Any, Mapping

from agi_maestro.benchmarks.units import from_seconds

# The bound on every input: a result file or an output larger than this is refused, never read.
MAX_RESULT_BYTES = 4 * 1024 * 1024

PARSERS: tuple[str, ...] = ("pytest-benchmark", "hyperfine", "line")

# A JSON number, as the `line` parser's pattern accepts it.
_NUMBER = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"


class BenchmarkParseError(ValueError):
    """A benchmark's result cannot be read; the message is the reason."""


@dataclass(frozen=True)
class ParsedSample:
    """One parsed measurement: the value in the declared unit, and the per-iteration values when there are any."""

    value: float
    raw: tuple[float, ...] = ()

    def as_record(self) -> dict[str, Any]:
        return {"value": self.value, "raw": list(self.raw)}


def _bounded_bytes(data: bytes, what: str) -> bytes:
    if len(data) > MAX_RESULT_BYTES:
        raise BenchmarkParseError(f"{what} is larger than {MAX_RESULT_BYTES} bytes")
    return data


def _bounded_text(text: str, what: str) -> str:
    if len(text.encode("utf-8", "replace")) > MAX_RESULT_BYTES:
        raise BenchmarkParseError(f"{what} is larger than {MAX_RESULT_BYTES} bytes")
    return text


def _number(value: Any, what: str) -> float:
    """One finite number; a boolean, a string, NaN and infinity are all refused."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise BenchmarkParseError(f"{what} is not a number")
    number = float(value)
    if not math.isfinite(number):
        raise BenchmarkParseError(f"{what} is not a finite number")
    return number


def _json_document(result_file: bytes | None, *, parser: str) -> Mapping[str, Any]:
    """The result file as a JSON object, bounded and decoded."""
    if result_file is None:
        raise BenchmarkParseError(f"the {parser} parser needs the result file, and none was given")
    data = _bounded_bytes(bytes(result_file), f"the {parser} result file")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BenchmarkParseError(f"the {parser} result file is not UTF-8") from exc
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise BenchmarkParseError(f"the {parser} result file is not JSON") from exc
    if not isinstance(document, Mapping):
        raise BenchmarkParseError(f"the {parser} result file is not a JSON object")
    return document


def _in_unit(value: float, unit: str, what: str) -> float:
    """A number of seconds in the declared unit; a non-time unit is refused."""
    try:
        return from_seconds(value, unit)
    except ValueError as exc:
        raise BenchmarkParseError(f"{what}: {exc}") from exc


def _pytest_benchmark(metric: str, unit: str, result_file: bytes | None) -> ParsedSample:
    """The ``pytest-benchmark`` JSON report: the one benchmark named ``metric``, its median and its raw samples."""
    document = _json_document(result_file, parser="pytest-benchmark")
    entries = document.get("benchmarks")
    if not isinstance(entries, list):
        raise BenchmarkParseError("the pytest-benchmark report has no 'benchmarks' array")
    matches = [
        entry
        for entry in entries
        if isinstance(entry, Mapping)
        and (entry.get("name") == metric or entry.get("fullname") == metric)
    ]
    if len(matches) != 1:
        raise BenchmarkParseError(
            f"the pytest-benchmark report has {len(matches)} benchmarks named {metric!r}; exactly one is required"
        )
    stats = matches[0].get("stats")
    if not isinstance(stats, Mapping):
        raise BenchmarkParseError(f"the benchmark {metric!r} has no 'stats' object")
    value = _in_unit(_number(stats.get("median"), f"the median of {metric!r}"), unit, "the median")
    raw: tuple[float, ...] = ()
    data = stats.get("data")
    if isinstance(data, list):
        raw = tuple(
            _in_unit(_number(item, f"a sample of {metric!r}"), unit, "a sample") for item in data
        )
    return ParsedSample(value=value, raw=raw)


def _hyperfine(metric: str, unit: str, result_file: bytes | None) -> ParsedSample:
    """The ``hyperfine`` JSON export: the one result whose ``command`` is ``metric``, its median and its times."""
    document = _json_document(result_file, parser="hyperfine")
    entries = document.get("results")
    if not isinstance(entries, list):
        raise BenchmarkParseError("the hyperfine export has no 'results' array")
    matches = [
        entry for entry in entries if isinstance(entry, Mapping) and entry.get("command") == metric
    ]
    if len(matches) != 1:
        raise BenchmarkParseError(
            f"the hyperfine export has {len(matches)} results for the command {metric!r}; exactly one is required"
        )
    value = _in_unit(_number(matches[0].get("median"), f"the median of {metric!r}"), unit, "the median")
    raw: tuple[float, ...] = ()
    times = matches[0].get("times")
    if isinstance(times, list):
        raw = tuple(
            _in_unit(_number(item, f"a time of {metric!r}"), unit, "a time") for item in times
        )
    return ParsedSample(value=value, raw=raw)


def _line(metric: str, unit: str, stdout: str) -> ParsedSample:
    """The last line of the output that reads ``<metric> <number> <unit>``."""
    text = _bounded_text(str(stdout or ""), "the benchmark's output")
    pattern = re.compile(rf"^\s*{re.escape(metric)}\s+({_NUMBER})\s+{re.escape(unit)}\s*$")
    found: str | None = None
    for line in text.splitlines():
        match = pattern.match(line)
        if match is not None:
            found = match.group(1)
    if found is None:
        raise BenchmarkParseError(
            f"no line of the output reads {metric!r} <number> {unit!r}"
        )
    return ParsedSample(value=_number(float(found), f"the value of {metric!r}"), raw=())


def parse_result(
    parser: str,
    *,
    metric: str,
    unit: str,
    stdout: str,
    result_file: bytes | None,
) -> ParsedSample:
    """One benchmark's result, parsed by ``parser`` into the declared ``unit`` (ADR 0017 §3).

    ``result_file`` is the JSON document the program wrote (``pytest-benchmark`` and ``hyperfine``); ``stdout`` is the
    program's output (``line``). Anything malformed raises :class:`BenchmarkParseError`.
    """
    name = str(parser or "")
    if name not in PARSERS:
        raise BenchmarkParseError(f"unknown parser {parser!r}; known parsers: {', '.join(PARSERS)}")
    if not isinstance(metric, str) or not metric:
        raise BenchmarkParseError("a metric is required")
    if not isinstance(unit, str) or not unit:
        raise BenchmarkParseError("a unit is required")
    _bounded_text(str(stdout or ""), "the benchmark's output")
    if name == "pytest-benchmark":
        return _pytest_benchmark(metric, unit, result_file)
    if name == "hyperfine":
        return _hyperfine(metric, unit, result_file)
    return _line(metric, unit, stdout)


__all__ = [
    "MAX_RESULT_BYTES",
    "PARSERS",
    "BenchmarkParseError",
    "ParsedSample",
    "parse_result",
]
