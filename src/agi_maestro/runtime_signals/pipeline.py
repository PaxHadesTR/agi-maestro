"""In-memory runtime log pipeline: parse, filter, scrub, fingerprint and map frames (ADR 0016 §3).

Raw log lines exist only in memory during a pull and are never written to disk, temp files, reports, the event log
or transcripts. Only deduplicated, scrubbed signatures are returned for storage in ``runtime_signatures``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from agi_maestro import redaction

DEFAULT_WINDOW_HOURS = 24
MAX_TEMPLATE_CHARS = 500
MAX_SAMPLE_CHARS = 300

# Levels kept by the pipeline (warnings and errors).
_KEEP_LEVELS: frozenset[str] = frozenset({
    "WARN",
    "WARNING",
    "ERROR",
    "ERR",
    "CRITICAL",
    "CRIT",
    "FATAL",
    "PANIC",
    "ALERT",
    "EMERG",
    "EMERGENCY",
})

# Plain-text level detection.
_PLAIN_LEVEL_RE = re.compile(
    r"(?i)(?:^|[\s\[(|:])(?P<level>TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|ERR|CRITICAL|CRIT|FATAL|PANIC|ALERT|EMERG)(?:[\s\])|:]|$)"
)
_ERROR_MARKER_RE = re.compile(
    r"(?:\b[A-Z][A-Za-z0-9_]*(?:Error|Exception|Panic)\b:|Traceback \(most recent call last\):)"
)

# Timestamp extraction (ISO-8601 / RFC3339 / Python logging format).
_ISO_TS_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?)"
)

# logfmt token matcher: key=value or key="quoted value"
_LOGFMT_TOKEN_RE = re.compile(
    r"""(?P<key>[A-Za-z_][A-Za-z0-9_.-]*)=(?P<val>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s]+)"""
)

# Stack frame matchers.
_PY_TRACEBACK_START = "Traceback (most recent call last):"
_PY_FRAME_RE = re.compile(r'^\s*File "(?P<path>[^"]+)", line (?P<line>\d+)(?:, in (?P<func>[^\r\n]+))?')
_JS_FRAME_RE = re.compile(
    r"^\s*at\s+(?:(?P<func>[^\s(]+)\s+\((?P<path1>[^():\r\n]+):(?P<line1>\d+)(?::\d+)?\)|(?P<path2>[^():\r\n]+):(?P<line2>\d+)(?::\d+)?)"
)
_JAVA_FRAME_RE = re.compile(
    r"^\s*at\s+(?P<func>[A-Za-z0-9_.$<>]+)\((?P<path>[A-Za-z0-9_.$/\\-]+):(?P<line>\d+)\)"
)
_DOTNET_FRAME_RE = re.compile(
    r"^\s*at\s+(?P<func>[^\r\n]+?)\s+in\s+(?P<path>[^\r\n:]+):line\s+(?P<line>\d+)"
)
_CAUSED_BY_RE = re.compile(r"^\s*(?:Caused by:|During handling of the above exception|The above exception was)")

# Personal data and secret scrubbing patterns (in addition to redaction.redact_text).
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
    re.S,
)
_SENSITIVE_FIELD_NAME_RE = re.compile(
    r"(?i)(?:^|[._-])(?:user(?:name|id|_id)?|session(?:id|_id)?|token|email|e_mail|mail|"
    r"ip(?:addr|address|_addr|_address)?|client_ip|remote_ip|remote_addr|forwarded_for|"
    r"phone(?:number|_number)?|mobile|ssn|password|passwd|pwd|secret|cookie|auth|credential|api[_-]?key)(?:$|[._-])"
)
_INLINE_SENSITIVE_KV_RE = re.compile(
    r"(?i)\b(?P<key>[A-Za-z0-9_.-]*(?:user(?:name|id|_id)?|session(?:id|_id)?|token|email|e_mail|"
    r"ip(?:addr|address|_addr|_address)?|client_ip|remote_ip|remote_addr|phone(?:number|_number)?|"
    r"password|passwd|pwd|secret|cookie|credential|api[_-]?key)[A-Za-z0-9_.-]*)"
    r"""(?P<sep>["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;\]})"'<>]+)"""
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_QUERY_RE = re.compile(r"((?:https?://[^\s\"'<>?]+|(?<=[\s\"'])/[A-Za-z0-9_./~%-]+))\?[^\s\"'<>#]+")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
# IPv6: either contains '::' with hex groups, or 4+ colon-separated hex groups (never matches HH:MM:SS timestamps).
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{0,4}|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4})(?![A-Za-z0-9:])"
)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-])?(?:\(\d{2,4}\)[\s.-]?|\d{2,4}[\s.-])\d{3,4}[\s.-]\d{3,4}(?!\w)"
)
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_LONG_HEX_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{16,}\b")
# Long base64 / opaque identifier: >=24 chars, has both a letter and a digit, no path slashes.
_LONG_BASE64_RE = re.compile(r"\b(?=[A-Za-z0-9+_-]*[A-Za-z])(?=[A-Za-z0-9+_-]*\d)[A-Za-z0-9+_-]{24,}={0,2}\b")

# Template mining patterns.
_LEADING_TS_RE = re.compile(
    r"^\s*(?:\[?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?\]?[\s,:-]*)+"
)
_QUOTED_STR_RE = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""")
# A number not glued to a preceding letter or digit: "159ms" becomes "<NUM>ms" and "key_7" becomes "key_<NUM>",
# while an identifier such as "sha256" keeps its digits.
_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9])\d+(?:\.\d+)?")
# An identifier-like token: 8 or more characters of letters, digits, '_' or '-', holding at least one letter and
# one digit (request ids, session keys, hashes with a prefix, planted canaries). It is data, never part of a
# template: "req_9f2c41ab77" becomes "<ID>", while words ("timeout") and short tokens ("utf8", "sha256") stay.
_IDENTIFIER_RE = re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-]))(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]+")


@dataclass(frozen=True)
class StackFrame:
    """One parsed stack frame before repo mapping."""

    path: str
    line: int
    func: str = ""
    style: str = "python"


@dataclass
class ExtractedSignature:
    """One deduplicated, scrubbed runtime signature ready for ``runtime_signatures``."""

    signature_hash: str
    template: str
    level: str
    count: int
    first_seen_at: str
    last_seen_at: str
    mapped_location: str | None = None
    sample: str | None = None


def _utc_sql_stamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _parse_timestamp(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = float(value)
        if ts > 1e12:
            ts = ts / 1000.0
        if 946684800 <= ts <= 4102444800:  # 2000..2100
            return datetime.fromtimestamp(ts, tz=timezone.utc)
        return None
    text = str(value).strip()
    if not text:
        return None
    match = _ISO_TS_RE.search(text)
    if not match:
        return None
    raw = match.group("ts").replace(",", ".").replace(" ", "T")
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    # Truncate nanoseconds to microseconds for datetime.fromisoformat.
    frac = re.search(r"\.(\d{7,9})", raw)
    if frac:
        raw = raw[: frac.start(1)] + frac.group(1)[:6] + raw[frac.end(1) :]
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalize_level(raw: Any) -> str | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        num = int(raw)
        if num >= 50:
            return "ERROR"
        if num >= 40:
            return "WARNING"
        return "INFO"
    text = str(raw).strip().upper()
    if not text:
        return None
    if text in ("WARN", "WARNING"):
        return "WARNING"
    if text in ("ERR", "ERROR"):
        return "ERROR"
    if text in ("CRIT", "CRITICAL", "FATAL", "PANIC", "ALERT", "EMERG", "EMERGENCY"):
        return "CRITICAL"
    return text


def _is_sensitive_field_name(name: str) -> bool:
    return bool(_SENSITIVE_FIELD_NAME_RE.search(str(name or "")))


def scrub_text(text: str | None) -> str:
    """Scrub secrets (via ``redaction.py``) and personal data from a log string."""
    if not text:
        return ""
    out = _PRIVATE_KEY_RE.sub(redaction.REDACTED, str(text))
    out = redaction.redact_text(out)
    out = _INLINE_SENSITIVE_KV_RE.sub(rf"\g<key>\g<sep>{redaction.REDACTED}", out)
    out = _URL_QUERY_RE.sub(r"\1?<QUERY>", out)
    out = _EMAIL_RE.sub("<EMAIL>", out)
    out = _UUID_RE.sub("<ID>", out)
    out = _IPV6_RE.sub("<IP>", out)
    out = _IPV4_RE.sub("<IP>", out)
    out = _PHONE_RE.sub("<PHONE>", out)
    out = _LONG_HEX_RE.sub("<HEX>", out)
    out = _LONG_BASE64_RE.sub("<TOKEN>", out)
    return out


def scrub_fields(fields: Mapping[str, Any]) -> dict[str, Any]:
    """Scrub structured log fields by field name first, then by value patterns."""
    cleaned: dict[str, Any] = {}
    for key, val in fields.items():
        name = str(key)
        if _is_sensitive_field_name(name):
            cleaned[name] = redaction.REDACTED
        elif isinstance(val, Mapping):
            cleaned[name] = scrub_fields(val)
        elif isinstance(val, list):
            cleaned[name] = [
                scrub_fields(item) if isinstance(item, Mapping) else scrub_text(str(item))
                for item in val
            ]
        elif val is None or isinstance(val, (bool, int, float)):
            cleaned[name] = val
        else:
            cleaned[name] = scrub_text(str(val))
    return cleaned


def extract_frames(lines: Iterable[str]) -> list[StackFrame]:
    """Extract Python, JS/Node, Java and .NET stack frames from log/traceback lines."""
    frames: list[StackFrame] = []
    for line in lines:
        m = _PY_FRAME_RE.match(line)
        if m:
            frames.append(StackFrame(
                path=m.group("path"),
                line=int(m.group("line")),
                func=(m.group("func") or "").strip(),
                style="python",
            ))
            continue
        m = _DOTNET_FRAME_RE.match(line)
        if m:
            frames.append(StackFrame(
                path=m.group("path").strip(),
                line=int(m.group("line")),
                func=m.group("func").strip(),
                style="dotnet",
            ))
            continue
        m = _JAVA_FRAME_RE.match(line)
        if m:
            frames.append(StackFrame(
                path=m.group("path").strip(),
                line=int(m.group("line")),
                func=m.group("func").strip(),
                style="java",
            ))
            continue
        m = _JS_FRAME_RE.match(line)
        if m:
            path = (m.group("path1") or m.group("path2") or "").strip()
            line_s = m.group("line1") or m.group("line2") or "0"
            if path and line_s.isdigit():
                frames.append(StackFrame(
                    path=path,
                    line=int(line_s),
                    func=(m.group("func") or "").strip(),
                    style="js",
                ))
    return frames


def map_frame_to_repo(frame: StackFrame, repo_path: Path | None) -> str | None:
    """Map one frame to a repo-relative ``path:line`` if the file exists inside ``repo_path``."""
    if repo_path is None or frame.line < 1:
        return None
    root = Path(repo_path).resolve()
    if not root.is_dir():
        return None

    raw = frame.path.strip()
    if not raw or raw.startswith("<"):
        return None
    if raw.startswith("file://"):
        raw = raw[len("file://") :]
        if re.match(r"^/[A-Za-z]:/", raw):
            raw = raw[1:]

    normalized = raw.replace("\\", "/")
    candidates: list[str] = []

    # 1. Exact path inside repo_path (handles absolute host paths matching root).
    try:
        as_path = Path(raw)
        if as_path.is_absolute():
            rel = as_path.resolve().relative_to(root)
            candidates.append(rel.as_posix())
    except (OSError, ValueError):
        pass

    # 2. Direct relative path (if not absolute).
    stripped = normalized.lstrip("/")
    if stripped:
        candidates.append(stripped)

    # 3. Progressive suffix stripping (handles container mount prefixes like /app/src/foo.py -> src/foo.py).
    parts = [p for p in stripped.split("/") if p and p != "."]
    for start in range(1, len(parts)):
        candidates.append("/".join(parts[start:]))

    seen: set[str] = set()
    for rel_cand in candidates:
        if not rel_cand or rel_cand in seen or ".." in rel_cand.split("/"):
            continue
        seen.add(rel_cand)
        full = (root / rel_cand)
        try:
            resolved = full.resolve()
            rel_posix = resolved.relative_to(root).as_posix()
        except (OSError, ValueError):
            continue
        if resolved.is_file():
            return f"{rel_posix}:{frame.line}"
    return None


def map_frames_to_repo(frames: list[StackFrame], repo_path: Path | None) -> str | None:
    """Return the most relevant repo-relative ``file:line`` from ``frames``, or ``None``."""
    if not frames or repo_path is None:
        return None
    # Python tracebacks list the crash site last; JS/Java/.NET list it first.
    ordered = list(reversed(frames)) if frames[0].style == "python" else frames
    for frame in ordered:
        mapped = map_frame_to_repo(frame, repo_path)
        if mapped is not None:
            return mapped
    return None


def mine_template(scrubbed: str) -> str:
    """Turn a scrubbed log line into a stable template by replacing dynamic literals with placeholders."""
    text = _LEADING_TS_RE.sub("", scrubbed).strip()
    # Replace quoted strings with <STR>.
    text = _QUOTED_STR_RE.sub("<STR>", text)
    # Replace identifier-like tokens with <ID> first, then numbers (also with a unit suffix) with <NUM>.
    text = _IDENTIFIER_RE.sub("<ID>", text)
    text = _NUMBER_RE.sub("<NUM>", text)
    text = " ".join(text.split())
    if len(text) > MAX_TEMPLATE_CHARS:
        text = text[: MAX_TEMPLATE_CHARS - 3] + "..."
    return text


def _parse_logfmt(line: str) -> dict[str, str] | None:
    matches = list(_LOGFMT_TOKEN_RE.finditer(line))
    if len(matches) < 2:
        return None
    # Require that logfmt tokens cover most of the line (not prose containing a=b c=d).
    covered = sum(m.end() - m.start() for m in matches)
    if covered < len(line.strip()) * 0.6:
        return None
    out: dict[str, str] = {}
    for m in matches:
        val = m.group("val")
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        out[m.group("key")] = val
    return out


def _parse_single_line(line: str) -> dict[str, Any]:
    """Parse one line as JSON, logfmt or plain text."""
    stripped = line.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, dict):
            level = None
            for k in ("level", "lvl", "severity", "log.level", "levelname"):
                if k in obj:
                    level = _normalize_level(obj[k])
                    break
            ts = None
            for k in ("timestamp", "ts", "time", "@timestamp", "datetime", "created_at"):
                if k in obj:
                    ts = _parse_timestamp(obj[k])
                    if ts is not None:
                        break
            msg = ""
            for k in ("message", "msg", "error", "err", "detail"):
                if obj.get(k):
                    msg = str(obj[k])
                    break
            stack = ""
            for k in ("stack", "stacktrace", "traceback", "exc_info", "stack_trace"):
                if obj.get(k):
                    stack = str(obj[k])
                    break
            return {
                "format": "json",
                "level": level,
                "timestamp": ts,
                "message": msg or stripped,
                "stack": stack,
                "fields": obj,
                "raw_lines": [line],
            }

    logfmt = _parse_logfmt(stripped)
    if logfmt is not None:
        level = None
        for k in ("level", "lvl", "severity"):
            if k in logfmt:
                level = _normalize_level(logfmt[k])
                break
        if level is None:
            # A logfmt line without a level field ("ERROR user=... msg=...") names its level as plain text.
            lvl_match = _PLAIN_LEVEL_RE.search(stripped)
            level = _normalize_level(lvl_match.group("level")) if lvl_match else None
        ts = None
        for k in ("ts", "time", "timestamp"):
            if k in logfmt:
                ts = _parse_timestamp(logfmt[k])
                if ts is not None:
                    break
        msg = logfmt.get("msg") or logfmt.get("message") or logfmt.get("error") or logfmt.get("err") or stripped
        return {
            "format": "logfmt",
            "level": level,
            "timestamp": ts,
            "message": msg,
            "stack": logfmt.get("stack") or logfmt.get("traceback") or "",
            "fields": logfmt,
            "raw_lines": [line],
        }

    # Plain text
    ts = _parse_timestamp(stripped[:64])
    lvl_match = _PLAIN_LEVEL_RE.search(stripped)
    level = _normalize_level(lvl_match.group("level")) if lvl_match else None
    if level is None and _ERROR_MARKER_RE.search(stripped):
        level = "ERROR"
    return {
        "format": "plain",
        "level": level,
        "timestamp": ts,
        "message": stripped,
        "stack": "",
        "fields": {},
        "raw_lines": [line],
    }


def _is_frame_line(line: str) -> bool:
    return bool(
        _PY_FRAME_RE.match(line)
        or _JS_FRAME_RE.match(line)
        or _JAVA_FRAME_RE.match(line)
        or _DOTNET_FRAME_RE.match(line)
        or _CAUSED_BY_RE.match(line)
    )


def _record_accepts_frames(record: list[str]) -> bool:
    """Whether a stack frame line may join ``record``: it starts a traceback or is at warning/error level.

    A frame line under an INFO line belongs to nothing: attaching it would turn the INFO line into an error
    signature, and the frame alone carries no level either.
    """
    if not record:
        return False
    if _PY_TRACEBACK_START in record[0]:
        return True
    level = _parse_single_line(record[0])["level"]
    return level is not None and level in _KEEP_LEVELS


def _group_records(lines: Iterable[str]) -> list[list[str]]:
    """Group multi-line stack traces into logical records while keeping single lines separate."""
    records: list[list[str]] = []
    in_py_tb = False
    current: list[str] = []

    def _flush() -> None:
        nonlocal current, in_py_tb
        if current:
            records.append(current)
            current = []
        in_py_tb = False

    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.strip():
            _flush()
            continue

        if _PY_TRACEBACK_START in line:
            _flush()
            in_py_tb = True
            current = [line]
            continue

        if in_py_tb:
            if line.startswith((" ", "\t")) or _PY_FRAME_RE.match(line) or _CAUSED_BY_RE.match(line):
                current.append(line)
                continue
            # Final exception line of Python traceback (e.g. "ValueError: bad input").
            current.append(line)
            _flush()
            continue

        if _is_frame_line(line):
            if records and _record_accepts_frames(records[-1]):
                records[-1].append(line)
            # A frame line with no traceback or warning/error record above it is dropped rather than turned into an
            # error signature of its own.
            continue

        records.append([line])

    _flush()
    return records


def _signature_hash(parts: list[str]) -> str:
    payload = "\n".join(parts).encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:32]


def process_log_lines(
    lines: Iterable[str],
    *,
    repo_path: Path | None = None,
    keep_samples: bool = False,
    window_hours: int = DEFAULT_WINDOW_HOURS,
    now: datetime | None = None,
) -> list[ExtractedSignature]:
    """Run the full in-memory pipeline over raw log lines and return deduplicated scrubbed signatures."""
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    cutoff = moment - timedelta(hours=int(window_hours))
    now_stamp = _utc_sql_stamp(moment)

    grouped = _group_records(lines)
    by_hash: dict[str, ExtractedSignature] = {}

    for block in grouped:
        first_line = block[0]
        is_tb = (_PY_TRACEBACK_START in first_line) or any(_is_frame_line(ln) for ln in block)
        parsed = _parse_single_line(first_line)

        ts = parsed["timestamp"]
        if ts is not None and ts < cutoff:
            continue

        level = parsed["level"]
        if not is_tb and (level is None or level not in _KEEP_LEVELS):
            # Also check if a structured JSON/logfmt entry carries a stack trace field.
            if not parsed["stack"]:
                continue
            level = "ERROR"
        if level is None or level not in _KEEP_LEVELS:
            level = "ERROR"

        # Collect stack lines from either the grouped block or a structured stack field.
        stack_lines: list[str] = list(block)
        if parsed["stack"]:
            stack_lines.extend(str(parsed["stack"]).splitlines())
        frames = extract_frames(stack_lines)
        mapped = map_frames_to_repo(frames, repo_path)

        # Scrub structured fields or raw text.
        if parsed["format"] in ("json", "logfmt") and parsed["fields"]:
            scrubbed_fields = scrub_fields(parsed["fields"])
            scrubbed_msg = scrub_text(parsed["message"])
            # Include scrubbed message; if message was the whole raw line, rebuild from scrubbed fields.
            if parsed["message"] == first_line.strip():
                scrubbed_msg = " ".join(f"{k}={v}" for k, v in scrubbed_fields.items())
        else:
            scrubbed_msg = scrub_text(block[-1] if is_tb and _PY_TRACEBACK_START in first_line else parsed["message"])

        template = mine_template(scrubbed_msg)
        if not template:
            continue

        # Fingerprint: stack trace frames + mined template, or level + mined template.
        if frames:
            frame_sig = [
                f"{mapped}" if mapped else f"{Path(f.path).name}:{f.line}:{f.func}"
                for f in frames[-3:]
            ]
            sig_hash = _signature_hash(["trace", level, *frame_sig, template])
        else:
            sig_hash = _signature_hash(["line", level, template])

        seen_stamp = _utc_sql_stamp(ts) if ts is not None else now_stamp
        sample_val: str | None = None
        if keep_samples:
            raw_sample = scrub_text("\n".join(block)) if is_tb else scrubbed_msg
            raw_sample = " ".join(raw_sample.split())
            if len(raw_sample) > MAX_SAMPLE_CHARS:
                raw_sample = raw_sample[: MAX_SAMPLE_CHARS - 3] + "..."
            sample_val = raw_sample

        existing = by_hash.get(sig_hash)
        if existing is None:
            by_hash[sig_hash] = ExtractedSignature(
                signature_hash=sig_hash,
                template=template,
                level=level,
                count=1,
                first_seen_at=seen_stamp,
                last_seen_at=seen_stamp,
                mapped_location=mapped,
                sample=sample_val,
            )
        else:
            existing.count += 1
            if seen_stamp < existing.first_seen_at:
                existing.first_seen_at = seen_stamp
            if seen_stamp > existing.last_seen_at:
                existing.last_seen_at = seen_stamp
            if existing.mapped_location is None and mapped is not None:
                existing.mapped_location = mapped
            if keep_samples and existing.sample is None and sample_val is not None:
                existing.sample = sample_val

    return sorted(by_hash.values(), key=lambda s: (-s.count, s.signature_hash))
