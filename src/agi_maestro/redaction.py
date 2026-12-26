"""Secret redaction for text and exception messages."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "<REDACTED>"

_SECRET_PREFIX_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    # The Engine's local HTTP API token (ADR 0015 §5): `agm_engine_` and 32 random bytes in URL-safe base64.
    re.compile(r"\bagm_engine_[A-Za-z0-9_\-]{8,}"),
)

_AUTH_HEADER_VALUE_PATTERN = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|x-auth-token|cookie|set-cookie)\b([\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\r\n,;]+)"
)

_BEARER_PATTERN = re.compile(
    r"(?i)\b(?:Bearer|Basic|Token)\s+(?:(?:Bearer|Basic|Token)\s+)?([A-Za-z0-9\-._~+/=]{6,})"
)

_KV_SECRET_PATTERN = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:api[_-]?key|token|secret|password|passwd|pwd|oauth|client_secret|refresh_token|access_token|auth_code|session_id|cookie|credential)[A-Za-z0-9_]*)\b([\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"
)

_URL_USERINFO_PATTERN = re.compile(r"(?i)(https?|wss?)://([^/\s:@]+:[^/\s@]+@)")

# The notification webhook's address is a secret (ADR 0015 §6): a Discord or Slack webhook path carries its token in
# the path, and a generic webhook may carry one in its query string. The whole address is replaced, scheme and host
# included, so no part of it can be reassembled from a log, an error, an event or a job's `last_error`.
_WEBHOOK_URL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bhttps?://(?:[a-z0-9-]+\.)*discord(?:app)?\.com/api/webhooks/[^\s\"'<>]+"),
    re.compile(r"(?i)\bhttps?://hooks\.slack\.com/services/[^\s\"'<>]+"),
    re.compile(r"(?i)\bhttps?://[^\s\"'<>]*[?&](?:token|key|secret|sig|signature|auth|apikey|api_key|access_token)"
               r"=[^\s\"'&#]+"),
)


def redact_text(value: str | None) -> str:
    """Scrub secret-bearing substrings from arbitrary text or exception messages."""
    if not value:
        return ""
    text = str(value)
    text = _URL_USERINFO_PATTERN.sub(r"\1://<REDACTED>@", text)
    text = _AUTH_HEADER_VALUE_PATTERN.sub(rf"\1\2{REDACTED}", text)
    text = _BEARER_PATTERN.sub(f"Bearer {REDACTED}", text)
    text = _KV_SECRET_PATTERN.sub(rf"\1\2{REDACTED}", text)
    for pattern in _WEBHOOK_URL_PATTERNS:
        text = pattern.sub(REDACTED, text)
    for pattern in _SECRET_PREFIX_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


_PRIVATE_KEY_BLOCK_PATTERN = re.compile(
    r"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S
)
_REPORT_URL_USERINFO_PATTERN = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*)://[^/\s:@]+:[^/\s@]+@")
_REPORT_BEARER_PATTERN = re.compile(r"\b(Bearer|Basic|Token)\s+([A-Za-z0-9\-._~+/=]{20,})")
# A credential after a credential-bearing header is redacted whatever its length. The header names are the ones
# `redact_text` scrubs, so a report quotes no header value the log would have masked.
_REPORT_AUTH_HEADER_PATTERN = re.compile(
    r"(?i)\b((?:proxy-)?authorization|x-api-key|api-key|x-auth-token|cookie|set-cookie)"
    r"([\"'\]]*\s*[:=]\s*[\"']?)(?:(Bearer|Basic|Token|Digest)\s+)?([^\s\"',;]{4,})"
)
# Quoted literal values, or unquoted literal-looking values (>= 12 chars incl. a digit, not an expression).
_REPORT_KV_SECRET_PATTERN = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:api[_-]?key|token|secret|password|passwd|pwd|client_secret|credential)[A-Za-z0-9_]*)\b"
    r"([\"']?\s*[:=]\s*)(\"[^\"\n]{4,}\"|'[^'\n]{4,}'"
    r"|(?=[A-Za-z0-9_\-+/=]*\d)[A-Za-z0-9_\-+/=]{12,}(?![A-Za-z0-9_.(\[]))"
)


def redact_report_text(value: str | None) -> str:
    """Secret scrubbing for human-readable reports and prompts that quote audited source code.

    Narrower than :func:`redact_text`: prose such as "token comparison" or "password policy" stays readable;
    only secret-shaped values are replaced (known key prefixes, private key blocks, credentials in URLs,
    long bearer tokens, and assignments of quoted / long values to secret-named keys)."""
    if not value:
        return ""
    text = str(value)
    text = _REPORT_URL_USERINFO_PATTERN.sub(r"\1://<REDACTED>@", text)
    text = _PRIVATE_KEY_BLOCK_PATTERN.sub(lambda m: f"-----BEGIN {m.group(1)}PRIVATE KEY----- {REDACTED}", text)
    text = _REPORT_AUTH_HEADER_PATTERN.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{(m.group(3) + ' ') if m.group(3) else ''}{REDACTED}", text
    )
    text = _REPORT_BEARER_PATTERN.sub(lambda m: f"{m.group(1)} {REDACTED}", text)

    def _kv(m: re.Match[str]) -> str:
        val = m.group(3)
        quote = val[0] if val[:1] in ("\"", "'") else ""
        return f"{m.group(1)}{m.group(2)}{quote}{REDACTED}{quote}"

    text = _REPORT_KV_SECRET_PATTERN.sub(_kv, text)
    for pattern in _WEBHOOK_URL_PATTERNS:
        text = pattern.sub(REDACTED, text)
    for pattern in _SECRET_PREFIX_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def redact_report_obj(value: Any) -> Any:
    """:func:`redact_report_text` applied to every string of a JSON-like structure (before serialization, so
    escaped quotes cannot hide a secret from the patterns)."""
    if isinstance(value, str):
        return redact_report_text(value)
    if isinstance(value, dict):
        return {k: redact_report_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_report_obj(v) for v in value]
    return value


# --- the published copy (ADR 0020 §6) --------------------------------------------------------------------------------

HOME_MARKER = "<HOME>"
DATA_DIR_MARKER = "<DATA_DIR>"
REPO_MARKER = "<REPO>"
PATH_MARKER = "<PATH>"
USER_MARKER = "<USER>"
# A user name shorter than this is not masked on its own: two or three letters would rewrite ordinary words. The
# paths that carry it are masked whatever its length, so the name still never reaches a published file.
MIN_USER_NAME_CHARS = 3

# One path segment as a report prints it: no whitespace, no separator, no quote and no shell metacharacter, so a
# match stops at the end of the path instead of running into the sentence around it.
_PATH_SEGMENT = r"[^\s\\/\x22\x27<>|*?:,;()\[\]{}]+"
# One separator in the three spellings a report can carry: `/`, `\`, and the JSON-escaped `\\`.
_PATH_SEPARATOR = r"(?:\\{1,2}|/)"
# The absolute machine paths a report can still name once the repository, the home directory and the data directory
# are masked: a Windows drive path, a UNC share, and a POSIX path under one of the roots a machine's own files live
# under. The POSIX branch only starts where a path can start (after whitespace, a quote, a bracket or a separator),
# so a URL's `/home/...` is not mistaken for one.
_ABSOLUTE_PATH_PATTERN = re.compile(
    r"(?:"
    r"(?<![\w])[A-Za-z]:" + _PATH_SEPARATOR + r"(?:" + _PATH_SEGMENT + _PATH_SEPARATOR + r")*" + _PATH_SEGMENT
    + r"|(?<![\w])(?:\\\\){1,2}" + _PATH_SEGMENT + _PATH_SEPARATOR
    + r"(?:" + _PATH_SEGMENT + _PATH_SEPARATOR + r")*" + _PATH_SEGMENT
    + r"|(?<![^\s\x22\x27(\[=:,])" + _PATH_SEPARATOR + r"(?:Users|home|root|opt|var|tmp)" + _PATH_SEPARATOR
    + r"(?:" + _PATH_SEGMENT + _PATH_SEPARATOR + r")*" + _PATH_SEGMENT
    + r")"
)


def _mask_absolute_path(match: re.Match[str]) -> str:
    """One absolute machine path replaced by ``<PATH>``, keeping a sentence's full stop after it."""
    text = match.group(0)
    trailing = ""
    while text.endswith("."):
        trailing = "." + trailing
        text = text[:-1]
    return PATH_MARKER + trailing


def _path_forms(path: Any) -> tuple[str, ...]:
    """The spellings one absolute path has in a report: the platform's, POSIX, Windows and JSON-escaped.

    A report quotes a path as the tool that produced it printed it, so the same directory can appear with ``\\`` or
    with ``/``, and a JSON snippet inside a Markdown file doubles every backslash; all of them are masked, and the
    longest spelling is replaced first by the caller.
    """
    text = str(path or "").strip()
    if not text:
        return ()
    forms = {
        text,
        text.replace("\\", "/"),
        text.replace("/", "\\"),
        # The JSON-escaped spelling: a Windows path inside a JSON string, or a code block that quotes one.
        text.replace("\\", "\\\\"),
        text.replace("/", "\\\\"),
    }
    return tuple(form for form in forms if len(form) > 3)


def redact_for_publish(
    value: str | None,
    *,
    home: Any = None,
    data_dir: Any = None,
    repo: Any = None,
    user: str | None = None,
) -> str:
    """The redaction a published report gets: the secrets, then the owner's own machine (ADR 0020 §6).

    :func:`redact_report_text` runs first, so a token is masked exactly as it is in every other report. Then the
    audited repository, the owner's home directory, the program's data directory and the operating-system user name
    are replaced by ``<REPO>``, ``<HOME>``, ``<DATA_DIR>`` and ``<USER>``: a report that leaves the machine must not
    name the machine. The paths are replaced in every spelling they have (POSIX, Windows and JSON-escaped separators,
    either case), longest first, so a data directory under the home directory is masked as itself and not as part of
    the home.

    Every other absolute machine path the report still carries — a Windows drive path, a UNC share, or a POSIX path
    under ``/Users``, ``/home``, ``/root``, ``/opt``, ``/var`` or ``/tmp`` — is replaced by ``<PATH>``, in the same
    three spellings. A report names the machine it was made on only through the markers.
    """
    text = redact_report_text(value)
    if not text:
        return ""
    replacements: list[tuple[str, str]] = []
    for path, marker in ((repo, REPO_MARKER), (data_dir, DATA_DIR_MARKER), (home, HOME_MARKER)):
        for form in _path_forms(path):
            replacements.append((form, marker))
    for form, marker in sorted(replacements, key=lambda item: len(item[0]), reverse=True):
        text = re.sub(re.escape(form), marker, text, flags=re.IGNORECASE)
    text = _ABSOLUTE_PATH_PATTERN.sub(_mask_absolute_path, text)
    name = str(user or "").strip()
    if len(name) >= MIN_USER_NAME_CHARS:
        # A name is masked as a word of its own: not inside a longer word or a path segment, and a sentence's full
        # stop after it does not stop the match.
        text = re.sub(
            rf"(?<![\w.-]){re.escape(name)}(?![\w-])", USER_MARKER, text, flags=re.IGNORECASE
        )
    return text


def redact_for_publish_obj(
    value: Any,
    *,
    home: Any = None,
    data_dir: Any = None,
    repo: Any = None,
    user: str | None = None,
) -> Any:
    """:func:`redact_for_publish` applied to every string of a JSON-like structure, keys included.

    A ``findings.json`` object can key a table by a file path, so a key is redacted exactly as a value is.
    """
    if isinstance(value, str):
        return redact_for_publish(value, home=home, data_dir=data_dir, repo=repo, user=user)
    if isinstance(value, dict):
        return {
            (redact_for_publish(k, home=home, data_dir=data_dir, repo=repo, user=user) if isinstance(k, str) else k):
                redact_for_publish_obj(v, home=home, data_dir=data_dir, repo=repo, user=user)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [
            redact_for_publish_obj(v, home=home, data_dir=data_dir, repo=repo, user=user) for v in value
        ]
    return value


def sanitize_exception(exc: BaseException, *, max_len: int = 240) -> str:
    """Return an exception message scrubbed of potential secrets and bounded in length."""
    raw = f"{type(exc).__name__}: {exc}"
    cleaned = redact_text(raw)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


